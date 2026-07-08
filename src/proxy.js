"use strict";

const dns = require("node:dns").promises;
const { randomUUID } = require("node:crypto");
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const { pipeline } = require("node:stream");

const DEFAULT_MAX_BYTES = 1024 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30000;
const DEFAULT_MAX_REDIRECTS = 5;
const DEFAULT_PORT = 6000;
const DEFAULT_DNS_LOOKUP_ATTEMPTS = 3;
const DEFAULT_DNS_RETRY_DELAY_MS = 100;
const DEFAULT_DNS_SERVERS = [
  "1.1.1.1",
  "8.8.8.8",
  "223.5.5.5",
  "119.29.29.29"
];
const DEFAULT_DIRECT_HOSTS = [
  "open.weixin.qq.com",
  "res.wx.qq.com"
];

const SUPPORTED_METHODS = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS"
]);

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade"
]);

const BLOCKED_RESPONSE_HEADERS = new Set([
  "content-security-policy",
  "content-security-policy-report-only",
  "set-cookie",
  "set-cookie2"
]);

const REWRITABLE_CONTENT_TYPES = new Set([
  "text/css",
  "text/html"
]);

class CookieJar {
  constructor() {
    this.cookies = new Map();
  }

  getCookieHeader(targetUrl) {
    const now = Date.now();
    const matchingCookies = [];

    for (const [key, cookie] of this.cookies) {
      if (cookie.expiresAt && cookie.expiresAt <= now) {
        this.cookies.delete(key);
        continue;
      }

      if (!this.matchesCookie(cookie, targetUrl)) {
        continue;
      }

      matchingCookies.push(`${cookie.name}=${cookie.value}`);
    }

    return matchingCookies.join("; ");
  }

  setCookies(setCookieHeaders, targetUrl) {
    const headers = Array.isArray(setCookieHeaders) ? setCookieHeaders : [setCookieHeaders];

    for (const header of headers) {
      if (typeof header !== "string" || !header.trim()) {
        continue;
      }

      this.setCookie(header, targetUrl);
    }
  }

  setCookie(header, targetUrl) {
    const parts = header.split(";");
    const [nameValue, ...attributes] = parts;
    const separatorIndex = nameValue.indexOf("=");

    if (separatorIndex <= 0) {
      return;
    }

    const name = nameValue.slice(0, separatorIndex).trim();
    const value = nameValue.slice(separatorIndex + 1).trim();
    if (!name) {
      return;
    }

    const cookie = {
      name,
      value,
      domain: targetUrl.hostname.toLowerCase(),
      hostOnly: true,
      path: defaultCookiePath(targetUrl.pathname),
      secure: false,
      expiresAt: 0
    };

    for (const attribute of attributes) {
      const [rawName, ...rawValueParts] = attribute.split("=");
      const attributeName = rawName.trim().toLowerCase();
      const attributeValue = rawValueParts.join("=").trim();

      if (attributeName === "domain" && attributeValue) {
        cookie.domain = attributeValue.replace(/^\./, "").toLowerCase();
        cookie.hostOnly = false;
      } else if (attributeName === "path" && attributeValue && attributeValue.startsWith("/")) {
        cookie.path = attributeValue;
      } else if (attributeName === "secure") {
        cookie.secure = true;
      } else if (attributeName === "max-age") {
        const seconds = Number(attributeValue);
        if (Number.isFinite(seconds)) {
          cookie.expiresAt = seconds <= 0 ? Date.now() - 1 : Date.now() + seconds * 1000;
        }
      } else if (attributeName === "expires" && attributeValue) {
        const expiresAt = Date.parse(attributeValue);
        if (Number.isFinite(expiresAt)) {
          cookie.expiresAt = expiresAt;
        }
      }
    }

    const key = `${cookie.domain}\t${cookie.path}\t${cookie.name}`;
    if (cookie.expiresAt && cookie.expiresAt <= Date.now()) {
      this.cookies.delete(key);
      return;
    }

    this.cookies.set(key, cookie);
  }

  matchesCookie(cookie, targetUrl) {
    const hostname = targetUrl.hostname.toLowerCase();

    if (cookie.secure && targetUrl.protocol !== "https:") {
      return false;
    }

    if (cookie.hostOnly) {
      if (hostname !== cookie.domain) {
        return false;
      }
    } else if (hostname !== cookie.domain && !hostname.endsWith(`.${cookie.domain}`)) {
      return false;
    }

    return pathMatches(cookie.path, targetUrl.pathname || "/");
  }
}

class PathTargetMap {
  constructor() {
    this.targets = new Map();
  }

  remember(targetUrl) {
    if (!targetUrl || targetUrl.pathname === "/proxy") {
      return;
    }

    this.targets.set(targetUrl.pathname, targetUrl.origin);
  }

  getForPath(pathname, search = "") {
    const origin = this.targets.get(pathname);
    if (!origin) {
      return "";
    }

    return new URL(`${pathname}${search}`, origin).href;
  }

  getRelativeToPath(pathname, incomingUrl) {
    const origin = this.targets.get(pathname);
    if (!origin) {
      return "";
    }

    return new URL(`${incomingUrl.pathname}${incomingUrl.search}`, origin).href;
  }
}

class HttpError extends Error {
  constructor(statusCode, code, message) {
    if (message === undefined) {
      message = code;
      code = "internal_error";
    }

    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

function parsePositiveInteger(value, fallback) {
  if (value === undefined || value === "") {
    return fallback;
  }

  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return fallback;
  }

  return parsed;
}

function parseList(value, fallback) {
  if (value === undefined) {
    return fallback;
  }

  if (value === "") {
    return [];
  }

  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function getConfig(env = process.env) {
  return {
    port: parsePositiveInteger(env.PORT, DEFAULT_PORT),
    maxBytes: parsePositiveInteger(env.MAX_BYTES, DEFAULT_MAX_BYTES),
    timeoutMs: parsePositiveInteger(env.REQUEST_TIMEOUT_MS, DEFAULT_TIMEOUT_MS),
    maxRedirects: parsePositiveInteger(env.MAX_REDIRECTS, DEFAULT_MAX_REDIRECTS),
    dnsLookupAttempts: parsePositiveInteger(env.DNS_LOOKUP_ATTEMPTS, DEFAULT_DNS_LOOKUP_ATTEMPTS),
    dnsRetryDelayMs: parsePositiveInteger(env.DNS_RETRY_DELAY_MS, DEFAULT_DNS_RETRY_DELAY_MS),
    dnsServers: parseList(env.DNS_SERVERS, DEFAULT_DNS_SERVERS),
    directHosts: parseList(env.DIRECT_HOSTS, DEFAULT_DIRECT_HOSTS)
  };
}

function defaultCookiePath(pathname) {
  if (!pathname || !pathname.startsWith("/") || pathname === "/") {
    return "/";
  }

  const lastSlashIndex = pathname.lastIndexOf("/");
  if (lastSlashIndex <= 0) {
    return "/";
  }

  return pathname.slice(0, lastSlashIndex);
}

function pathMatches(cookiePath, requestPath) {
  if (requestPath === cookiePath) {
    return true;
  }

  if (!requestPath.startsWith(cookiePath)) {
    return false;
  }

  return cookiePath.endsWith("/") || requestPath[cookiePath.length] === "/";
}

function parseTargetUrl(rawUrl) {
  if (!rawUrl) {
    throw new HttpError(400, "missing_url", "Missing url query parameter");
  }

  let target;
  try {
    target = new URL(rawUrl);
  } catch {
    throw new HttpError(400, "invalid_url", "Invalid target URL");
  }

  if (target.username || target.password) {
    throw new HttpError(400, "credentials_not_allowed", "Credentials in target URLs are not allowed");
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") {
    throw new HttpError(400, "unsupported_protocol", "Only http and https URLs are allowed");
  }

  if (!target.hostname) {
    throw new HttpError(400, "invalid_url", "Target URL must include a hostname");
  }

  return target;
}

function inferTargetUrlFromReferer(req, incomingUrl, config = {}) {
  const referer = req.headers.referer;
  if (!referer || Array.isArray(referer)) {
    return "";
  }

  let refererUrl;
  try {
    refererUrl = new URL(referer);
  } catch {
    return "";
  }

  if (refererUrl.pathname !== "/proxy") {
    if (config.pathTargetMap) {
      return config.pathTargetMap.getRelativeToPath(refererUrl.pathname, incomingUrl);
    }

    return "";
  }

  let refererTarget;
  try {
    refererTarget = parseTargetUrl(refererUrl.searchParams.get("url"));
  } catch {
    return "";
  }

  return new URL(`${incomingUrl.pathname}${incomingUrl.search}`, refererTarget).href;
}

function isLocalProxyHost(hostname) {
  const normalized = hostname.toLowerCase();
  return normalized === "localhost" || normalized === "127.0.0.1" || normalized === "::1" || normalized === "[::1]";
}

function normalizeLocalProxyTarget(rawTargetUrl, req, incomingUrl, config = {}) {
  if (!rawTargetUrl) {
    return rawTargetUrl;
  }

  let targetUrl;
  try {
    targetUrl = new URL(rawTargetUrl);
  } catch {
    return rawTargetUrl;
  }

  const isSameLocalProxy =
    targetUrl.host === incomingUrl.host ||
    isLocalProxyHost(targetUrl.hostname);

  if (!isSameLocalProxy) {
    return rawTargetUrl;
  }

  if (targetUrl.pathname === "/proxy" && targetUrl.searchParams.get("url")) {
    return targetUrl.searchParams.get("url");
  }

  const inferredTarget = inferTargetUrlFromReferer(req, targetUrl, config);
  if (inferredTarget) {
    return inferredTarget;
  }

  if (config.pathTargetMap) {
    const mappedTarget = config.pathTargetMap.getForPath(targetUrl.pathname, targetUrl.search);
    if (mappedTarget) {
      return mappedTarget;
    }
  }

  return rawTargetUrl;
}

function getTargetUrlForRequest(req, incomingUrl, config = {}) {
  if (incomingUrl.pathname === "/proxy") {
    return normalizeLocalProxyTarget(incomingUrl.searchParams.get("url") || "", req, incomingUrl, config);
  }

  return (
    inferTargetUrlFromReferer(req, incomingUrl, config) ||
    (config.pathTargetMap ? config.pathTargetMap.getForPath(incomingUrl.pathname, incomingUrl.search) : "")
  );
}

function isBlockedIpv4(address) {
  const parts = address.split(".").map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return true;
  }

  const [a, b] = parts;

  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

function isBlockedIpv6(address) {
  const normalized = address.toLowerCase();

  if (normalized === "::" || normalized === "::1") {
    return true;
  }

  if (normalized.startsWith("::ffff:")) {
    return isBlockedIpv4(normalized.slice("::ffff:".length));
  }

  return (
    normalized.startsWith("fc") ||
    normalized.startsWith("fd") ||
    normalized.startsWith("fe8") ||
    normalized.startsWith("fe9") ||
    normalized.startsWith("fea") ||
    normalized.startsWith("feb") ||
    normalized.startsWith("ff")
  );
}

function isBlockedIp(address) {
  const version = net.isIP(address);
  if (version === 4) {
    return isBlockedIpv4(address);
  }

  if (version === 6) {
    return isBlockedIpv6(address);
  }

  return true;
}

function wait(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function lookupHostname(hostname, config) {
  let lastError;

  for (let attempt = 1; attempt <= config.dnsLookupAttempts; attempt += 1) {
    try {
      return await dns.lookup(hostname, { all: true, verbatim: false });
    } catch (error) {
      lastError = error;

      if (attempt < config.dnsLookupAttempts) {
        await wait(config.dnsRetryDelayMs * attempt);
      }
    }
  }

  const fallbackRecords = await lookupHostnameWithFallbackServers(hostname, config);
  if (fallbackRecords.length > 0) {
    return fallbackRecords;
  }

  throw lastError;
}

async function lookupHostnameWithFallbackServers(hostname, config) {
  const servers = Array.isArray(config.dnsServers) ? config.dnsServers : [];
  if (servers.length === 0) {
    return [];
  }

  const records = [];

  for (const server of servers) {
    const resolver = new dns.Resolver();

    try {
      resolver.setServers([server]);
    } catch {
      continue;
    }

    const [ipv4Results, ipv6Results] = await Promise.allSettled([
      resolver.resolve4(hostname),
      resolver.resolve6(hostname)
    ]);

    if (ipv4Results.status === "fulfilled") {
      for (const address of ipv4Results.value) {
        records.push({ address, family: 4 });
      }
    }

    if (ipv6Results.status === "fulfilled") {
      for (const address of ipv6Results.value) {
        records.push({ address, family: 6 });
      }
    }

    if (records.length > 0) {
      return records;
    }
  }

  return records;
}

async function resolvePublicAddress(hostname, config = getConfig()) {
  if (typeof config.resolveAddress === "function") {
    return config.resolveAddress(hostname);
  }

  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new HttpError(403, "blocked_target", "Target IP address is not allowed");
    }

    return {
      address: hostname,
      family: net.isIP(hostname)
    };
  }

  let records;
  try {
    records = await lookupHostname(hostname, config);
  } catch {
    throw new HttpError(502, "dns_failed", "Target hostname could not be resolved");
  }

  const allowed = records.find((record) => !isBlockedIp(record.address));
  if (!allowed) {
    throw new HttpError(403, "blocked_target", "Target hostname only resolves to blocked addresses");
  }

  return allowed;
}

function getRewrittenReferer(value) {
  if (!value || Array.isArray(value)) {
    return "";
  }

  try {
    const refererUrl = new URL(value);
    if (refererUrl.pathname !== "/proxy") {
      return "";
    }

    return parseTargetUrl(refererUrl.searchParams.get("url")).href;
  } catch {
    return "";
  }
}

function sanitizeRequestHeaders(headers, target, cookieJar) {
  const output = {};

  for (const [name, value] of Object.entries(headers)) {
    const lowerName = name.toLowerCase();
    if (
      HOP_BY_HOP_HEADERS.has(lowerName) ||
      lowerName === "host" ||
      lowerName === "cookie"
    ) {
      continue;
    }

    if (lowerName === "origin") {
      output[name] = target.origin;
      continue;
    }

    if (lowerName === "referer") {
      output[name] = getRewrittenReferer(value) || target.href;
      continue;
    }

    output[name] = value;
  }

  const cookieHeader = cookieJar ? cookieJar.getCookieHeader(target) : "";
  if (cookieHeader) {
    output.cookie = cookieHeader;
  }

  output["accept-encoding"] = "identity";
  return output;
}

function sanitizeResponseHeaders(headers) {
  const output = {};

  for (const [name, value] of Object.entries(headers)) {
    const lowerName = name.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lowerName) || BLOCKED_RESPONSE_HEADERS.has(lowerName)) {
      continue;
    }

    output[name] = value;
  }

  return output;
}

function getContentType(headers) {
  const contentType = headers["content-type"];
  if (!contentType || Array.isArray(contentType)) {
    return "";
  }

  return contentType.split(";")[0].trim().toLowerCase();
}

function shouldRewriteBody(req, upstreamRes) {
  if (req.method !== "GET") {
    return false;
  }

  const contentEncoding = upstreamRes.headers["content-encoding"];
  if (contentEncoding && contentEncoding !== "identity") {
    return false;
  }

  return REWRITABLE_CONTENT_TYPES.has(getContentType(upstreamRes.headers));
}

function isProxyableUrl(value) {
  if (!value) {
    return false;
  }

  const trimmed = value.trim();
  if (
    trimmed === "" ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("//") === false && /^[a-z][a-z0-9+.-]*:/i.test(trimmed) &&
      !trimmed.toLowerCase().startsWith("http:") &&
      !trimmed.toLowerCase().startsWith("https:")
  ) {
    return false;
  }

  return true;
}

function isDirectHost(hostname, directHosts = DEFAULT_DIRECT_HOSTS) {
  const normalized = hostname.toLowerCase();

  return directHosts.some((host) => {
    const directHost = host.toLowerCase();
    return normalized === directHost || normalized.endsWith(`.${directHost}`);
  });
}

function toProxiedUrl(value, baseUrl, proxyPath = "/proxy", directHosts = DEFAULT_DIRECT_HOSTS) {
  if (!isProxyableUrl(value)) {
    return value;
  }

  let absoluteUrl;
  try {
    absoluteUrl = new URL(value.trim(), baseUrl);
  } catch {
    return value;
  }

  if (absoluteUrl.protocol !== "http:" && absoluteUrl.protocol !== "https:") {
    return value;
  }

  if (isDirectHost(absoluteUrl.hostname, directHosts)) {
    return absoluteUrl.href;
  }

  return `${proxyPath}?url=${encodeURIComponent(absoluteUrl.href)}`;
}

function rewriteSrcset(value, baseUrl, proxyPath, directHosts) {
  return value
    .split(",")
    .map((candidate) => {
      const trimmed = candidate.trim();
      if (!trimmed) {
        return candidate;
      }

      const parts = trimmed.split(/\s+/);
      const rewritten = toProxiedUrl(parts[0], baseUrl, proxyPath, directHosts);
      return [rewritten, ...parts.slice(1)].join(" ");
    })
    .join(", ");
}

function rewriteCss(css, baseUrl, proxyPath = "/proxy", directHosts = DEFAULT_DIRECT_HOSTS) {
  return css
    .replace(/url\(\s*(["']?)(.*?)\1\s*\)/gis, (_match, quote, rawUrl) => {
      const rewritten = toProxiedUrl(rawUrl, baseUrl, proxyPath, directHosts);
      return `url(${quote}${rewritten}${quote})`;
    })
    .replace(/(@import\s+)(["'])(.*?)\2/gis, (_match, prefix, quote, rawUrl) => {
      const rewritten = toProxiedUrl(rawUrl, baseUrl, proxyPath, directHosts);
      return `${prefix}${quote}${rewritten}${quote}`;
    });
}

function getRuntimePatchScript(baseUrl, proxyPath = "/proxy", directHosts = DEFAULT_DIRECT_HOSTS) {
  const state = JSON.stringify({
    baseUrl: baseUrl.href,
    proxyPath,
    directHosts
  });

  return `<script data-proxy-runtime>(function(){if(window.__urlProxyRuntime)return;window.__urlProxyRuntime=${state};var c=window.__urlProxyRuntime;function dh(h){h=String(h||"").toLowerCase();return(c.directHosts||[]).some(function(x){x=String(x).toLowerCase();return h===x||h.endsWith("."+x)})}function fu(v){try{var raw=String(v||"");var dec=decodeURIComponent(raw);var u=new URL(dec,c.baseUrl);if(u.host===location.host||u.hostname==="127.0.0.1"||u.hostname==="localhost"){var b=new URL(c.baseUrl);u.protocol=b.protocol;u.host=b.host;return u.href}}catch(e){}return v}function fe(v){try{var dec=decodeURIComponent(String(v||""));var u=new URL(dec,c.baseUrl);if(u.host===location.host||u.hostname==="127.0.0.1"||u.hostname==="localhost"){var b=new URL(c.baseUrl);u.protocol=b.protocol;u.host=b.host}return encodeURIComponent(u.href)}catch(e){return v}}function fd(a){try{var ru=a.searchParams.get("redirect_uri");if(ru)a.searchParams.set("redirect_uri",fu(ru))}catch(e){}return a}function p(u){try{if(!u||typeof u!=="string")return u;if(u.indexOf(c.proxyPath+"?url=")===0)return u;if(u.charAt(0)==="#"||/^(data|blob|mailto|tel|javascript|about):/i.test(u))return u;var a=new URL(u,c.baseUrl);if(a.protocol==="ws:")a.protocol="http:";if(a.protocol==="wss:")a.protocol="https:";if(a.protocol!=="http:"&&a.protocol!=="https:")return u;if(a.host===location.host){if(a.pathname===c.proxyPath&&a.searchParams.get("url"))return c.proxyPath+a.search+a.hash;var b=new URL(c.baseUrl);a.protocol=b.protocol;a.host=b.host}a=fd(a);if(dh(a.hostname))return a.href;return c.proxyPath+"?url="+encodeURIComponent(a.href)}catch(e){return u}}function wxo(o){try{if(o&&o.redirect_uri)o.redirect_uri=fe(o.redirect_uri);if(o&&o.href)o.href=p(o.href)}catch(e){}return o}function wrapWx(fn){if(!fn||fn.__urlProxyWrapped)return fn;var w=function(o){return new fn(wxo(o))};try{w.prototype=fn.prototype;Object.defineProperty(w,"__urlProxyWrapped",{value:true})}catch(e){}return w}try{var wxv;Object.defineProperty(window,"WxLogin",{configurable:true,get:function(){return wxv},set:function(v){wxv=wrapWx(v)}})}catch(e){}try{if(location.pathname===c.proxyPath){var iu=new URL(c.baseUrl);history.replaceState(history.state,document.title,iu.pathname+iu.search+iu.hash)}}catch(e){}function ws(u){var r=p(u);if(r&&typeof r==="string"&&r.indexOf(c.proxyPath+"?url=")===0){return(location.protocol==="https:"?"wss:":"ws:")+"//"+location.host+r}return r}function m(i){try{if(i instanceof Request){var u=p(i.url);return u===i.url?i:new Request(u,i)}if(typeof i==="string")return p(i)}catch(e){}return i}function pd(o,k){for(var x=o;x;x=Object.getPrototypeOf(x)){var d=Object.getOwnPropertyDescriptor(x,k);if(d)return d}return null}function pa(C,attrs){var proto=C&&C.prototype;if(!proto)return;attrs.forEach(function(k){try{var d=pd(proto,k);if(!d||!d.configurable||!d.set)return;Object.defineProperty(proto,k,{configurable:true,enumerable:d.enumerable,get:function(){return d.get?d.get.call(this):this.getAttribute(k)},set:function(v){return d.set.call(this,p(v))}})}catch(e){}})}pa(window.HTMLScriptElement,["src"]);pa(window.HTMLImageElement,["src"]);pa(window.HTMLIFrameElement,["src"]);pa(window.HTMLLinkElement,["href"]);pa(window.HTMLAnchorElement,["href"]);pa(window.HTMLFormElement,["action"]);pa(window.HTMLSourceElement,["src"]);var sa=Element.prototype.setAttribute;Element.prototype.setAttribute=function(n,v){var l=String(n).toLowerCase();if(["src","href","action","poster","data-src","data-href"].indexOf(l)>=0)v=p(String(v));else if(["srcset","data-srcset"].indexOf(l)>=0)v=String(v).split(",").map(function(x){var parts=x.trim().split(/\\s+/);return parts[0]?[p(parts[0])].concat(parts.slice(1)).join(" "):x}).join(", ");return sa.call(this,n,v)};if(window.fetch){var f=window.fetch;window.fetch=function(i,n){return f.call(this,m(i),n)}}if(navigator.sendBeacon){var sb=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(u,d){return sb(p(u),d)}}if(window.XMLHttpRequest){var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(method,url){arguments[1]=p(url);return xo.apply(this,arguments)}}if(window.EventSource){var ES=window.EventSource;window.EventSource=function(url,cfg){return new ES(p(url),cfg)};window.EventSource.prototype=ES.prototype}if(window.WebSocket){var WS=window.WebSocket;window.WebSocket=function(url,protocols){var rewritten=ws(url);return protocols===undefined?new WS(rewritten):new WS(rewritten,protocols)};window.WebSocket.prototype=WS.prototype}if(window.open){var wo=window.open;window.open=function(url){if(typeof url==="string")arguments[0]=p(url);return wo.apply(this,arguments)}}["assign","replace"].forEach(function(name){try{var original=location[name].bind(location);location[name]=function(url){return original(p(url))}}catch(e){}});["pushState","replaceState"].forEach(function(name){var original=history[name];history[name]=function(state,title,url){if(typeof url==="string"){try{var next=new URL(url,c.baseUrl);if(next.protocol==="http:"||next.protocol==="https:"){url=next.pathname+next.search+next.hash;c.baseUrl=next.href}}catch(e){}}return original.call(this,state,title,url)}});})();</script>`;
}

function injectRuntimePatch(html, baseUrl, proxyPath = "/proxy", directHosts = DEFAULT_DIRECT_HOSTS) {
  const script =
    getRuntimePatchScript(baseUrl, proxyPath, directHosts) +
    getNavigationPatchScript(baseUrl, proxyPath, directHosts);
  if (/<head\b[^>]*>/i.test(html)) {
    return html.replace(/<head\b[^>]*>/i, (match) => `${match}${script}`);
  }

  if (/<html\b[^>]*>/i.test(html)) {
    return html.replace(/<html\b[^>]*>/i, (match) => `${match}${script}`);
  }

  return `${script}${html}`;
}

function getNavigationPatchScript(baseUrl, proxyPath = "/proxy", directHosts = DEFAULT_DIRECT_HOSTS) {
  const state = JSON.stringify({
    baseUrl: parseTargetUrl(baseUrl).href,
    proxyPath,
    directHosts
  });

  return `<script data-proxy-navigation>(function(){var c=${state};function dh(h){h=String(h||"").toLowerCase();return(c.directHosts||[]).some(function(x){x=String(x).toLowerCase();return h===x||h.endsWith("."+x)})}function p(u){try{if(!u||typeof u!=="string")return u;if(u.indexOf(c.proxyPath+"?url=")===0)return u;if(u.charAt(0)==="#"||/^(data|blob|mailto|tel|javascript|about):/i.test(u))return u;var a=new URL(u,c.baseUrl);if(a.protocol!=="http:"&&a.protocol!=="https:")return u;if(a.host===location.host){if(a.pathname===c.proxyPath&&a.searchParams.get("url"))return c.proxyPath+a.search+a.hash;var b=new URL(c.baseUrl);a.protocol=b.protocol;a.host=b.host}if(dh(a.hostname))return a.href;return c.proxyPath+"?url="+encodeURIComponent(a.href)}catch(e){return u}}document.addEventListener("click",function(e){var a=e.target&&e.target.closest&&e.target.closest("a[href]");if(!a||a.target&&a.target!=="_self")return;var h=a.getAttribute("href")||a.href;var r=p(h);if(r!==h){e.preventDefault();location.href=r}},true);document.addEventListener("submit",function(e){var f=e.target;if(f&&f.action)f.action=p(f.action)},true);if(window.HTMLFormElement){["submit","requestSubmit"].forEach(function(n){var orig=HTMLFormElement.prototype[n];if(orig)HTMLFormElement.prototype[n]=function(){try{if(this.action)this.action=p(this.action)}catch(e){}return orig.apply(this,arguments)}})}})();</script>`;
}

function rewriteHtml(html, baseUrl, proxyPath = "/proxy", directHosts = DEFAULT_DIRECT_HOSTS) {
  let output = html.replace(
    /(\s(?:href|src|action|poster|data-src|data-href)\s*=\s*)(["'])(.*?)\2/gis,
    (_match, prefix, quote, rawUrl) => {
      return `${prefix}${quote}${toProxiedUrl(rawUrl, baseUrl, proxyPath, directHosts)}${quote}`;
    }
  );

  output = output.replace(
    /(\s(?:srcset|data-srcset)\s*=\s*)(["'])(.*?)\2/gis,
    (_match, prefix, quote, rawValue) => {
      return `${prefix}${quote}${rewriteSrcset(rawValue, baseUrl, proxyPath, directHosts)}${quote}`;
    }
  );

  output = output.replace(
    /(\sstyle\s*=\s*)(["'])(.*?)\2/gis,
    (_match, prefix, quote, rawStyle) => {
      return `${prefix}${quote}${rewriteCss(rawStyle, baseUrl, proxyPath, directHosts)}${quote}`;
    }
  );

  output = output.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_match, openTag, css, closeTag) => {
      return `${openTag}${rewriteCss(css, baseUrl, proxyPath, directHosts)}${closeTag}`;
    }
  );

  return injectRuntimePatch(output, baseUrl, proxyPath, directHosts);
}

function rewriteBody(body, contentType, baseUrl, config = {}) {
  const directHosts = config.directHosts || DEFAULT_DIRECT_HOSTS;

  if (contentType === "text/html") {
    return rewriteHtml(body, baseUrl, "/proxy", directHosts);
  }

  if (contentType === "text/css") {
    return rewriteCss(body, baseUrl, "/proxy", directHosts);
  }

  return body;
}

function rewriteLocationHeader(headers, target) {
  const location = headers.location;
  if (!location || Array.isArray(location)) {
    return;
  }

  const redirectUrl = resolveRedirectUrl(location, target);
  if (redirectUrl.protocol !== "http:" && redirectUrl.protocol !== "https:") {
    return;
  }

  headers.location = `/proxy?url=${encodeURIComponent(redirectUrl.href)}`;
}

function collectResponseBody(upstreamRes, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let transferred = 0;

    upstreamRes.on("data", (chunk) => {
      transferred += chunk.length;
      if (transferred > maxBytes) {
        upstreamRes.destroy(
          new HttpError(413, "response_too_large", "Upstream response exceeded the size limit")
        );
        return;
      }

      chunks.push(chunk);
    });

    upstreamRes.on("end", () => {
      resolve(Buffer.concat(chunks));
    });

    upstreamRes.on("error", reject);
  });
}

function getRemoteAddress(req) {
  const forwardedFor = req.headers["x-forwarded-for"];
  if (typeof forwardedFor === "string" && forwardedFor.trim()) {
    return forwardedFor.split(",")[0].trim();
  }

  return req.socket.remoteAddress || "";
}

function createRequestContext(req, config = {}) {
  const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const rawTargetUrl = getTargetUrlForRequest(req, incomingUrl, config);
  let targetHost = "";

  try {
    targetHost = rawTargetUrl ? new URL(rawTargetUrl).host : "";
  } catch {
    targetHost = "";
  }

  return {
    requestId: randomUUID(),
    startTime: process.hrtime.bigint(),
    method: req.method,
    path: incomingUrl.pathname,
    targetUrl: rawTargetUrl,
    targetHost,
    remoteAddress: getRemoteAddress(req),
    errorCode: "",
    logged: false
  };
}

function trackResponseBytes(res) {
  let bytesSent = 0;
  const originalWrite = res.write.bind(res);
  const originalEnd = res.end.bind(res);

  res.write = (chunk, encoding, callback) => {
    if (chunk) {
      bytesSent += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk), encoding);
    }

    return originalWrite(chunk, encoding, callback);
  };

  res.end = (chunk, encoding, callback) => {
    if (chunk) {
      bytesSent += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk), encoding);
    }

    return originalEnd(chunk, encoding, callback);
  };

  return () => bytesSent;
}

function getLogger(config) {
  if (config.logger === false) {
    return () => {};
  }

  if (typeof config.logger === "function") {
    return config.logger;
  }

  return (entry) => {
    console.log(JSON.stringify(entry));
  };
}

function writeRequestLog(req, res, context, config, getBytesSent, event) {
  if (context.logged) {
    return;
  }

  context.logged = true;
  const durationMs = Number(process.hrtime.bigint() - context.startTime) / 1e6;
  const entry = {
    requestId: context.requestId,
    event,
    method: context.method,
    path: context.path,
    targetUrl: context.targetUrl,
    targetHost: context.targetHost,
    statusCode: res.statusCode,
    durationMs: Math.round(durationMs * 100) / 100,
    bytesSent: getBytesSent(),
    errorCode: context.errorCode,
    remoteAddress: context.remoteAddress
  };

  getLogger(config)(entry);
}

function resolveRedirectUrl(location, currentUrl) {
  try {
    return new URL(location, currentUrl);
  } catch {
    throw new HttpError(502, "upstream_invalid_redirect", "Upstream returned an invalid redirect location");
  }
}

function canAutoFollowRedirect(method) {
  return method === "GET" || method === "HEAD";
}

function canHaveRequestBody(method) {
  return method !== "GET" && method !== "HEAD";
}

function requestUpstream(target, req, config, cookieJar, redirectCount = 0) {
  return new Promise(async (resolve, reject) => {
    let publicAddress;
    try {
      publicAddress = await resolvePublicAddress(target.hostname, config);
    } catch (error) {
      reject(error);
      return;
    }

    const transport = target.protocol === "https:" ? https : http;
    const upstreamReq = transport.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || undefined,
        path: `${target.pathname}${target.search}`,
        method: req.method,
        headers: {
          ...sanitizeRequestHeaders(req.headers, target, cookieJar),
          host: target.host
        },
        servername: target.hostname,
        lookup: (_hostname, options, callback) => {
          if (options && options.all) {
            callback(null, [publicAddress]);
            return;
          }

          callback(null, publicAddress.address, publicAddress.family);
        },
        timeout: config.timeoutMs
      },
      (upstreamRes) => {
        const statusCode = upstreamRes.statusCode || 502;
        const location = upstreamRes.headers.location;

        if (cookieJar && upstreamRes.headers["set-cookie"]) {
          cookieJar.setCookies(upstreamRes.headers["set-cookie"], target);
        }

        if (
          location &&
          [301, 302, 303, 307, 308].includes(statusCode) &&
          canAutoFollowRedirect(req.method) &&
          redirectCount < config.maxRedirects
        ) {
          upstreamRes.resume();
          const redirectUrl = resolveRedirectUrl(location, target);
          requestUpstream(redirectUrl, req, config, cookieJar, redirectCount + 1).then(resolve, reject);
          return;
        }

        resolve({ upstreamRes, target });
      }
    );

    upstreamReq.on("timeout", () => {
      upstreamReq.destroy(new HttpError(504, "upstream_timeout", "Upstream request timed out"));
    });

    upstreamReq.on("error", (error) => {
      if (error instanceof HttpError) {
        reject(error);
        return;
      }

      reject(new HttpError(502, "upstream_connect_failed", "Upstream request failed"));
    });
    if (canHaveRequestBody(req.method)) {
      req.pipe(upstreamReq);
      return;
    }

    upstreamReq.end();
  });
}

async function proxyRequest(req, res, config = getConfig(), context = undefined) {
  if (!SUPPORTED_METHODS.has(req.method)) {
    throw new HttpError(405, "method_not_allowed", "Unsupported HTTP method");
  }

  const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const target = parseTargetUrl(getTargetUrlForRequest(req, incomingUrl, config));
  if (config.pathTargetMap) {
    config.pathTargetMap.remember(target);
  }

  if (context) {
    context.targetUrl = target.href;
    context.targetHost = target.host;
  }

  const cookieJar = config.cookieJar || new CookieJar();
  const { upstreamRes, target: upstreamTarget } = await requestUpstream(target, req, config, cookieJar);
  if (config.pathTargetMap) {
    config.pathTargetMap.remember(upstreamTarget);
  }

  const contentType = getContentType(upstreamRes.headers);

  if (upstreamRes.headers["set-cookie"]) {
    cookieJar.setCookies(upstreamRes.headers["set-cookie"], upstreamTarget);
  }

  const headers = sanitizeResponseHeaders(upstreamRes.headers);
  rewriteLocationHeader(headers, upstreamTarget);
  headers["x-proxy-target"] = upstreamTarget.origin;

  const contentLength = Number(upstreamRes.headers["content-length"]);
  if (Number.isFinite(contentLength) && contentLength > config.maxBytes) {
    upstreamRes.resume();
    throw new HttpError(413, "response_too_large", "Upstream response is too large");
  }

  if (req.method === "HEAD") {
    res.writeHead(upstreamRes.statusCode || 502, headers);
    upstreamRes.resume();
    res.end();
    return;
  }

  if (shouldRewriteBody(req, upstreamRes)) {
    const body = await collectResponseBody(upstreamRes, config.maxBytes);
    const rewrittenBody = rewriteBody(body.toString("utf8"), contentType, upstreamTarget, config);
    const output = Buffer.from(rewrittenBody, "utf8");

    delete headers["content-length"];
    headers["content-length"] = String(output.length);
    res.writeHead(upstreamRes.statusCode || 502, headers);
    res.end(output);
    return;
  }

  res.writeHead(upstreamRes.statusCode || 502, headers);

  let transferred = 0;
  upstreamRes.on("data", (chunk) => {
    transferred += chunk.length;
    if (transferred > config.maxBytes) {
      upstreamRes.destroy(new HttpError(413, "response_too_large", "Upstream response exceeded the size limit"));
      res.destroy();
    }
  });

  await new Promise((resolve, reject) => {
    pipeline(upstreamRes, res, (error) => {
      if (error) {
        reject(error);
        return;
      }

      resolve();
    });
  });
}

function getWebSocketRequestHeaders(req, target, cookieJar) {
  return {
    ...sanitizeRequestHeaders(req.headers, target, cookieJar),
    connection: "Upgrade",
    upgrade: "websocket",
    host: target.host
  };
}

function writeUpgradeResponse(socket, upstreamRes) {
  const lines = [
    `HTTP/1.1 ${upstreamRes.statusCode || 101} ${upstreamRes.statusMessage || "Switching Protocols"}`
  ];

  for (const [name, value] of Object.entries(upstreamRes.headers)) {
    const lowerName = name.toLowerCase();
    if (BLOCKED_RESPONSE_HEADERS.has(lowerName)) {
      continue;
    }

    if (Array.isArray(value)) {
      for (const item of value) {
        lines.push(`${name}: ${item}`);
      }
    } else if (value !== undefined) {
      lines.push(`${name}: ${value}`);
    }
  }

  socket.write(`${lines.join("\r\n")}\r\n\r\n`);
}

async function proxyWebSocket(req, socket, head, config = getConfig()) {
  const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const target = parseTargetUrl(getTargetUrlForRequest(req, incomingUrl, config));
  if (config.pathTargetMap) {
    config.pathTargetMap.remember(target);
  }

  const publicAddress = await resolvePublicAddress(target.hostname, config);
  const cookieJar = config.cookieJar || new CookieJar();
  const transport = target.protocol === "https:" ? https : http;

  const upstreamReq = transport.request({
    protocol: target.protocol,
    hostname: target.hostname,
    port: target.port || undefined,
    path: `${target.pathname}${target.search}`,
    method: "GET",
    headers: getWebSocketRequestHeaders(req, target, cookieJar),
    servername: target.hostname,
    lookup: (_hostname, options, callback) => {
      if (options && options.all) {
        callback(null, [publicAddress]);
        return;
      }

      callback(null, publicAddress.address, publicAddress.family);
    },
    timeout: config.timeoutMs
  });

  upstreamReq.on("upgrade", (upstreamRes, upstreamSocket, upstreamHead) => {
    if (cookieJar && upstreamRes.headers["set-cookie"]) {
      cookieJar.setCookies(upstreamRes.headers["set-cookie"], target);
    }

    writeUpgradeResponse(socket, upstreamRes);

    if (upstreamHead && upstreamHead.length) {
      socket.write(upstreamHead);
    }

    if (head && head.length) {
      upstreamSocket.write(head);
    }

    upstreamSocket.pipe(socket);
    socket.pipe(upstreamSocket);
  });

  upstreamReq.on("timeout", () => {
    upstreamReq.destroy(new HttpError(504, "upstream_timeout", "Upstream request timed out"));
  });

  upstreamReq.on("error", () => {
    if (!socket.destroyed) {
      socket.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
    }
  });

  upstreamReq.end();
}

function sendError(res, error) {
  const statusCode = error instanceof HttpError ? error.statusCode : 500;
  const message = error instanceof HttpError ? error.message : "Internal server error";
  const code = error instanceof HttpError ? error.code : "internal_error";

  if (res.headersSent) {
    res.destroy();
    return;
  }

  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  });
  res.end(JSON.stringify({ error: message, code }));
}

function createServer(config = getConfig()) {
  const serverConfig = {
    ...config,
    cookieJar: config.cookieJar || new CookieJar(),
    pathTargetMap: config.pathTargetMap || new PathTargetMap()
  };

  const server = http.createServer((req, res) => {
    const context = createRequestContext(req, serverConfig);
    const getBytesSent = trackResponseBytes(res);
    res.setHeader("x-request-id", context.requestId);
    res.on("finish", () => writeRequestLog(req, res, context, serverConfig, getBytesSent, "finish"));
    res.on("close", () => writeRequestLog(req, res, context, serverConfig, getBytesSent, "close"));

    const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);

    if (incomingUrl.pathname === "/healthz") {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (incomingUrl.pathname !== "/proxy" && !getTargetUrlForRequest(req, incomingUrl, serverConfig)) {
      const error = new HttpError(404, "not_found", "Not found");
      context.errorCode = error.code;
      sendError(res, error);
      return;
    }

    proxyRequest(req, res, serverConfig, context).catch((error) => {
      context.errorCode = error instanceof HttpError ? error.code : "internal_error";
      sendError(res, error);
    });
  });

  server.on("upgrade", (req, socket, head) => {
    const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    if (incomingUrl.pathname !== "/proxy" && !getTargetUrlForRequest(req, incomingUrl, serverConfig)) {
      socket.end("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      return;
    }

    proxyWebSocket(req, socket, head, serverConfig).catch(() => {
      if (!socket.destroyed) {
        socket.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      }
    });
  });

  return server;
}

module.exports = {
  CookieJar,
  HttpError,
  PathTargetMap,
  createServer,
  getConfig,
  isBlockedIp,
  parseTargetUrl,
  proxyRequest,
  rewriteCss,
  rewriteHtml,
  resolvePublicAddress
};
