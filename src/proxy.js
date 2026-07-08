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
  "content-security-policy-report-only"
]);

const REWRITABLE_CONTENT_TYPES = new Set([
  "text/css",
  "text/html"
]);

const ALLOWED_METHODS = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE"
]);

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

function getConfig(env = process.env) {
  return {
    port: parsePositiveInteger(env.PORT, DEFAULT_PORT),
    maxBytes: parsePositiveInteger(env.MAX_BYTES, DEFAULT_MAX_BYTES),
    timeoutMs: parsePositiveInteger(env.REQUEST_TIMEOUT_MS, DEFAULT_TIMEOUT_MS),
    maxRedirects: parsePositiveInteger(env.MAX_REDIRECTS, DEFAULT_MAX_REDIRECTS),
    dnsLookupAttempts: parsePositiveInteger(env.DNS_LOOKUP_ATTEMPTS, DEFAULT_DNS_LOOKUP_ATTEMPTS),
    dnsRetryDelayMs: parsePositiveInteger(env.DNS_RETRY_DELAY_MS, DEFAULT_DNS_RETRY_DELAY_MS)
  };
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

function inferTargetUrlFromReferer(req, incomingUrl) {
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

function getTargetUrlForRequest(req, incomingUrl) {
  if (incomingUrl.pathname === "/proxy") {
    return incomingUrl.searchParams.get("url") || "";
  }

  return inferTargetUrlFromReferer(req, incomingUrl);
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

  throw lastError;
}

async function resolvePublicAddress(hostname, config = getConfig()) {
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

function sanitizeRequestHeaders(headers) {
  const output = {};

  for (const [name, value] of Object.entries(headers)) {
    const lowerName = name.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lowerName) || lowerName === "host") {
      continue;
    }

    output[name] = value;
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
  if (req.method !== "GET" && req.method !== "POST") {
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

function toProxiedUrl(value, baseUrl, proxyPath = "/proxy") {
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

  return `${proxyPath}?url=${encodeURIComponent(absoluteUrl.href)}`;
}

function rewriteSrcset(value, baseUrl, proxyPath) {
  return value
    .split(",")
    .map((candidate) => {
      const trimmed = candidate.trim();
      if (!trimmed) {
        return candidate;
      }

      const parts = trimmed.split(/\s+/);
      const rewritten = toProxiedUrl(parts[0], baseUrl, proxyPath);
      return [rewritten, ...parts.slice(1)].join(" ");
    })
    .join(", ");
}

function rewriteCss(css, baseUrl, proxyPath = "/proxy") {
  return css
    .replace(/url\(\s*(["']?)(.*?)\1\s*\)/gis, (_match, quote, rawUrl) => {
      const rewritten = toProxiedUrl(rawUrl, baseUrl, proxyPath);
      return `url(${quote}${rewritten}${quote})`;
    })
    .replace(/(@import\s+)(["'])(.*?)\2/gis, (_match, prefix, quote, rawUrl) => {
      const rewritten = toProxiedUrl(rawUrl, baseUrl, proxyPath);
      return `${prefix}${quote}${rewritten}${quote}`;
    });
}

function rewriteHtml(html, baseUrl, proxyPath = "/proxy") {
  let output = html.replace(
    /(\s(?:href|src|action|poster|data-src|data-href)\s*=\s*)(["'])(.*?)\2/gis,
    (_match, prefix, quote, rawUrl) => {
      return `${prefix}${quote}${toProxiedUrl(rawUrl, baseUrl, proxyPath)}${quote}`;
    }
  );

  output = output.replace(
    /(\s(?:srcset|data-srcset)\s*=\s*)(["'])(.*?)\2/gis,
    (_match, prefix, quote, rawValue) => {
      return `${prefix}${quote}${rewriteSrcset(rawValue, baseUrl, proxyPath)}${quote}`;
    }
  );

  output = output.replace(
    /(\sstyle\s*=\s*)(["'])(.*?)\2/gis,
    (_match, prefix, quote, rawStyle) => {
      return `${prefix}${quote}${rewriteCss(rawStyle, baseUrl, proxyPath)}${quote}`;
    }
  );

  output = output.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_match, openTag, css, closeTag) => {
      return `${openTag}${rewriteCss(css, baseUrl, proxyPath)}${closeTag}`;
    }
  );

  return output;
}

function rewriteBody(body, contentType, baseUrl) {
  if (contentType === "text/html") {
    return rewriteHtml(body, baseUrl);
  }

  if (contentType === "text/css") {
    return rewriteCss(body, baseUrl);
  }

  return body;
}

function readRequestBody(req, maxBytes) {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD") {
    return Promise.resolve(null);
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let transferred = 0;
    let rejected = false;

    req.on("data", (chunk) => {
      if (rejected) {
        return;
      }

      transferred += chunk.length;
      if (transferred > maxBytes) {
        rejected = true;
        req.destroy();
        reject(new HttpError(413, "request_too_large", "Request body exceeded the size limit"));
        return;
      }

      chunks.push(chunk);
    });

    req.on("end", () => {
      if (!rejected) {
        resolve(Buffer.concat(chunks));
      }
    });

    req.on("error", (error) => {
      if (!rejected) {
        reject(error);
      }
    });
  });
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

function createRequestContext(req) {
  const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const rawTargetUrl = getTargetUrlForRequest(req, incomingUrl);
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

function requestUpstream(target, req, config, body, redirectCount = 0) {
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
          ...sanitizeRequestHeaders(req.headers),
          host: target.host,
          ...(body && body.length > 0 ? { "content-length": String(body.length) } : {})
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

        if (
          location &&
          [301, 302, 303, 307, 308].includes(statusCode) &&
          redirectCount < config.maxRedirects
        ) {
          upstreamRes.resume();
          const redirectUrl = resolveRedirectUrl(location, target);
          requestUpstream(redirectUrl, req, config, null, redirectCount + 1).then(resolve, reject);
          return;
        }

        resolve(upstreamRes);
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

    if (body && body.length > 0) {
      upstreamReq.end(body);
    } else {
      upstreamReq.end();
    }
  });
}

async function proxyRequest(req, res, config = getConfig(), context = undefined) {
  if (!ALLOWED_METHODS.has(req.method)) {
    throw new HttpError(405, "method_not_allowed", "Method not allowed");
  }

  const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const target = parseTargetUrl(getTargetUrlForRequest(req, incomingUrl));
  if (context) {
    context.targetUrl = target.href;
    context.targetHost = target.host;
  }

  const body = await readRequestBody(req, config.maxBytes);
  const upstreamRes = await requestUpstream(target, req, config, body);
  const contentType = getContentType(upstreamRes.headers);

  const headers = sanitizeResponseHeaders(upstreamRes.headers);
  headers["x-proxy-target"] = target.origin;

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
    const rewrittenBody = rewriteBody(body.toString("utf8"), contentType, target);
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
  return http.createServer((req, res) => {
    const context = createRequestContext(req);
    const getBytesSent = trackResponseBytes(res);
    res.setHeader("x-request-id", context.requestId);
    res.on("finish", () => writeRequestLog(req, res, context, config, getBytesSent, "finish"));
    res.on("close", () => writeRequestLog(req, res, context, config, getBytesSent, "close"));

    const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);

    if (incomingUrl.pathname === "/healthz") {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (incomingUrl.pathname !== "/proxy" && !inferTargetUrlFromReferer(req, incomingUrl)) {
      const error = new HttpError(404, "not_found", "Not found");
      context.errorCode = error.code;
      sendError(res, error);
      return;
    }

    proxyRequest(req, res, config, context).catch((error) => {
      context.errorCode = error instanceof HttpError ? error.code : "internal_error";
      sendError(res, error);
    });
  });
}

module.exports = {
  HttpError,
  createServer,
  getConfig,
  isBlockedIp,
  parseTargetUrl,
  proxyRequest,
  readRequestBody,
  rewriteCss,
  rewriteHtml,
  resolvePublicAddress,
  sanitizeRequestHeaders,
  sanitizeResponseHeaders
};
