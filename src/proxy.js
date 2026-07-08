"use strict";

const dns = require("node:dns").promises;
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const { pipeline } = require("node:stream");

const DEFAULT_MAX_BYTES = 1024 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30000;
const DEFAULT_MAX_REDIRECTS = 5;
const DEFAULT_PORT = 6000;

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

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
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
    maxRedirects: parsePositiveInteger(env.MAX_REDIRECTS, DEFAULT_MAX_REDIRECTS)
  };
}

function parseTargetUrl(rawUrl) {
  if (!rawUrl) {
    throw new HttpError(400, "Missing url query parameter");
  }

  let target;
  try {
    target = new URL(rawUrl);
  } catch {
    throw new HttpError(400, "Invalid target URL");
  }

  if (target.username || target.password) {
    throw new HttpError(400, "Credentials in target URLs are not allowed");
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") {
    throw new HttpError(400, "Only http and https URLs are allowed");
  }

  if (!target.hostname) {
    throw new HttpError(400, "Target URL must include a hostname");
  }

  return target;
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

async function resolvePublicAddress(hostname) {
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new HttpError(403, "Target IP address is not allowed");
    }

    return {
      address: hostname,
      family: net.isIP(hostname)
    };
  }

  let records;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: false });
  } catch {
    throw new HttpError(502, "Target hostname could not be resolved");
  }

  const allowed = records.find((record) => !isBlockedIp(record.address));
  if (!allowed) {
    throw new HttpError(403, "Target hostname only resolves to blocked addresses");
  }

  return allowed;
}

function sanitizeRequestHeaders(headers) {
  const output = {};

  for (const [name, value] of Object.entries(headers)) {
    const lowerName = name.toLowerCase();
    if (
      HOP_BY_HOP_HEADERS.has(lowerName) ||
      lowerName === "host" ||
      lowerName === "cookie" ||
      lowerName === "authorization"
    ) {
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

function collectResponseBody(upstreamRes, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let transferred = 0;

    upstreamRes.on("data", (chunk) => {
      transferred += chunk.length;
      if (transferred > maxBytes) {
        upstreamRes.destroy(new HttpError(413, "Upstream response exceeded the size limit"));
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

function resolveRedirectUrl(location, currentUrl) {
  try {
    return new URL(location, currentUrl);
  } catch {
    throw new HttpError(502, "Upstream returned an invalid redirect location");
  }
}

function requestUpstream(target, req, config, redirectCount = 0) {
  return new Promise(async (resolve, reject) => {
    let publicAddress;
    try {
      publicAddress = await resolvePublicAddress(target.hostname);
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

        if (
          location &&
          [301, 302, 303, 307, 308].includes(statusCode) &&
          redirectCount < config.maxRedirects
        ) {
          upstreamRes.resume();
          const redirectUrl = resolveRedirectUrl(location, target);
          requestUpstream(redirectUrl, req, config, redirectCount + 1).then(resolve, reject);
          return;
        }

        resolve(upstreamRes);
      }
    );

    upstreamReq.on("timeout", () => {
      upstreamReq.destroy(new HttpError(504, "Upstream request timed out"));
    });

    upstreamReq.on("error", (error) => {
      if (error instanceof HttpError) {
        reject(error);
        return;
      }

      reject(new HttpError(502, "Upstream request failed"));
    });
    upstreamReq.end();
  });
}

async function proxyRequest(req, res, config = getConfig()) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    throw new HttpError(405, "Only GET and HEAD are supported");
  }

  const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const target = parseTargetUrl(incomingUrl.searchParams.get("url"));
  const upstreamRes = await requestUpstream(target, req, config);
  const contentType = getContentType(upstreamRes.headers);

  const headers = sanitizeResponseHeaders(upstreamRes.headers);
  headers["x-proxy-target"] = target.origin;

  const contentLength = Number(upstreamRes.headers["content-length"]);
  if (Number.isFinite(contentLength) && contentLength > config.maxBytes) {
    upstreamRes.resume();
    throw new HttpError(413, "Upstream response is too large");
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
      upstreamRes.destroy(new HttpError(413, "Upstream response exceeded the size limit"));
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

  if (res.headersSent) {
    res.destroy();
    return;
  }

  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  });
  res.end(JSON.stringify({ error: message }));
}

function createServer(config = getConfig()) {
  return http.createServer((req, res) => {
    const incomingUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);

    if (incomingUrl.pathname === "/healthz") {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (incomingUrl.pathname !== "/proxy") {
      sendError(res, new HttpError(404, "Not found"));
      return;
    }

    proxyRequest(req, res, config).catch((error) => {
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
  rewriteCss,
  rewriteHtml,
  resolvePublicAddress
};
