"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");

const {
  createServer,
  getConfig,
  isBlockedIp,
  parseTargetUrl,
  readRequestBody,
  rewriteCss,
  rewriteHtml,
  sanitizeRequestHeaders,
  sanitizeResponseHeaders
} = require("../src/proxy");

function createTestServer(overrides = {}) {
  return createServer({
    ...getConfig(),
    logger: false,
    ...overrides
  });
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve(`http://127.0.0.1:${address.port}`);
    });
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) {
        reject(error);
        return;
      }

      resolve();
    });
  });
}

test("blocks private and loopback IP addresses", () => {
  assert.equal(isBlockedIp("127.0.0.1"), true);
  assert.equal(isBlockedIp("10.1.2.3"), true);
  assert.equal(isBlockedIp("172.16.0.1"), true);
  assert.equal(isBlockedIp("192.168.1.1"), true);
  assert.equal(isBlockedIp("169.254.169.254"), true);
  assert.equal(isBlockedIp("8.8.8.8"), false);
});

test("parses only http and https target URLs", () => {
  assert.equal(parseTargetUrl("https://example.com/path").href, "https://example.com/path");
  assert.throws(() => parseTargetUrl("ftp://example.com/file"), /Only http and https/);
  assert.throws(() => parseTargetUrl("https://user:pass@example.com/file"), /Credentials/);
});

test("parses DNS retry configuration", () => {
  const config = getConfig({
    DNS_LOOKUP_ATTEMPTS: "4",
    DNS_RETRY_DELAY_MS: "250"
  });

  assert.equal(config.dnsLookupAttempts, 4);
  assert.equal(config.dnsRetryDelayMs, 250);
});

test("serves health check", async () => {
  const server = createTestServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/healthz`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
  } finally {
    await close(server);
  }
});

test("rejects missing target URL", async () => {
  const server = createTestServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy`);
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), {
      error: "Missing url query parameter",
      code: "missing_url"
    });
  } finally {
    await close(server);
  }
});

test("rejects unsupported methods", async () => {
  const server = createTestServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent("https://example.com")}`, {
      method: "OPTIONS"
    });
    assert.equal(response.status, 405);
    assert.deepEqual(await response.json(), {
      error: "Method not allowed",
      code: "method_not_allowed"
    });
  } finally {
    await close(server);
  }
});

test("accepts POST and reaches the SSRF stage", async () => {
  const server = createTestServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent("http://127.0.0.1/")}`, {
      method: "POST",
      body: "username=alice&password=secret",
      headers: { "content-type": "application/x-www-form-urlencoded" }
    });
    assert.equal(response.status, 403);
    assert.deepEqual(await response.json(), {
      error: "Target IP address is not allowed",
      code: "blocked_target"
    });
  } finally {
    await close(server);
  }
});

test("rejects loopback target URLs", async () => {
  const server = createTestServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent("http://127.0.0.1/")}`);
    assert.equal(response.status, 403);
    assert.deepEqual(await response.json(), {
      error: "Target IP address is not allowed",
      code: "blocked_target"
    });
  } finally {
    await close(server);
  }
});

test("emits structured request logs", async () => {
  const logs = [];
  const server = createTestServer({
    logger: (entry) => logs.push(entry)
  });
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy`);
    assert.equal(response.status, 400);
    await response.text();

    assert.equal(logs.length, 1);
    assert.equal(logs[0].event, "finish");
    assert.equal(logs[0].method, "GET");
    assert.equal(logs[0].path, "/proxy");
    assert.equal(logs[0].statusCode, 400);
    assert.equal(logs[0].errorCode, "missing_url");
    assert.equal(logs[0].targetUrl, "");
    assert.equal(typeof logs[0].requestId, "string");
    assert.equal(typeof logs[0].durationMs, "number");
    assert.equal(typeof logs[0].bytesSent, "number");
  } finally {
    await close(server);
  }
});

test("infers relative target URLs from proxy referer", async () => {
  const logs = [];
  const server = createTestServer({
    logger: (entry) => logs.push(entry)
  });
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/api/v0/client/settings?x=1`, {
      headers: {
        referer: `${baseUrl}/proxy?url=${encodeURIComponent("http://127.0.0.1/sign_in")}`
      }
    });

    assert.equal(response.status, 403);
    assert.deepEqual(await response.json(), {
      error: "Target IP address is not allowed",
      code: "blocked_target"
    });
    assert.equal(logs.length, 1);
    assert.equal(logs[0].path, "/api/v0/client/settings");
    assert.equal(logs[0].targetUrl, "http://127.0.0.1/api/v0/client/settings?x=1");
    assert.equal(logs[0].targetHost, "127.0.0.1");
    assert.equal(logs[0].errorCode, "blocked_target");
  } finally {
    await close(server);
  }
});

test("rewrites HTML resource attributes through the proxy", () => {
  const html = [
    '<link href="/assets/app.css">',
    '<script src="https://cdn.example.com/app.js"></script>',
    '<form action="../submit"></form>',
    '<img srcset="/small.png 1x, /large.png 2x">',
    '<div style="background:url(../bg.png)"></div>',
    '<a href="#section">section</a>',
    '<a href="mailto:test@example.com">mail</a>'
  ].join("");

  const rewritten = rewriteHtml(html, new URL("https://example.com/docs/page.html"));

  assert.match(rewritten, /href="\/proxy\?url=https%3A%2F%2Fexample\.com%2Fassets%2Fapp\.css"/);
  assert.match(rewritten, /src="\/proxy\?url=https%3A%2F%2Fcdn\.example\.com%2Fapp\.js"/);
  assert.match(rewritten, /action="\/proxy\?url=https%3A%2F%2Fexample\.com%2Fsubmit"/);
  assert.match(rewritten, /\/proxy\?url=https%3A%2F%2Fexample\.com%2Fsmall\.png 1x/);
  assert.match(rewritten, /url\(\/proxy\?url=https%3A%2F%2Fexample\.com%2Fbg\.png\)/);
  assert.match(rewritten, /href="#section"/);
  assert.match(rewritten, /href="mailto:test@example.com"/);
});

test("rewrites CSS URLs through the proxy", () => {
  const css = [
    '@import "./theme.css";',
    "body { background: url('../img/bg.png'); }",
    "span { background: url(data:image/png;base64,abc); }"
  ].join("\n");

  const rewritten = rewriteCss(css, new URL("https://example.com/assets/app.css"));

  assert.match(rewritten, /@import "\/proxy\?url=https%3A%2F%2Fexample\.com%2Fassets%2Ftheme\.css"/);
  assert.match(rewritten, /url\('\/proxy\?url=https%3A%2F%2Fexample\.com%2Fimg%2Fbg\.png'\)/);
  assert.match(rewritten, /url\(data:image\/png;base64,abc\)/);
});

test("forwards cookie and authorization request headers", () => {
  const headers = sanitizeRequestHeaders({
    Host: "evil.example",
    Cookie: "session=abc",
    Authorization: "Bearer token",
    "X-Custom": "keep-me",
    Connection: "close"
  });

  assert.equal(headers.Host, undefined);
  assert.equal(headers.host, undefined);
  assert.equal(headers.Cookie, "session=abc");
  assert.equal(headers.Authorization, "Bearer token");
  assert.equal(headers["X-Custom"], "keep-me");
  assert.equal(headers.Connection, undefined);
  assert.equal(headers["accept-encoding"], "identity");
});

test("forwards set-cookie response headers", () => {
  const headers = sanitizeResponseHeaders({
    "Content-Type": "text/html",
    "Set-Cookie": ["session=abc; HttpOnly", "tracker=xyz"],
    "Content-Security-Policy": "default-src 'none'",
    "Transfer-Encoding": "chunked"
  });

  assert.deepEqual(headers["Set-Cookie"], ["session=abc; HttpOnly", "tracker=xyz"]);
  assert.equal(headers["Content-Type"], "text/html");
  assert.equal(headers["Content-Security-Policy"], undefined);
  assert.equal(headers["Transfer-Encoding"], undefined);
});

test("buffers request body with a size limit", async () => {
  const { Readable } = require("node:stream");

  const postReq = Readable.from([Buffer.from("hello=world")]);
  postReq.method = "POST";
  const body = await readRequestBody(postReq, 1024);
  assert.equal(body.toString(), "hello=world");

  const getReq = Readable.from([Buffer.from("ignored")]);
  getReq.method = "GET";
  assert.equal(await readRequestBody(getReq, 1024), null);

  const bigReq = Readable.from([Buffer.alloc(2048)]);
  bigReq.method = "POST";
  await assert.rejects(
    () => readRequestBody(bigReq, 1024),
    (error) => error.code === "request_too_large" && error.statusCode === 413
  );
});
