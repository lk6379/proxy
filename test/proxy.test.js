"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes } = require("node:crypto");
const http = require("node:http");
const net = require("node:net");
const { test } = require("node:test");

const {
  createServer,
  getConfig,
  isBlockedIp,
  parseTargetUrl,
  rewriteCss,
  rewriteHtml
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

function requestWithMethod(url, method) {
  return new Promise((resolve, reject) => {
    const request = http.request(url, { method }, (response) => {
      const chunks = [];

      response.on("data", (chunk) => {
        chunks.push(chunk);
      });

      response.on("end", () => {
        resolve({
          statusCode: response.statusCode,
          body: Buffer.concat(chunks).toString("utf8")
        });
      });
    });

    request.on("error", reject);
    request.end();
  });
}

function readUntil(socket, marker) {
  return new Promise((resolve, reject) => {
    let output = "";

    socket.on("data", (chunk) => {
      output += chunk.toString("latin1");
      if (output.includes(marker)) {
        resolve(output);
      }
    });

    socket.on("error", reject);
    socket.on("end", () => resolve(output));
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
    DNS_RETRY_DELAY_MS: "250",
    DNS_SERVERS: "1.1.1.1, 8.8.8.8"
  });

  assert.equal(config.dnsLookupAttempts, 4);
  assert.equal(config.dnsRetryDelayMs, 250);
  assert.deepEqual(config.dnsServers, ["1.1.1.1", "8.8.8.8"]);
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
    const response = await requestWithMethod(
      `${baseUrl}/proxy?url=${encodeURIComponent("https://example.com")}`,
      "TRACE"
    );
    assert.equal(response.statusCode, 405);
    assert.deepEqual(JSON.parse(response.body), {
      error: "Unsupported HTTP method",
      code: "method_not_allowed"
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
  assert.match(rewritten, /data-proxy-runtime/);
  assert.match(rewritten, /HTMLScriptElement/);
  assert.match(rewritten, /setAttribute/);
  assert.match(rewritten, /WxLogin/);
  assert.match(rewritten, /redirect_uri/);
  assert.match(rewritten, /a\.host===location\.host/);
  assert.match(rewritten, /a\.pathname===c\.proxyPath/);
  assert.match(rewritten, /sendBeacon/);
  assert.match(rewritten, /location\.pathname===c\.proxyPath/);
  assert.match(rewritten, /history\.replaceState\(history\.state,document\.title,iu\.pathname\+iu\.search\+iu\.hash\)/);
  assert.match(rewritten, /data-proxy-navigation/);
  assert.match(rewritten, /addEventListener\("click"/);
  assert.match(rewritten, /requestSubmit/);
});

test("leaves direct third-party login hosts unproxied", () => {
  const html = [
    '<script src="https://res.wx.qq.com/connect/zh_CN/htmledition/js/wxLogin.js"></script>',
    '<iframe src="https://open.weixin.qq.com/connect/qrconnect?appid=x"></iframe>',
    '<script src="https://cdn.example.com/app.js"></script>'
  ].join("");

  const rewritten = rewriteHtml(html, new URL("https://chat.deepseek.com/sign_in"));

  assert.match(rewritten, /src="https:\/\/res\.wx\.qq\.com\/connect\/zh_CN\/htmledition\/js\/wxLogin\.js"/);
  assert.match(rewritten, /src="https:\/\/open\.weixin\.qq\.com\/connect\/qrconnect\?appid=x"/);
  assert.match(rewritten, /src="\/proxy\?url=https%3A%2F%2Fcdn\.example\.com%2Fapp\.js"/);
  assert.match(rewritten, /"directHosts":\["open\.weixin\.qq\.com","res\.wx\.qq\.com"\]/);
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

test("proxies login POSTs with server-side cookies and rewritten redirects", async () => {
  let loginBody = "";
  let dashboardCookie = "";
  const upstream = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/login") {
      req.on("data", (chunk) => {
        loginBody += chunk;
      });

      req.on("end", () => {
        res.writeHead(302, {
          location: "/dashboard",
          "set-cookie": "session=abc123; Path=/; HttpOnly"
        });
        res.end();
      });
      return;
    }

    if (req.method === "GET" && req.url === "/dashboard") {
      dashboardCookie = req.headers.cookie || "";
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<h1>dashboard</h1>");
      return;
    }

    res.writeHead(404);
    res.end("missing");
  });

  const upstreamBaseUrl = await listen(upstream);
  const upstreamPort = new URL(upstreamBaseUrl).port;
  const server = createTestServer({
    resolveAddress: () => ({ address: "127.0.0.1", family: 4 })
  });
  const baseUrl = await listen(server);

  try {
    const loginTarget = `http://public.test:${upstreamPort}/login`;
    const loginResponse = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent(loginTarget)}`, {
      method: "POST",
      body: "username=a&password=b",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: baseUrl,
        referer: `${baseUrl}/proxy?url=${encodeURIComponent(loginTarget)}`
      },
      redirect: "manual"
    });

    assert.equal(loginResponse.status, 302);
    assert.equal(loginResponse.headers.get("set-cookie"), null);
    assert.equal(
      loginResponse.headers.get("location"),
      `/proxy?url=${encodeURIComponent(`http://public.test:${upstreamPort}/dashboard`)}`
    );

    const dashboardResponse = await fetch(`${baseUrl}${loginResponse.headers.get("location")}`);
    assert.equal(dashboardResponse.status, 200);
    assert.match(await dashboardResponse.text(), /<h1>dashboard<\/h1>/);
    assert.equal(loginBody, "username=a&password=b");
    assert.equal(dashboardCookie, "session=abc123");
  } finally {
    await close(server);
    await close(upstream);
  }
});

test("maps history-style local paths back to the upstream origin", async () => {
  let qrRequestUrl = "";
  const upstream = http.createServer((req, res) => {
    if (req.url === "/sign_in") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<html><head></head><body>sign in</body></html>");
      return;
    }

    if (req.url === "/api/qr-code") {
      qrRequestUrl = req.url;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ qr: "ok" }));
      return;
    }

    res.writeHead(404);
    res.end("missing");
  });

  const upstreamBaseUrl = await listen(upstream);
  const upstreamPort = new URL(upstreamBaseUrl).port;
  const server = createTestServer({
    resolveAddress: () => ({ address: "127.0.0.1", family: 4 })
  });
  const baseUrl = await listen(server);

  try {
    const pageTarget = `http://public.test:${upstreamPort}/sign_in`;
    const pageResponse = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent(pageTarget)}`);
    assert.equal(pageResponse.status, 200);
    assert.match(await pageResponse.text(), /data-proxy-runtime/);

    const qrResponse = await fetch(`${baseUrl}/api/qr-code`, {
      headers: {
        referer: `${baseUrl}/sign_in`
      }
    });

    assert.equal(qrResponse.status, 200);
    assert.deepEqual(await qrResponse.json(), { qr: "ok" });
    assert.equal(qrRequestUrl, "/api/qr-code");
  } finally {
    await close(server);
    await close(upstream);
  }
});

test("normalizes local proxy target URLs from proxied pages", async () => {
  let filterRequestUrl = "";
  const upstream = http.createServer((req, res) => {
    if (req.url === "/dashboard") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<html><head></head><body>dashboard</body></html>");
      return;
    }

    if (req.url === "/conduit/filter") {
      filterRequestUrl = req.url;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    res.writeHead(404);
    res.end("missing");
  });

  const upstreamBaseUrl = await listen(upstream);
  const upstreamPort = new URL(upstreamBaseUrl).port;
  const server = createTestServer({
    resolveAddress: () => ({ address: "127.0.0.1", family: 4 })
  });
  const baseUrl = await listen(server);

  try {
    const pageTarget = `http://public.test:${upstreamPort}/dashboard`;
    const pageResponse = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent(pageTarget)}`);
    assert.equal(pageResponse.status, 200);
    await pageResponse.text();

    const localTarget = "http://127.0.0.1/conduit/filter";
    const filterResponse = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent(localTarget)}`, {
      headers: {
        referer: `${baseUrl}/proxy?url=${encodeURIComponent(pageTarget)}`
      }
    });

    assert.equal(filterResponse.status, 200);
    assert.deepEqual(await filterResponse.json(), { ok: true });
    assert.equal(filterRequestUrl, "/conduit/filter");
  } finally {
    await close(server);
    await close(upstream);
  }
});

test("proxies WebSocket upgrade requests", async () => {
  let upstreamSocket;
  const upstream = http.createServer();
  upstream.on("upgrade", (req, socket) => {
    upstreamSocket = socket;
    const accept = createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");

    socket.write([
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
      "\r\n"
    ].join("\r\n"));
  });

  const upstreamBaseUrl = await listen(upstream);
  const upstreamPort = new URL(upstreamBaseUrl).port;
  const server = createTestServer({
    resolveAddress: () => ({ address: "127.0.0.1", family: 4 })
  });
  const baseUrl = await listen(server);
  const proxyUrl = new URL(baseUrl);
  const target = `http://public.test:${upstreamPort}/socket`;
  const socket = net.createConnection(Number(proxyUrl.port), proxyUrl.hostname);

  try {
    const key = randomBytes(16).toString("base64");
    socket.write([
      `GET /proxy?url=${encodeURIComponent(target)} HTTP/1.1`,
      `Host: ${proxyUrl.host}`,
      "Connection: Upgrade",
      "Upgrade: websocket",
      `Sec-WebSocket-Key: ${key}`,
      "Sec-WebSocket-Version: 13",
      "\r\n"
    ].join("\r\n"));

    const response = await readUntil(socket, "\r\n\r\n");
    assert.match(response, /^HTTP\/1\.1 101 Switching Protocols/i);
    assert.match(response, /sec-websocket-accept:/i);
  } finally {
    socket.destroy();
    if (upstreamSocket) {
      upstreamSocket.destroy();
    }
    await close(server);
    await close(upstream);
  }
});
