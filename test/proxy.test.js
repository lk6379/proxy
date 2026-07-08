"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");

const {
  createServer,
  isBlockedIp,
  parseTargetUrl
} = require("../src/proxy");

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

test("serves health check", async () => {
  const server = createServer();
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
  const server = createServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy`);
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: "Missing url query parameter" });
  } finally {
    await close(server);
  }
});

test("rejects unsupported methods", async () => {
  const server = createServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent("https://example.com")}`, {
      method: "POST"
    });
    assert.equal(response.status, 405);
  } finally {
    await close(server);
  }
});

test("rejects loopback target URLs", async () => {
  const server = createServer();
  const baseUrl = await listen(server);

  try {
    const response = await fetch(`${baseUrl}/proxy?url=${encodeURIComponent("http://127.0.0.1/")}`);
    assert.equal(response.status, 403);
  } finally {
    await close(server);
  }
});
