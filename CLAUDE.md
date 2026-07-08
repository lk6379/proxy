# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
npm start              # run the server (node src/server.js), listens on 127.0.0.1:$PORT
npm test               # run the test suite (node --test, picks up test/**/*.test.js)
node --test test/proxy.test.js                        # run a single test file
node --test --test-name-pattern="rewrites HTML"       # run tests matching a name
docker compose up -d --build                          # build and run the container
```

No build step, no dependencies, no lint config. The project is pure Node.js stdlib (CommonJS). Requires Node `>=18` (uses global `fetch` and `node:test`); the Docker image is `node:22-alpine`.

## Architecture

Entry point [src/server.js](src/server.js) is a thin bootstrap: it calls `getConfig()` + `createServer()` from [src/proxy.js](src/proxy.js) and wires `SIGINT`/`SIGTERM` to `server.close()`. **All logic lives in `src/proxy.js`** — keep it that way; the test suite imports only from there.

### Request flow (`createServer` → `proxyRequest`)

- `createServer` routes `/healthz` (returns `{ok:true}`) and `/proxy`. Non-`/proxy` paths can also be proxied via `Referer` inference. Supported methods are `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, and `OPTIONS`.
- Non-`/proxy` paths can still be proxied when the request has a `Referer` pointing to `/proxy?url=...` or to a remembered local path such as `/sign_in`; `inferTargetUrlFromReferer` resolves the local path against the proxied upstream URL. This is for browser-triggered relative assets/API calls and history-style SPAs.
- `proxyRequest(req, res, config)` is the core pipeline:
  1. `parseTargetUrl` — validates the `?url=` param (must be `http`/`https`, no embedded credentials, must have a hostname). Throws `HttpError` with a status code on failure.
  2. `requestUpstream` — opens the upstream connection, forwarding request bodies for body-capable methods. `GET`/`HEAD` redirects are followed recursively up to `config.maxRedirects`; other redirect responses are returned to the browser with a rewritten `Location`.
  3. `CookieJar` stores upstream `Set-Cookie` values server-side. Browser `Cookie` headers are stripped and replaced with matching upstream cookies from the jar.
  4. `sanitizeResponseHeaders` strips hop-by-hop headers plus `content-security-policy*` and `set-cookie*`; `rewriteLocationHeader` rewrites redirect targets through `/proxy?url=...`.
  5. `PathTargetMap` remembers proxied page paths to their upstream origin so local history paths can continue to resolve.
  6. Branch: **rewrite path** or **stream path** (see below).
- `HttpError` is the canonical error type — it carries a `statusCode` and stable `code` that `sendError` turns into a JSON response. Non-`HttpError` exceptions become `500` with `internal_error`.

### Logging and request ids

Every request gets an `x-request-id` header and exactly one structured JSON log line on response `finish` or `close`. The log entry includes request id, method, local path, target URL/host, status code, duration, bytes sent, remote address, and error code. Tests can disable logs by passing `logger: false` in the config; production defaults to stdout via `console.log(JSON.stringify(entry))`.

### Two response paths

The proxy either **buffers and rewrites** or **streams verbatim**, decided by `shouldRewriteBody`:

- **Rewrite path** (`GET` + `identity` encoding + `text/html` or `text/css`): the whole body is collected via `collectResponseBody` (enforcing `MAX_BYTES`), run through `rewriteHtml`/`rewriteCss` to reroute links through `/proxy?url=…`, then sent with a recomputed `content-length`. HTML also receives a small runtime patch for dynamic `fetch`, `XMLHttpRequest`, `EventSource`, `WebSocket`, DOM resource attributes such as `script.src`/`iframe.src`/`img.src`, and history URLs. Hosts in `DIRECT_HOSTS` are intentionally left unproxied, which preserves real origins for third-party login widgets such as WeChat QR login. Because rewriting changes byte length, the original `content-length` is always deleted and replaced here.
- **Stream path** (everything else, including all `HEAD`, non-`GET` responses, and any non-rewritable content type): `pipeline(upstreamRes, res)` streams chunks straight to the client. A `transferred` counter destroys both streams if the response exceeds `MAX_BYTES` mid-flight.

### WebSocket proxying

`createServer` attaches an `upgrade` handler. The handler resolves the same target URL rules as normal requests, reuses SSRF protection and cookie jar headers, opens an upstream HTTP(S) upgrade request, writes the upstream `101` response back to the browser, then pipes both sockets. This helps QR-code login flows that use WebSocket status channels.

### SSRF protection (security-critical — do not regress)

This is the most important invariant in the codebase. `resolvePublicAddress` resolves the target hostname via `dns.lookup` and filters every returned address through `isBlockedIp`, which blocks loopback, private, link-local, carrier-grade NAT (`100.64/10`), multicast, and IPv6 local ranges. Critically, the verified address is then **pinned** by passing a custom `lookup` callback into `http(s).request` — the connection goes to the address that passed the check, not whatever DNS returns moments later. This defends against DNS rebinding / TOCTOU. When touching this code, preserve both the pre-flight filter *and* the pinned `lookup`; either alone is insufficient.

Additional hardening, all intentional: request headers drop hop-by-hop + browser `cookie` + `host` (then sets `host` to the target); `origin` and proxied `referer` are rewritten for the upstream target; `accept-encoding` is forced to `identity` so the rewrite path can parse the body; `MAX_BYTES` caps both buffered and streamed responses.

### Configuration

All config comes from env vars via `getConfig`, parsed with `parsePositiveInteger` (invalid/empty values silently fall back to defaults, never throw): `PORT` (6000), `MAX_BYTES` (1 GiB), `REQUEST_TIMEOUT_MS` (30000), `MAX_REDIRECTS` (5), `DNS_LOOKUP_ATTEMPTS` (3), `DNS_RETRY_DELAY_MS` (100), `DNS_SERVERS` (`1.1.1.1,8.8.8.8,223.5.5.5,119.29.29.29`, empty string disables fallback DNS), `DIRECT_HOSTS` (`open.weixin.qq.com,res.wx.qq.com`, empty string disables direct-host bypass). `getConfig` and `createServer` both accept an optional arg, which is how the tests inject config and how `server.js` shares one config instance.

### Deployment

`compose.yaml` maps host port `80` → container `6000` (the README's "configuration" prose is out of date with this mapping — trust the compose file). The `Dockerfile` runs as the non-root `node` user and copies only `package.json` + `src/` (`test/` is excluded via `.dockerignore`).
