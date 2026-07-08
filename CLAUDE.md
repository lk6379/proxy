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

- `createServer` routes exactly two paths: `/healthz` (returns `{ok:true}`) and `/proxy`. Anything else is a 404. Accepted methods: `GET`/`HEAD`/`POST`/`PUT`/`PATCH`/`DELETE` (others return `405 method_not_allowed`).
- Non-`/proxy` paths can still be proxied when the request has a `Referer` pointing to `/proxy?url=...`; `inferTargetUrlFromReferer` resolves the local path against the proxied upstream URL. This is for browser-triggered relative assets/API calls.
- `proxyRequest(req, res, config)` is the core pipeline:
  1. `parseTargetUrl` — validates the `?url=` param (must be `http`/`https`, no embedded credentials, must have a hostname). Throws `HttpError` with a status code on failure.
  2. `readRequestBody` — for non-`GET`/`HEAD` methods, buffers the request body (enforcing `MAX_BYTES`, throwing `413 request_too_large` on overflow).
  3. `requestUpstream` — opens the upstream connection, forwards the buffered body on the first request only (redirects drop the body, like HTTP `303`), following redirects recursively up to `config.maxRedirects`.
  4. `sanitizeResponseHeaders` strips hop-by-hop headers plus `content-security-policy*`. `Set-Cookie` is intentionally forwarded to support login.
  5. Branch: **rewrite path** or **stream path** (see below).
- `HttpError` is the canonical error type — it carries a `statusCode` and stable `code` that `sendError` turns into a JSON response. Non-`HttpError` exceptions become `500` with `internal_error`.

### Logging and request ids

Every request gets an `x-request-id` header and exactly one structured JSON log line on response `finish` or `close`. The log entry includes request id, method, local path, target URL/host, status code, duration, bytes sent, remote address, and error code. Tests can disable logs by passing `logger: false` in the config; production defaults to stdout via `console.log(JSON.stringify(entry))`.

### Two response paths

The proxy either **buffers and rewrites** or **streams verbatim**, decided by `shouldRewriteBody`:

- **Rewrite path** (`GET` or `POST` + `identity` encoding + `text/html` or `text/css`): the whole body is collected via `collectResponseBody` (enforcing `MAX_BYTES`), run through `rewriteHtml`/`rewriteCss` to reroute links through `/proxy?url=…`, then sent with a recomputed `content-length`. Because rewriting changes byte length, the original `content-length` is always deleted and replaced here.
- **Stream path** (everything else, including all `HEAD` and any non-rewritable content type): `pipeline(upstreamRes, res)` streams chunks straight to the client. A `transferred` counter destroys both streams if the response exceeds `MAX_BYTES` mid-flight.

### SSRF protection (security-critical — do not regress)

This is the most important invariant in the codebase. `resolvePublicAddress` resolves the target hostname via `dns.lookup` and filters every returned address through `isBlockedIp`, which blocks loopback, private, link-local, carrier-grade NAT (`100.64/10`), multicast, and IPv6 local ranges. Critically, the verified address is then **pinned** by passing a custom `lookup` callback into `http(s).request` — the connection goes to the address that passed the check, not whatever DNS returns moments later. This defends against DNS rebinding / TOCTOU. When touching this code, preserve both the pre-flight filter *and* the pinned `lookup`; either alone is insufficient.

Additional hardening, all intentional: request headers drop hop-by-hop + `host` (then sets `host` to the target); `cookie` and `authorization` are intentionally **forwarded** to support login flows (a user-authorized relaxation — see README "Login Support"; do not re-add the stripping without explicit ask); `accept-encoding` is forced to `identity` so the rewrite path can parse the body; `MAX_BYTES` caps buffered/streamed responses and request bodies.

### Configuration

All config comes from env vars via `getConfig`, parsed with `parsePositiveInteger` (invalid/empty values silently fall back to defaults, never throw): `PORT` (6000), `MAX_BYTES` (1 GiB), `REQUEST_TIMEOUT_MS` (30000), `MAX_REDIRECTS` (5), `DNS_LOOKUP_ATTEMPTS` (3), `DNS_RETRY_DELAY_MS` (100). `getConfig` and `createServer` both accept an optional arg, which is how the tests inject config and how `server.js` shares one config instance.

### Deployment

`compose.yaml` maps host port `80` → container `6000` (the README's "configuration" prose is out of date with this mapping — trust the compose file). The `Dockerfile` runs as the non-root `node` user and copies only `package.json` + `src/` (`test/` is excluded via `.dockerignore`).
