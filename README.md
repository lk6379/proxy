# proxy

Minimal URL proxy service for personal use.

## Usage

```bash
npm install
npm start
```

Proxy a URL:

```text
http://127.0.0.1:6000/proxy?url=https%3A%2F%2Fexample.com%2Ffile.zip
```

Health check:

```text
http://127.0.0.1:6000/healthz
```

## Docker

Build and run with Docker Compose:

```bash
docker compose up -d --build
```

The Compose file maps host port `80` to container port `6000`, so the service
is available on the host's HTTP port. Use your cloud security group or firewall
to restrict access.

Check status:

```bash
docker compose ps
curl http://127.0.0.1/healthz
```

Stop:

```bash
docker compose down
```

## Configuration

Environment variables:

| Name | Default | Description |
| --- | ---: | --- |
| `PORT` | `6000` | Listen port |
| `MAX_BYTES` | `1073741824` | Maximum upstream response size |
| `REQUEST_TIMEOUT_MS` | `30000` | Upstream timeout |
| `MAX_REDIRECTS` | `5` | Maximum followed redirects |
| `DNS_LOOKUP_ATTEMPTS` | `3` | DNS lookup attempts before returning `dns_failed` |
| `DNS_RETRY_DELAY_MS` | `100` | Base delay between DNS lookup retries |
| `DNS_SERVERS` | `1.1.1.1,8.8.8.8,223.5.5.5,119.29.29.29` | Comma-separated fallback DNS servers used when system DNS lookup fails; set to an empty string to disable fallback DNS |
| `DIRECT_HOSTS` | `open.weixin.qq.com,res.wx.qq.com` | Comma-separated hosts that should not be rewritten through the proxy, useful for third-party login iframes that require their real origin |

## Behavior

- Supports `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, and `OPTIONS`.
- Supports only `http://` and `https://` targets.
- Returns JSON errors with stable `code` values.
- Adds an `x-request-id` response header to every request.
- Emits one structured JSON log line per request.
- Streams upstream responses instead of buffering whole files.
- Rewrites common HTML resource links through `/proxy?url=...`.
- Rewrites CSS `url(...)` and `@import` links through `/proxy?url=...`.
- Rewrites upstream redirect `Location` headers through `/proxy?url=...`.
- Infers same-origin relative requests from a `/proxy?url=...` `Referer` header.
- Remembers proxied page paths so history-style local URLs such as `/sign_in` can keep resolving back to the upstream site.
- Injects a small runtime patch into HTML pages to proxy common dynamic `fetch`, `XMLHttpRequest`, `EventSource`, `WebSocket`, DOM resource URLs such as dynamic `script.src`/`iframe.src`/`img.src`, and history navigation URLs.
- Leaves configured `DIRECT_HOSTS` untouched so third-party login widgets such as WeChat QR login can keep their real iframe/script origin.
- Normalizes third-party login `redirect_uri` values from the local proxy origin back to the upstream origin when possible.
- Proxies WebSocket upgrade requests.
- Follows redirects up to `MAX_REDIRECTS`.
- Stores upstream cookies in an in-memory server-side cookie jar and sends matching cookies on later upstream requests.
- Retries transient DNS lookup failures, then tries configured fallback DNS servers before returning `dns_failed`.
- Strips browser request `Cookie` headers and replaces them with cookies from the server-side cookie jar.
- Strips response `Set-Cookie` headers.
- Blocks loopback, private, link-local, carrier-grade NAT, multicast, and IPv6 local ranges.

## Web Page Proxy Limits

HTML and CSS rewriting is best-effort. It handles common static links such as
`href`, `src`, `action`, `srcset`, inline `style`, `<style>`, CSS `url(...)`,
and CSS `@import`.

It does not fully emulate a browser-side reverse proxy. Complex sites can still
break when they build URLs in JavaScript, use strict client-side security
checks, use WebSockets, depend on browser-only authentication APIs, or fetch
APIs from runtime-generated URLs.

Login flows are best-effort. The proxy supports form/API request bodies,
server-side cookies, and rewritten redirects, which is enough for simple
cookie-backed logins. Sites that rely on WebAuthn, strict anti-bot checks,
complex OAuth flows, browser extension APIs, service workers, or heavily
obfuscated runtime-generated URLs can still fail.

QR-code login is also best-effort. Plain image/API QR codes, polling endpoints,
SSE, and WebSocket status channels have proxy support, but third-party app
callbacks and strict anti-bot checks can still break.

For requests such as `/api/...` or `/_next/...` that are triggered by a proxied
page, the proxy can infer the upstream origin from the request's `Referer`
header when that referer is a `/proxy?url=...` page. This improves dynamic pages
but does not make login flows or cookie-backed sessions fully supported.

## Error Responses

Error responses use JSON:

```json
{
  "error": "Missing url query parameter",
  "code": "missing_url"
}
```

Common error codes:

| Code | Meaning |
| --- | --- |
| `missing_url` | The `url` query parameter is missing |
| `invalid_url` | The target URL cannot be parsed |
| `credentials_not_allowed` | The target URL contains username/password credentials |
| `unsupported_protocol` | The target URL is not `http` or `https` |
| `blocked_target` | The target resolves to a private, local, or otherwise blocked IP range |
| `dns_failed` | The target hostname could not be resolved |
| `upstream_connect_failed` | The proxy could not connect to the upstream target |
| `upstream_timeout` | The upstream request timed out |
| `response_too_large` | The upstream response exceeded `MAX_BYTES` |
| `method_not_allowed` | The HTTP method is not supported |
| `not_found` | The local proxy path does not exist |

## Logs

Each request writes one JSON line to stdout, suitable for `docker logs`:

```json
{
  "requestId": "4a8f3e90-5d9b-4f88-9f3d-7af7fc22e2b6",
  "event": "finish",
  "method": "GET",
  "path": "/proxy",
  "targetUrl": "https://example.com/",
  "targetHost": "example.com",
  "statusCode": 200,
  "durationMs": 123.45,
  "bytesSent": 1024,
  "errorCode": "",
  "remoteAddress": "203.0.113.10"
}
```

## Example Nginx Reverse Proxy

If you want to put Nginx in front of the app instead of exposing the container
directly on port `80`, change `compose.yaml` ports to `127.0.0.1:6000:6000`,
then use this Nginx config:

```nginx
server {
    listen 80;
    server_name _;

    location /proxy {
        proxy_pass http://127.0.0.1:6000;
        proxy_http_version 1.1;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }

    location /healthz {
        proxy_pass http://127.0.0.1:6000;
    }
}
```
