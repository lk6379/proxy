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

## Behavior

- Supports `GET` and `HEAD`.
- Supports only `http://` and `https://` targets.
- Streams upstream responses instead of buffering whole files.
- Rewrites common HTML resource links through `/proxy?url=...`.
- Rewrites CSS `url(...)` and `@import` links through `/proxy?url=...`.
- Follows redirects up to `MAX_REDIRECTS`.
- Strips request `Cookie` and `Authorization` headers.
- Strips response `Set-Cookie` headers.
- Blocks loopback, private, link-local, carrier-grade NAT, multicast, and IPv6 local ranges.

## Web Page Proxy Limits

HTML and CSS rewriting is best-effort. It handles common static links such as
`href`, `src`, `action`, `srcset`, inline `style`, `<style>`, CSS `url(...)`,
and CSS `@import`.

It does not fully emulate a browser-side reverse proxy. Complex sites can still
break when they build URLs in JavaScript, use strict client-side security
checks, depend on cookies/login state, use WebSockets, or fetch APIs from
runtime-generated URLs.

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
