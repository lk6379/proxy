# proxy

Minimal URL proxy service for personal use.

## Usage

```bash
npm install
npm start
```

Proxy a URL:

```text
http://127.0.0.1:3000/proxy?url=https%3A%2F%2Fexample.com%2Ffile.zip
```

Health check:

```text
http://127.0.0.1:3000/healthz
```

## Configuration

Environment variables:

| Name | Default | Description |
| --- | ---: | --- |
| `PORT` | `3000` | Listen port |
| `MAX_BYTES` | `1073741824` | Maximum upstream response size |
| `REQUEST_TIMEOUT_MS` | `30000` | Upstream timeout |
| `MAX_REDIRECTS` | `5` | Maximum followed redirects |

## Behavior

- Supports `GET` and `HEAD`.
- Supports only `http://` and `https://` targets.
- Streams upstream responses instead of buffering whole files.
- Follows redirects up to `MAX_REDIRECTS`.
- Strips request `Cookie` and `Authorization` headers.
- Strips response `Set-Cookie` headers.
- Blocks loopback, private, link-local, carrier-grade NAT, multicast, and IPv6 local ranges.

## Example Nginx Reverse Proxy

```nginx
server {
    listen 80;
    server_name _;

    location /proxy {
        proxy_pass http://127.0.0.1:3000;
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
        proxy_pass http://127.0.0.1:3000;
    }
}
```
