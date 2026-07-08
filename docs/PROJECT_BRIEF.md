# 项目说明

## 项目目的

本项目是一个轻量级 URL 代理服务，主要面向个人或小团队自托管使用。
它的核心目标是：让用户可以通过自己的服务器访问公开 Web 资源，访问
形式保持简单：

```text
http://server/proxy?url=https%3A%2F%2Fexample.com%2Fpath
```

当前最直接的使用场景是：通过云服务器代理公开的 GitHub 页面、资源和
下载内容。但项目本身设计为通用代理服务：只要目标是公开的 `http://`
或 `https://` URL，并且通过内置网络检查，就可以被代理。

## 解决的问题

- 提供一个统一 HTTP 入口，通过用户自己的服务器抓取公开远程 URL。
- 让大文件下载、公开网页访问等场景可以通过同一个部署目标处理。
- 避免为了简单访问场景配置浏览器全局代理或 VPN。
- 对常见 HTML 和 CSS 资源链接做重写，让被代理页面的样式、脚本、图片、
  字体和 CSS import 继续通过本代理加载。
- 保持第一版部署尽量简单：只依赖 Node.js 标准库、Docker Compose 和一个
  HTTP 端口。

## 最终目标

项目最终应发展成一个实用的自托管 Web 代理服务，具备以下能力：

- 通过 `/proxy?url=...` 代理公开 `http://` 和 `https://` 资源。
- 对静态页面和中等复杂度动态页面提供可用的浏览体验，重点支持 GitHub
  公开页面。
- 对大文件和二进制资源保持流式转发，避免整文件读入内存。
- 重写常见 HTML、CSS、重定向和资源 URL，让页面资源继续走代理。
- 提供清晰的运行配置，包括超时、最大响应大小、重定向次数、日志和部署
  端口。
- 可以很容易地通过 Docker Compose 部署到 VPS。
- 让后续人类开发者和 AI 开发者都能快速理解项目边界和演进方向。


## 当前能力

- `GET /proxy?url=...`
- `HEAD /proxy?url=...`
- 支持 `POST`、`PUT`、`PATCH`、`DELETE` 和 `OPTIONS` 请求代理。
- 支持请求体转发，可处理简单表单登录和 JSON API 请求。
- `GET /healthz`
- 支持 HTTP 和 HTTPS 上游目标。
- 支持按配置限制次数的重定向跟随。
- 支持最大响应大小限制，且流式响应也会被限制。
- 支持请求超时配置。
- 支持 DNS 查询重试和可配置兜底 DNS 服务器，降低 Docker 内部 DNS 偶发失败的影响。
- 错误响应包含稳定的 `code` 字段，便于排查和自动化处理。
- 每个请求都会输出一行结构化 JSON 日志，便于通过 `docker logs` 排查问题。
- DNS 解析后会拦截私有、内网、本地和 link-local 地址。
- 上游请求会固定使用已经通过检查的解析地址，降低 DNS rebinding 风险。
- 浏览器请求头中的 `Cookie` 会被替换为服务端 Cookie Jar 中匹配的上游
  Cookie。
- 响应头会剥离 `Set-Cookie` 和 Content Security Policy 相关头。
- 对常见 HTML 资源属性做 best-effort 重写。
- 对 CSS `url(...)` 和 `@import` 做 best-effort 重写。
- 对上游 `Location` 跳转响应头做重写，让浏览器继续留在代理入口下。
- 使用服务端内存 Cookie Jar 保存上游 `Set-Cookie`，后续同站请求自动带上
  匹配 Cookie。
- 对由代理页面触发的相对路径请求，可以通过 `Referer` 推断上游目标。
- 记录已访问页面的本地路径到上游 origin 的映射，让 `/sign_in` 这类前端
  history 路径可以继续回源。
- 向 HTML 注入轻量运行时补丁，代理常见动态 `fetch`、`XMLHttpRequest`、
  `EventSource`、`WebSocket`、动态 `script.src`/`iframe.src`/`img.src`
  等 DOM 资源 URL 和 history 导航 URL。
- 支持 `DIRECT_HOSTS` 直连例外，默认让微信登录相关域名保持真实 origin，
  以便二维码 iframe 和 postMessage 校验正常工作。
- 对第三方登录组件的 `redirect_uri` 做运行时修正，尽量把本地代理 origin
  还原为上游站点 origin。
- 支持 WebSocket upgrade 代理。
- 提供 Dockerfile 和 Compose 部署，默认映射宿主机 `80` 端口。
- 使用 Node.js 内置测试框架编写单元测试。

## 已知限制

- HTML 重写当前基于正则，是 best-effort，不是完整 HTML parser。
- JavaScript 运行时动态拼接出来的 URL 目前不会被重写。
- Referer 推断只能处理浏览器带有有效 `/proxy?url=...` Referer 的请求；
  直接刷新本地 `/sign_in`、`/api/...` 等路径仍然无法知道真实上游。
- 登录流程是 best-effort：简单 Cookie Session 可以工作，但复杂 OAuth、
  WebAuthn、验证码、强反爬和依赖浏览器特殊能力的登录仍然可能失败。
- 二维码登录是 best-effort：普通二维码图片/API、轮询、SSE、WebSocket
  状态通道有代理支持，但第三方 App 回调和强校验流程仍然可能失败。
- Cookie Jar 当前只保存在内存中，服务重启后登录态会丢失。
- 当前不支持为多个代理使用者隔离 Cookie Jar。
- 为了让代理后的资源正常加载，会剥离 CSP；这有利于浏览，但不等价于
  上游网站原本的安全模型。
- 流式响应不会被重写；只有 `text/html` 和 `text/css` 会被缓冲并重写。
- 当前没有缓存上游响应。

## 待开发任务

### 高优先级

- 增加集成测试。可以使用“本地 public-address 测试上游”，或重构 DNS
  解析逻辑，让代理行为不依赖外部网络也能测试。
- 针对 Referer 回源能力增加更完整的集成测试，覆盖 `/_next/...`、`/api/...`
  和页面内跳转。
- 继续优化日志字段，必要时补充 user agent、referer、上游 IP 和响应类型。
- 继续优化错误响应，必要时补充更细的错误上下文，但不要暴露敏感信息。
- 增加 VPS 部署指南，包括云安全组规则和 Docker Compose 命令。

### 中优先级

- 如果正则 HTML 重写变得脆弱，考虑引入真正的 HTML parser。
- 在有测试覆盖的前提下，支持更多懒加载资源属性，例如 `data-original`
  和一些框架特定资源字段。
- 增加可选响应缓存，用于稳定资源和下载内容。
- 增加可配置的目标 hostname allowlist 或 denylist。
- 增加应用层限速和基础滥用保护。
- 增加可选 request id，并写入日志。
- 支持上游压缩响应：必要时解压、重写、再压缩。

### 低优先级

- 增加一个简单状态页，说明如何使用代理入口。
- 增加 Docker 镜像发布工作流。
- 增加 Nginx/Caddy HTTPS 终止配置示例。
- 增加大文件流式转发和 HTML 重写性能 benchmark。
- 启动时输出配置校验结果。

## 给 AI 开发者的协作流程

如果使用 AI coding agent 继续开发本项目，建议遵循以下流程：

1. 修改代码前先阅读 `README.md`、`CLAUDE.md` 和本文档。
2. 核心代理逻辑默认保留在 `src/proxy.js`；只有在确实能降低复杂度时才拆分
   模块。
3. 保持 SSRF 防护不倒退：先解析目标 DNS，拒绝本地和私有地址，再在真实
   上游请求中固定使用已检查通过的地址。
4. 每次行为变更都要新增或更新测试。
5. 提交或交付前运行 `npm test`。
6. 如果修改部署文件，运行 `docker compose config`；Docker 可用时，继续
   运行 `docker compose up -d --build` 并检查 `/healthz`。
7. 对已知限制要明确写出来，不要假装已经完整支持。

## 重大功能的验收标准

一个较大的功能在合并前，应至少满足：

- 行为有测试覆盖。
- 没有削弱私有、本地和内网 IP 拦截。
- 大文件二进制响应仍然保持流式转发，不被整文件缓冲。
- HTML/CSS 重写不会破坏 anchor、`mailto:`、`data:` 等非 HTTP URL。
- Docker 部署仍能启动，并显示 healthy。
- 如果用户可见行为发生变化，更新 `README.md` 或本文档。
