<div align="center">

# Lazy Balancer V2

**基于 Caddy 的可视化负载均衡与 Web 安全网关，单容器交付**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)][license]
[![Image version](https://img.shields.io/docker/v/v55448330/lazy-balancer-v2.svg)][docker-hub]
[![Docker Pulls](https://img.shields.io/docker/pulls/v55448330/lazy-balancer-v2.svg)][docker-hub]
[![Platform](https://img.shields.io/badge/platform-linux%2Famd64%20%C2%B7%20arm64-lightgrey)](#快速开始)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Caddy](https://img.shields.io/badge/Caddy-v2.11-4052E0)](https://caddyserver.com)
[![Vue](https://img.shields.io/badge/Vue-3-4FC08D?logo=vuedotjs&logoColor=white)](https://vuejs.org)
[![Website](https://img.shields.io/badge/官网-www.lazybalancer.org-2563EB)](https://www.lazybalancer.org)

[English](README.en.md) · 简体中文

<img src="docs/screenshots/shot-threat.webp" alt="Lazy Balancer 安全威胁大屏" width="920">

</div>

## 简介

Lazy Balancer V2 把**反向代理 / 负载均衡 / WAF / 证书 / 多节点同步**收敛进一个自带可视化控制台的单容器：不需要手写 Caddyfile 或 nginx 配置，在网页上编排域名、上游、证书与安全策略，保存即生效。

官方镜像开箱即含全部组件，无外部依赖：

- 管理面板（Go + Gin + SQLite）与数据面 Caddy（xcaddy 定制构建）同容器运行，运行时仅 Alpine + Caddy，零第二运行时；
- OWASP CRS 规则库、IP2Region GeoIP 库、管理前端全部打进镜像；
- 数据库是配置的唯一事实来源，重启、升级不丢配置，面板「配置预览」可查看最终渲染出的 Caddy 配置；
- 支持 HTTP/3（QUIC），双架构镜像（linux/amd64 · linux/arm64），管理界面中文 / English 可切换。

## 截图

| | |
|---|---|
| <img src="docs/screenshots/shot-dashboard.webp" alt="仪表盘" width="440"> | <img src="docs/screenshots/shot-overview.webp" alt="安全总览" width="440"> |
| <img src="docs/screenshots/shot-policies.webp" alt="安全策略" width="440"> | <img src="docs/screenshots/shot-ruleset.webp" alt="规则集" width="440"> |
| <img src="docs/screenshots/shot-events.webp" alt="事件日志" width="440"> | <img src="docs/screenshots/shot-rules.webp" alt="负载均衡规则" width="440"> |
| <img src="docs/screenshots/shot-flow.webp" alt="规则处理流程" width="440"> | <img src="docs/screenshots/shot-certs.webp" alt="免费证书" width="440"> |
| <img src="docs/screenshots/shot-cluster.webp" alt="集群管理" width="440"> | <img src="docs/screenshots/shot-users.webp" alt="用户认证" width="440"> |
| <img src="docs/screenshots/shot-auditlog.webp" alt="操作日志" width="440"> | <img src="docs/screenshots/shot-login.webp" alt="登录页" width="440"> |

截图清单（页面路径与脱敏口径）见 [docs/screenshots/README.md](docs/screenshots/README.md)。

## 功能特性

### 负载均衡

- HTTP/HTTPS 反向代理与 TCP（L4）端口转发，TCP 规则可选 PROXY 协议透传真实客户端 IP；
- 上游加权轮询、Cookie 会话保持（NTLM 兼容形态）、动态 DNS 上游；
- 规则级健康检查，故障上游自动摘除与恢复；
- 路径级路由：按路径转发、静态直返、301 跳转。

### 安全防护

- **四阶段策略链**：信任名单（阶段 0）→ IP 访问控制（阶段 1：黑白名单 / GeoIP 地域拦截 / 威胁情报库引用）→ CC 防护（阶段 2）→ 内容防护 WAF（阶段 3），一条规则可绑定多条策略；
- **WAF 引擎**：Coraza v3 + OWASP CRS v4（检测 / 拦截模式），外加链式自定义规则（IP、路径等条件组合，支持模拟测试）；
- **CC 防护**：滑块 / JS 人机验证 + CC 异常检测（同 IP 请求突刺、4xx 比例、多 UA 会话）；
- **自动封禁**：按阈值计数模型自动封禁高频攻击来源，封禁自动过期；
- **威胁情报库**：内置中科大 / FireHOL / ET / NetAPI 恶意 IP 名单，定时自动更新；
- **爬虫豁免**：UA + 反向 DNS / 官方 IP 段验证真实搜索引擎与 AI 爬虫，配套官方爬虫地址库定时更新；
- **自定义拦截页**：按触发策略逐条归因，逐策略配置页面与状态码；
- **响应安全头**：CSP 管理（不管理 / 仅报告 / 强制执行）；
- **受信代理**：CDN / 前置代理场景还原真实客户端 IP，按受信网段 fail-closed 判定；
- **事件与总览**：安全事件日志、触发阶段与攻击类型分布、来源地域统计。

### 免费证书

- ACME DNS-01 自动签发与自动续期，CA 支持 Let's Encrypt / ZeroSSL；
- DNS 提供商：DNSPod / 腾讯云、阿里云、Cloudflare；
- 签发队列：并发上限、最小间隔与冷却退避，避免触发 CA 配额限制；
- 签发的证书自动部署到负载规则。

### 主从集群

- 主从架构：注册令牌 + 确认两步加入；
- 按节哈希增量同步（负载规则 / 证书 / 用户 / 安全策略等可按域开关），带防篡改签名；
- 节点间 HTTPS + TOFU 指纹钉扎防中间人；
- 从节点全只读，可一键提升为主节点脱离集群；
- TOTP 两步验证（MFA），写操作二次验证可选全局开启。

### 任务引擎与自动化

- 内置任务引擎：定时 / 常驻 / 循环 / 触发任务统一调度（规则库与情报库更新、自动备份、证书续期检查等），任务监控页可查看状态、日志与运行历史；
- 自动备份：按日 / 周 / 月计划备份配置到服务器 `backup` 目录，一键还原；
- 兼容 V1 备份导入（负载均衡规则），支持配置导入 / 导出。

### 通知中心

- 通道：QQ 机器人、飞书机器人、邮件、Webhook；
- 按事件粒度配置通知规则与正文模板，附每日运营日报。

### MCP 与 API

- 内置 MCP 服务（Streamable HTTP）：AI 代理可操作全部主要功能——建规则、查指标、管证书；工具权限按 API Key 分级（读写 / 只读 / IP 白名单），工具清单以运行时 `tools/list` 为准；
- REST API 覆盖全部主要功能，见 [API 文档](docs/api.zh-CN.md)。

### 可观测性

- 实时流量、延迟分位（P50–P99）、上游健康、状态码分布；
- IP 归属地解析（IP2Region，IPv4 库默认启用，IPv6 数据源可开关）；
- 操作日志（审计）、Caddy 日志与按规则访问日志。

### 多语言

- 管理界面中文 / English 一键切换。

## 版本与授权

项目分**社区版**与**专业版**两层，同一镜像、运行期按授权切换：

**社区版（本仓库，Apache-2.0 开源）**：即上文「功能特性」列出的全部能力，免费使用，无功能阉割、无时间限制。

**专业版（内测中）**：在统一镜像上经授权激活后开启的增值能力，未激活实例即为社区版；支持在线激活与离线授权包（断网部署）两种方式：

- OIDC 单点登录（对接企业认证服务，如 Microsoft Entra ID）；
- Lazy 威胁库：专业版 WAF 规则库与地址库（云端签名分发，磁盘只保存密文）；
- 云端集中纳管：云控制台远程下发配置 / 名单 / 策略模板、批量操作多节点；
- 云备份与安全审计、威胁数据共享。

> 专业版处于内测阶段，暂未公开发售、不提供定价信息；如需参与内测，请通过文末 QQ 群联系。

## 快速开始

三种启动方式，按需选一种。

**Docker Compose · 正式版（推荐）**：克隆时指定正式版 tag。仓库根目录的 `docker-compose.yml` 就是部署文件，自带在线升级守护容器（主容器自己不接触 Docker），之后在面板里点「检查升级」就能在线升级：

```bash
git clone --depth 1 --branch v2.5.2 https://github.com/v55448330/lazy-balancer-v2.git
cd lazy-balancer-v2
docker compose up -d
```

**Docker Compose · 测试版**：克隆默认分支——它钉的是**当前发布**的 tag（单轨口径，与 VERSION 构建参数、前端版本回退值逐字相同），测试版发布后拿到的就是测试版：

```bash
git clone --depth 1 https://github.com/v55448330/lazy-balancer-v2.git
cd lazy-balancer-v2
docker compose up -d
```

不带参数的 `docker compose up -d` 只启动「单节点 + 升级守护」两个服务。

**单机版 · Docker Run**（不需要在线升级、也不想多跑一个守护容器）——**单容器形态不能在线升级**，需要手工升级（见「升级」一节）。已经在用这种方式部署的，迁到 Compose 见下方「从 Docker Run 迁移到 Compose」。

**Linux（host 网络）**：

```bash
docker run -d --name lazy-balancer --network host \
  --restart unless-stopped \
  --pids-limit=4096 \
  --ulimit nproc=4096:4096 \
  --ulimit nofile=1048576:1048576 \
  --stop-timeout 30 \
  -v $(pwd)/data:/app/data -v $(pwd)/certs:/app/certs \
  -v $(pwd)/logs:/app/logs -v $(pwd)/waf:/app/waf \
  -v $(pwd)/backup:/app/backup \
  --tmpfs /app/waf/ip-lists/ram:size=128m,mode=0755 \
  v55448330/lazy-balancer-v2:latest
```

**Docker Desktop（macOS / Windows，bridge 网络 + 端口映射）**：

```bash
docker run -d --name lazy-balancer \
  --restart unless-stopped \
  --pids-limit=4096 \
  --ulimit nproc=4096:4096 \
  --ulimit nofile=1048576:1048576 \
  --stop-timeout 30 \
  -p 8000:8000 -p 80:80 -p 443:443 -p 443:443/udp \
  -v lb-data:/app/data -v $(pwd)/certs:/app/certs \
  -v $(pwd)/logs:/app/logs -v $(pwd)/waf:/app/waf \
  -v $(pwd)/backup:/app/backup \
  --tmpfs /app/waf/ip-lists/ram:size=128m,mode=0755 \
  v55448330/lazy-balancer-v2:latest
```

打开 `http://localhost:8000` 进入管理面板。首次访问进入初始化向导，**无默认凭据**。

### 从 Docker Run 迁移到 Compose

规则、证书、授权与账号都在挂载的数据里，迁移只是换一种启动方式。设 `OLD` 为旧部署目录，旧部署用 `./data` 目录挂载数据：

```bash
docker stop lazy-balancer && docker rm lazy-balancer            # 数据仍在 $OLD 的各挂载目录里
git clone --depth 1 --branch v2.5.2 https://github.com/v55448330/lazy-balancer-v2.git
cd lazy-balancer-v2
docker run --rm --stop-timeout 30 --entrypoint sh \
  -v "$OLD/data:/from:ro" -v lazy-balancer-v2_lb-data:/to \
  v55448330/lazy-balancer-v2:v2.5.2 -c 'cp -a /from/. /to/'    # 数据库搬进 Compose 的数据卷
cp -a "$OLD"/certs "$OLD"/waf "$OLD"/backup .                    # 证书、规则库、备份放到仓库目录下
docker compose up -d
```

数据卷名是「仓库目录名 + `_lb-data`」；旧部署用命名卷（`-v lb-data:/app/data`）时把 `/from` 换成 `-v lb-data:/from:ro`。旧版数据由新版首次启动时自动升级，之后不要再换回旧镜像读取同一份数据。

### 本地开发集群

需要在一台机器上同时跑主节点和从节点来联调集群功能时（仅开发环境），用仓库里的本地集群文件——独立文件，四个容器：主节点、主节点升级守护、从节点、从节点升级守护：

```bash
docker compose -f docker-compose.dev.yml up -d
```

不带 `-f` 的 `docker compose up -d` 只启动生产形态（单节点 + 升级守护），不会拉起从节点。

### 镜像标签

`latest` 指向最近一次**正式版**（无通道后缀）；测试版标签带 `-beta` 后缀（形如 `:vX.Y.Z-beta`），需要尝鲜或复现问题时请显式指定该标签。

### 挂载说明

| 容器路径 | 内容 | 必需 |
|---|---|---|
| `/app/data` | 数据库、配置与 IP 归属地库（IP2Region xdb 随数据卷持久化） | **是** |
| `/app/certs` | 证书与私钥 | **是** |
| `/app/backup` | 自动备份落盘目录（不挂载则容器重建后备份文件丢失） | **是** |
| `/app/logs` | 应用日志、Caddy 日志、按规则访问日志 | 推荐 |
| `/app/waf` | WAF / CRS 规则库 | 推荐 |
| `/app/waf/ip-lists/ram` | 内存盘（tmpfs）：专业版引用 Lazy 地址库时必选——磁盘只保存该库的密文，引用它的策略名单只驻内存盘；不挂载时该库在策略里不可选，挂载后自动恢复 | 专业版引用 Lazy 地址库时 |

### 容器运行参数

> **容器初始化**：镜像内置 init 进程（回收健康检查等被遗弃的子进程）并改用二进制自带健康检查，无需再加 `--init`；若固定使用更早的镜像，请务必追加 `--init`。

> **进程与线程配额**：示例默认 `--pids-limit=4096`（cgroup PID 配额，按线程计数），并同时设置 `--ulimit nproc=4096:4096`（容器内 `RLIMIT_NPROC`）。两者只作用于容器，宿主系统 ulimit 无需修改，实际可创建任务数取较低者，可按部署规模调整。`--ulimit nofile=1048576:1048576` 是生产环境的文件描述符上限（每个连接占一个 fd，默认值 1024 在负载均衡场景不够用）。

> **停止宽限期**：优雅关停链最多花 25 秒（在途 HTTP 请求、Caddy 排水、任务排空与日志刷盘），Docker 默认只有 10 秒——示例带 `--stop-timeout 30`（compose 已内置 `stop_grace_period: 30s`）；自行编排（systemd / Swarm / k8s）时请保证停止宽限 ≥25 秒。

> **host 网络**仅推荐 Linux 宿主。Docker Desktop 的 host 网络支持依版本 / 设置而异，请用上面的 `-p` 命令，并把 `/app/data` 放在 named volume（`lb-data`）：bind mount 经 FUSE 共享层有 SQLite WAL 丢页风险（Linux 宿主 bind mount 无此问题）。仓库 `docker-compose.yml` 的主节点固定 host 网络，仅适用于 Linux 开发 / 部署场景。

<details>
<summary>从源码构建</summary>

```bash
# 1) 前端产物（镜像构建的必选前置：Dockerfile 只 COPY 预构建的 web/dist；
#    仅运行官方镜像可跳过本步）。需要 Node.js >= 22.18：`npm test` 用
#    node --test 直跑 .ts，依赖该版本起的默认 type stripping；见
#    web/package.json 的 engines 字段。
#    用 `npm ci`（而不是 `npm install`）：前者严格按 package-lock.json 装，
#    不会就地改写锁文件导致依赖解析漂移。
cd web && npm ci && npm run build && cd ..

#    产出自证：dist 是预构建产物，陈旧 dist 会被盲目 COPY 进镜像（界面版本号
#    来自后端，看不出来）。构建完比对戳与当前提交，不一致说明产物过期：
git rev-parse HEAD && cat web/dist/build-info.json

#    统一镜像始终编译 Pro overlay/lbpro：将 lazy-balancer-pro 私有仓放在主仓同级，
#    或设置 PRO_REPO=/path/to/lazy-balancer-pro；社区版运行不需要该仓库——
#    未激活授权的实例即社区版，激活与离线导入也不需要重建镜像。
# 2) 构建镜像（compose 文件里带 VERSION 构建参数，产出就是该文件钉的当前发布 tag）
docker compose build lazy-balancer

# 3) 或直接构建并推送镜像：VERSION 与镜像 tag 逐字相同（测试版带 -beta 后缀，
#    面板显示带 -beta 后缀；正式版不带）——判定口径「tag == APP_VERSION」
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-context pro="${PRO_REPO:-../lazy-balancer-pro}" \
  --build-arg VERSION=v2.5.3-beta \
  --provenance=false --sbom=false \
  -t v55448330/lazy-balancer-v2:v2.5.3-beta --push .   # 当前发布 tag
```
</details>

## 升级

### 在线升级（Docker Compose 形态，推荐）

compose 部署自带一个升级守护容器（`lazy-balancer-updater`，与主容器同一镜像）。面板「系统设置 › 基础设置 › 版本与升级」点「检查升级」，确认后由守护容器执行：拉取官方**签名清单指定摘要**的镜像 → 重建主容器 → 健康检查，失败自动回滚；升级期间维护页接管管理端口。升级请求与镜像摘要均经 Ed25519 验签，守护容器特权面收窄（根文件系统只读、丢弃全部 capabilities（仅保留 DAC_OVERRIDE）、只挂 Docker socket 与共享数据卷）。

从节点用同一份 `docker-compose.yml` 部署，同样自带守护容器，可在主节点面板统一下发升级。

v2.5.2-beta 及更早版本的镜像只认旧的签名公钥：从这些版本点「检查升级」会提示「未通过验签」，升级到 v2.5.2 需要按下一节手工升级一次；v2.5.2 起的镜像已内置发布清单专用公钥，在线升级恢复可用。

### 单容器手工升级

非 compose 部署无法自动升级：拉取新镜像后按官网说明重建容器，挂载目录保持不变即可保留数据与授权。从 v2.5.2-beta 及更早版本升级也走这一步。

## 文档

| 文档 | 内容 |
|---|---|
| [部署指南](docs/deployment.zh-CN.md) | 挂载目录、环境变量、端口、生产参数 |
| [安全配置](docs/security.zh-CN.md) | WAF 策略、IP 控制、事件采集、规则更新 |
| [集群管理](docs/cluster.zh-CN.md) | 主从架构、MFA、安全模型、升级须知 |
| [OIDC 登录](docs/oidc.zh-CN.md) | 企业认证对接（专业版）、Entra 示例、用户管理 |
| [生产调优](docs/production-tuning.zh-CN.md) | 内核 / 容器 / LB / WAF / HTTP3 五层调优 |
| [API 文档](docs/api.zh-CN.md) | REST 端点概览、认证、错误码 |
| [MCP 文档](docs/mcp.zh-CN.md) | AI 代理接入、工具权限、工作流示例 |

## 交流群

<div align="center">

**LazyBalancer 交流群** · 群号：**303410331**

<img src="docs/qq-group-qr.webp" alt="QQ 交流群" width="240">

官网与在线文档：<https://www.lazybalancer.org>

</div>

## 技术栈

Go 1.26+（go.mod 最低语言版本；官方镜像构建工具链 Go 1.27） · Gin · SQLite · Caddy v2.11 · Coraza v3 · OWASP CRS v4 · IP2Region · Vue 3 · Element Plus

## License

[Apache License 2.0](LICENSE)

## 致谢

- [Caddy](https://caddyserver.com) —— 数据面核心（xcaddy 定制构建）
- [Coraza WAF](https://coraza.io) 与 [OWASP Core Rule Set](https://coreruleset.org) —— WAF 引擎与规则库
- [ip2region](https://github.com/lionsoul2014/ip2region) —— IP 归属地库
- [Vue](https://vuejs.org) 与 [Element Plus](https://element-plus.org) —— 管理前端
- 以及所有 Go 生态依赖（见 [go.mod](go.mod)）

[license]: LICENSE
[docker-hub]: https://hub.docker.com/r/v55448330/lazy-balancer-v2
