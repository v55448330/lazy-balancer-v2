<div align="center">

# Lazy Balancer V2

**A visual load balancing and web security gateway built on Caddy, delivered as a single container**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)][license]
[![Image version](https://img.shields.io/docker/v/v55448330/lazy-balancer-v2.svg)][docker-hub]
[![Docker Pulls](https://img.shields.io/docker/pulls/v55448330/lazy-balancer-v2.svg)][docker-hub]
[![Platform](https://img.shields.io/badge/platform-linux%2Famd64%20%C2%B7%20arm64-lightgrey)](#quick-start)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Caddy](https://img.shields.io/badge/Caddy-v2.11-4052E0)](https://caddyserver.com)
[![Vue](https://img.shields.io/badge/Vue-3-4FC08D?logo=vuedotjs&logoColor=white)](https://vuejs.org)
[![Website](https://img.shields.io/badge/website-www.lazybalancer.org-2563EB)](https://www.lazybalancer.org)

English · [简体中文](README.md)

<img src="docs/screenshots/shot-threat.webp" alt="Lazy Balancer security threat screen" width="920">

</div>

## Introduction

Lazy Balancer V2 packs **reverse proxy / load balancing / WAF / certificates / multi-node sync** into a single container with a visual console: no hand-written Caddyfile or nginx config — you compose domains, upstreams, certificates and security policies in the browser, and changes apply on save.

The official image ships every component out of the box, with no external dependencies:

- Management panel (Go + Gin + SQLite) and the Caddy data plane (a custom xcaddy build) run in the same container; the runtime is Alpine + Caddy only, with zero second runtimes;
- The OWASP CRS rule set, the IP2Region GeoIP database and the management frontend are all baked into the image;
- The database is the single source of truth for configuration — restarts and upgrades keep everything, and the panel's "Config preview" shows the final rendered Caddy configuration;
- HTTP/3 (QUIC) support, dual-architecture images (linux/amd64 · linux/arm64), and a Chinese/English UI.

## Screenshots

| | |
|---|---|
| <img src="docs/screenshots/shot-dashboard.webp" alt="Dashboard" width="440"> | <img src="docs/screenshots/shot-overview.webp" alt="Security overview" width="440"> |
| <img src="docs/screenshots/shot-policies.webp" alt="Security policies" width="440"> | <img src="docs/screenshots/shot-ruleset.webp" alt="Rule sets" width="440"> |
| <img src="docs/screenshots/shot-events.webp" alt="Security event log" width="440"> | <img src="docs/screenshots/shot-rules.webp" alt="Load balancing rules" width="440"> |
| <img src="docs/screenshots/shot-flow.webp" alt="Rule processing flow" width="440"> | <img src="docs/screenshots/shot-certs.webp" alt="Free certificates" width="440"> |
| <img src="docs/screenshots/shot-cluster.webp" alt="Cluster management" width="440"> | <img src="docs/screenshots/shot-users.webp" alt="Users and authentication" width="440"> |
| <img src="docs/screenshots/shot-auditlog.webp" alt="Audit log" width="440"> | <img src="docs/screenshots/shot-login.webp" alt="Login" width="440"> |

For the screenshot manifest (page paths and redaction rules), see [docs/screenshots/README.md](docs/screenshots/README.md).

## Features

### Load Balancing

- HTTP/HTTPS reverse proxy and TCP (L4) port forwarding; TCP rules optionally accept the PROXY protocol to preserve the real client IP;
- Weighted round-robin upstreams, cookie-based session affinity (NTLM-compatible mode), dynamic DNS upstreams;
- Rule-level health checks with automatic removal and recovery of failed upstreams;
- Path-based routing: forward by path, static responses, 301 redirects.

### Security

- **Four-stage policy chain**: trusted list (stage 0) → IP access control (stage 1: black/white lists, GeoIP blocking, threat-intelligence list references) → CC protection (stage 2) → content protection WAF (stage 3); one rule can bind multiple policies;
- **WAF engine**: Coraza v3 + OWASP CRS v4 (detection / blocking modes), plus chained custom rules (IP, path and other conditions, with a simulation test panel);
- **CC protection**: slider/JS human verification + CC anomaly detection (same-IP bursts, 4xx ratio, multi-UA sessions);
- **Auto ban**: threshold-based counting automatically bans high-frequency attack sources; bans expire automatically;
- **Threat intelligence**: built-in USTC / FireHOL / ET / NetAPI malicious IP lists, updated on a schedule;
- **Crawler exemption**: UA + reverse DNS / official IP ranges verify genuine search-engine and AI crawlers, with scheduled official crawler IP list updates;
- **Custom block pages**: attributed per triggering policy, with per-policy page content and status code;
- **Response security headers**: response CSP management (off / report-only / enforce);
- **Trusted proxies**: restore the real client IP behind CDNs / upstream proxies with fail-closed trusted-network checks;
- **Events and overview**: security event log, trigger-stage and attack-type distribution, source geography statistics.

### Free Certificates

- ACME DNS-01 automated issuance and renewal; CAs: Let's Encrypt / ZeroSSL;
- DNS providers: DNSPod / Tencent Cloud, Aliyun, Cloudflare;
- Issuance queue: concurrency cap, minimum interval and cooldown backoff to avoid CA rate limits;
- Issued certificates deploy to load-balancing rules automatically.

### Primary-Replica Cluster

- Primary-replica architecture: join via one-time registration token + approval;
- Chunked-hash incremental sync (load rules / certificates / users / security policies, switchable per domain) with tamper-proof signatures;
- Node-to-node HTTPS + TOFU fingerprint pinning against man-in-the-middle attacks;
- Replicas are fully read-only and can be promoted to primary to leave the cluster;
- TOTP two-factor authentication (MFA); write-operation re-verification can be enabled globally.

### Task Engine & Automation

- Built-in task engine: scheduled / daemon / loop / triggered tasks under one scheduler (rule-set and intel library updates, automatic backups, certificate renewal checks, etc.); the task monitor page shows status, logs and run history;
- Automatic backups: daily / weekly / monthly plans write config backups to the server `backup` directory, one-click restore;
- V1 backup import (load-balancing rules), plus config import / export.

### Notifications

- Channels: QQ bot, Feishu (Lark) bot, email, webhook;
- Per-event notification rules and body templates, plus a daily operations report.

### MCP & API

- Built-in MCP service (Streamable HTTP): AI agents can operate all major features — create rules, query metrics, manage certificates; tool permissions are graded per API key (read-write / read-only / IP allowlist), and the tool list follows the runtime `tools/list`;
- REST API covering all major features, see the [API reference](docs/api.zh-CN.md) (Chinese).

### Observability

- Real-time traffic, latency percentiles (P50–P99), upstream health, status-code distribution;
- IP geolocation (IP2Region; the IPv4 database is enabled by default, the IPv6 source is opt-in);
- Audit log, Caddy logs and per-rule access logs.

### i18n

- The management UI switches between Chinese and English.

## Editions & Licensing

The project ships as **Community** and **Pro** layers on the same image, switched at runtime by license:

**Community edition (this repository, Apache-2.0)**: everything listed under [Features](#features), free of charge — no feature gating, no time limit.

**Pro edition (in closed beta)**: add-on capabilities unlocked by activating a license on the same image; unactivated instances are the community edition. Both online activation and offline license packages (air-gapped deployments) are supported:

- OIDC single sign-on (enterprise identity providers such as Microsoft Entra ID);
- Lazy threat library: the Pro WAF rule library and address library (cloud-signed distribution; only ciphertext is stored on disk);
- Cloud-based centralized management: push config / lists / policy templates to nodes and operate fleets from the cloud console;
- Cloud backup, security audit and crowd telemetry.

> The Pro edition is in closed beta — not publicly sold, no pricing published. To join the beta, reach us via the QQ group below.

## Quick Start

Three ways to start, pick one.

**Docker Compose · stable release (recommended)**: clone with the stable tag. The repository's `docker-compose.yml` is the deployment file and already includes the online-upgrade guardian container (the main container never touches Docker), so upgrades are done from the panel via "Check for updates":

```bash
git clone --depth 1 --branch v2.5.2 https://github.com/v55448330/lazy-balancer-v2.git
cd lazy-balancer-v2
docker compose up -d
```

**Docker Compose · beta**: clone the default branch — it pins the **current release** tag (single-track: identical to the VERSION build arg and the frontend version fallback), so during a beta cycle you get the beta:

```bash
git clone --depth 1 https://github.com/v55448330/lazy-balancer-v2.git
cd lazy-balancer-v2
docker compose up -d
```

Without arguments `docker compose up -d` starts exactly two services: the node plus its upgrade guardian.

**Standalone · Docker Run** (no online upgrades and no extra guardian container) — **the single-container form cannot upgrade online** and must be upgraded by hand (see "Upgrades"). Already deployed this way? See "Migrate from Docker Run to Compose" below.

**Linux (host network)**:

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

**Docker Desktop (macOS / Windows, bridge network with port mapping)**:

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

Open `http://localhost:8000` for the admin panel. First visit starts an initialization wizard; there are **no default credentials**.

### Migrate from Docker Run to Compose

Rules, certificates, licenses and accounts all live in the mounted data — migrating only changes how the stack starts. Let `OLD` be the old deployment directory, with the database mounted from `./data`:

```bash
docker stop lazy-balancer && docker rm lazy-balancer            # data stays in $OLD's mount directories
git clone --depth 1 --branch v2.5.2 https://github.com/v55448330/lazy-balancer-v2.git
cd lazy-balancer-v2
docker run --rm --stop-timeout 30 --entrypoint sh \
  -v "$OLD/data:/from:ro" -v lazy-balancer-v2_lb-data:/to \
  v55448330/lazy-balancer-v2:v2.5.2 -c 'cp -a /from/. /to/'    # move the database into the Compose data volume
cp -a "$OLD"/certs "$OLD"/waf "$OLD"/backup .                    # certs, rule packs and backups into the repository directory
docker compose up -d
```

The data volume is named after the cloned directory plus `_lb-data`; when the old deployment used a named volume (`-v lb-data:/app/data`), replace `/from` with `-v lb-data:/from:ro`. The first start on the new version upgrades old data automatically — do not point an old image at the same data afterwards.

### Local development cluster

To run a primary and a replica on one machine while developing cluster features (development only), use the repository's local-cluster file — a standalone file with four containers: primary, primary guardian, replica, replica guardian:

```bash
docker compose -f docker-compose.dev.yml up -d
```

`docker compose up -d` without `-f` starts only the production form (one node plus its upgrade guardian); it never starts the replica.

### Image tags

`latest` points at the most recent **stable release** (no channel suffix); pre-release tags carry a `-beta` suffix (e.g. `:vX.Y.Z-beta`). Pin that exact tag when you need a pre-release or a reproducible install.

### Mounts

| Container path | Contents | Required |
|---|---|---|
| `/app/data` | Database, config and IP geolocation data (the IP2Region xdb persists with the data volume) | **Yes** |
| `/app/certs` | Certificates and private keys | **Yes** |
| `/app/backup` | Auto-backup output directory (without it, backup files are lost when the container is recreated) | **Yes** |
| `/app/logs` | Application logs, Caddy logs, per-rule access logs | Recommended |
| `/app/waf` | WAF / CRS rule sets | Recommended |
| `/app/waf/ip-lists/ram` | RAM disk (tmpfs): required to reference the Lazy address library in the Pro edition — only the ciphertext of that library is stored on disk, and the policy lists that reference it live in RAM only; without this mount the library cannot be selected in policies, and it recovers automatically once mounted | Pro, when referencing the Lazy address library |

### Container runtime flags

> **Container init**: the image ships an init process (reaps abandoned health-check children) and uses the binary's built-in health check, so `--init` is no longer needed; if you pin an older image, add `--init`.

> **Process & thread quotas**: the examples default to `--pids-limit=4096` (PID cgroup quota, threads included) and also set `--ulimit nproc=4096:4096` (container `RLIMIT_NPROC`). Both apply only inside the container; the host ulimit needs no change, and the effective task cap is the lower of the two. Tune them to your deployment size. `--ulimit nofile=1048576:1048576` is the production file-descriptor cap (one fd per connection; the default 1024 does not survive load-balancing workloads).

> **Stop grace period**: the graceful shutdown chain can take up to 25 seconds (in-flight HTTP requests, Caddy draining, task draining, log flush), while Docker's default is only 10 seconds — the examples pass `--stop-timeout 30` (compose already sets `stop_grace_period: 30s`). With another orchestrator (systemd / Swarm / k8s), keep the stop grace period ≥25 seconds.

> **Host networking** is recommended on Linux hosts only. Docker Desktop support for host networking varies by version/settings — use the `-p` command above and keep `/app/data` on a named volume (`lb-data`): bind mounts go through the FUSE sharing layer and risk SQLite WAL page loss (bind mounts on Linux hosts are unaffected). The repository `docker-compose.yml` pins the primary node to host networking and is intended for Linux development/deployment only.

<details>
<summary>Build from source</summary>

```bash
# 1) Frontend artifacts (required before an image build: the Dockerfile only
#    copies the pre-built web/dist; skip when running the official image).
#    Frontend needs Node.js >= 22.18: `npm test` runs .ts files directly via
#    node --test, which relies on default type stripping since that version;
#    see the engines field in web/package.json.
#    Use `npm ci` (not `npm install`): it installs strictly from
#    package-lock.json instead of rewriting the lock file in place.
cd web && npm ci && npm run build && cd ..

#    Artifact self-proof: web/dist is pre-built and copied into the image as-is,
#    so a stale dist is invisible (the panel version comes from the backend).
#    After building, compare the stamp with the current commit:
git rev-parse HEAD && cat web/dist/build-info.json

#    The unified image always compiles the Pro overlay/lbpro. Keep the private
#    lazy-balancer-pro checkout beside this repository, or set PRO_REPO=/path/to/it.
#    The community edition does not need that repository at runtime — an
#    unactivated instance is the community edition, and activation or offline
#    import never requires an image rebuild.
# 2) Build the image (the compose file carries the VERSION build arg, so the
#    result is tagged as the current release pinned by that file)
docker compose build lazy-balancer

# 3) Or build and push the image directly: VERSION equals the image tag verbatim
#    (beta carries the -beta suffix and the panel shows it; stable has no
#    suffix) - the rule is tag == APP_VERSION
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-context pro="${PRO_REPO:-../lazy-balancer-pro}" \
  --build-arg VERSION=v2.5.3-beta \
  --provenance=false --sbom=false \
  -t v55448330/lazy-balancer-v2:v2.5.3-beta --push .   # current release tag
```
</details>

## Upgrades

### Online upgrade (Docker Compose, recommended)

A compose deployment ships an upgrade guardian container (`lazy-balancer-updater`, same image as the primary). In the panel, open "Settings › Basic › Version & upgrades" and click "Check for updates"; after confirmation the guardian executes the upgrade: pull the image at the digest pinned by the official **signed manifest** → recreate the primary container → health check, with automatic rollback on failure; a maintenance page takes over the admin port during the switch. Upgrade requests and image digests are both verified with Ed25519 signatures, and the guardian runs with a narrowed privilege footprint (read-only root filesystem, all capabilities dropped except DAC_OVERRIDE, only the Docker socket and the shared data volume mounted).

Replica nodes are deployed with the same `docker-compose.yml` and carry their own guardian container, so upgrades can be dispatched from the primary's panel cluster-wide.

Images older than v2.5.2 only trust the old signing root key: clicking "Check for updates" on v2.5.2-beta or earlier reports a signature verification failure. Upgrading to v2.5.2 needs one manual pass (next section); images from v2.5.2 on ship the dedicated release-manifest public key, so online upgrades work again afterwards.

### Manual upgrade (single-container deployments)

Non-compose deployments cannot self-upgrade: pull the new image and recreate the container following the website documentation — keep the mount directories unchanged to preserve your data and license. Moving from v2.5.2-beta or earlier follows this same step.

## Documentation

| Document | Contents |
|---|---|
| [Deployment](docs/deployment.zh-CN.md) (中文) | Mounts, environment variables, ports, production flags |
| [Security](docs/security.zh-CN.md) (中文) | WAF policies, IP control, event collection, rule updates |
| [Cluster](docs/cluster.zh-CN.md) (中文) | Primary-replica architecture, MFA, security model, upgrades |
| [OIDC Login](docs/oidc.zh-CN.md) (中文) | Enterprise SSO (Pro), Entra example, user management |
| [Production Tuning](docs/production-tuning.zh-CN.md) (中文) | Five-layer tuning: kernel/container/LB/WAF/HTTP3 |
| [API Reference](docs/api.zh-CN.md) (中文) | REST endpoints, authentication, error codes |
| [MCP Service](docs/mcp.zh-CN.md) (中文) | AI agent integration, tool permissions, workflows |

## Community

<div align="center">

**LazyBalancer QQ Group** · **303410331**

<img src="docs/qq-group-qr.webp" alt="QQ Group" width="240">

Website & online docs: <https://www.lazybalancer.org>

</div>

## Tech Stack

Go 1.26+ (minimum language version per go.mod; the official image builds with the Go 1.27 toolchain) · Gin · SQLite · Caddy v2.11 · Coraza v3 · OWASP CRS v4 · IP2Region · Vue 3 · Element Plus

## License

[Apache License 2.0](LICENSE)

## Acknowledgements

- [Caddy](https://caddyserver.com) — data-plane core (custom xcaddy build)
- [Coraza WAF](https://coraza.io) and the [OWASP Core Rule Set](https://coreruleset.org) — WAF engine and rule set
- [ip2region](https://github.com/lionsoul2014/ip2region) — IP geolocation database
- [Vue](https://vuejs.org) and [Element Plus](https://element-plus.org) — management frontend
- And every dependency in the Go ecosystem (see [go.mod](go.mod))

[license]: LICENSE
[docker-hub]: https://hub.docker.com/r/v55448330/lazy-balancer-v2
