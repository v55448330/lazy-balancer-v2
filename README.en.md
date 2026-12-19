# Lazy Balancer V2

English | [简体中文](README.md)

A visual load balancing platform built on **Caddy v2.11**, with a full WAF security stack, delivered as a single container.

## Features

| Feature | Description |
|---|---|
| Load Balancing | HTTP/HTTPS/TCP L4 proxy, multiple strategies, health checks, path routing |
| WAF Security | OWASP CRS + custom rules + IP control + GeoIP blocking + rate limiting |
| Crawler Exemption | Verify real search-engine/AI crawlers via UA + reverse DNS or official IP ranges and exempt them from GeoIP blocking; scheduled official crawler IP library updates |
| Free Certificates | ACME auto-issuance (DNS-01), auto-renewal |
| Primary-Replica Cluster | Incremental sync, tamper-proof signatures, read-only replicas, one-click promotion |
| Monitoring | Traffic/latency P50-P99, upstream health, security event dashboard |
| MCP Service | AI agents can operate all major features via MCP tools (tool list follows the runtime `tools/list`) |
| Auto Backup | Scheduled daily/weekly/monthly config backups to the server `backup` directory, one-click restore |

## Quick Start

**Linux (recommended, host network)**:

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

**Docker Desktop (macOS/Windows, bridge network with port mapping)**:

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

> Image tags: `latest` points at the most recent **stable** release (no channel suffix); pre-release tags carry a `-beta` suffix (e.g. `:vX.Y.Z-beta`). Pin that exact tag when you need a pre-release or a reproducible install.
>
> **Container init**: current images ship an init process (reaps abandoned health-check children) and use the binary's built-in health check, so `--init` is no longer needed. If you pin an older image, add `--init`. The examples default to `--pids-limit=4096` (PID cgroup, threads included) and also set `--ulimit nproc=4096:4096` (container `RLIMIT_NPROC`). Both apply only inside the container; the host ulimit needs no change, and the effective task cap is the lower of the two. Tune them to your deployment size.

> **Stop grace period**: the graceful shutdown chain can take up to 25 seconds (in-flight HTTP requests, Caddy draining, task draining, log flush). Docker's default stop grace period is only 10 seconds, after which the container is SIGKILLed — that is why the `docker run` examples pass `--stop-timeout 30` (the compose file already sets `stop_grace_period: 30s`). When using another orchestrator (systemd/Swarm/k8s), keep the stop grace period ≥25 seconds.

Mounts: `/app/data` database, config and IP geolocation data (required — the IP2Region xdb lives at `/app/data/ip2region.xdb` and persists with the data volume), `/app/certs` certificates and private keys (required), `/app/backup` auto-backup output directory (required — without it, backup files are lost when the container is recreated), `/app/logs` logs (recommended), `/app/waf` WAF/CRS rule sets (recommended), `/app/waf/ip-lists/ram` RAM disk (required to reference the Lazy address library in the Pro edition — only the encrypted form of that library is stored on disk, and the policy lists that reference it live in RAM only; without this mount the library cannot be selected in policies, policies that already reference it render that list as empty with a notice in the panel, and nothing falls back to plaintext on disk — it recovers automatically once the mount is in place; raise `size` for large deployments).

> Host networking is recommended on Linux hosts only. Docker Desktop support for host networking varies by version/settings — use the `-p` command above and keep `/app/data` on the named volume (`lb-data`); bind mounts go through the FUSE sharing layer and risk SQLite WAL page loss (bind mounts on Linux hosts are unaffected). The repository `docker-compose.yml` pins the primary node to host networking and is intended for Linux development/deployment only.

Open `http://localhost:8000` for the admin panel. First visit opens an initialization wizard; no default credentials.

<details>
<summary>Docker Compose / Build from Source</summary>

```bash
# 1) Frontend artifacts (required before an image build: the Dockerfile only
#    copies the pre-built web/dist; skip when running the official image).
#    Frontend needs Node.js >= 22.18: `npm test` runs .ts files directly via
#    node --test, which relies on default type stripping since that version;
#    see the engines field in web/package.json
#    Use `npm ci` (not `npm install`): it installs strictly from
#    package-lock.json instead of rewriting the lock file in place.
cd web && npm ci && npm run build && cd ..

#    Artifact self-proof: web/dist is pre-built and copied into the image as-is,
#    so a stale dist is invisible (the panel version comes from the backend).
#    After building, compare the stamp with the current commit:
git rev-parse HEAD && cat web/dist/build-info.json

#    The unified image always compiles the Pro overlay/lbpro. Keep the private
#    lazy-balancer-pro checkout beside this repository, or set PRO_REPO=/path/to/it.
#    Online activation and offline import need no image rebuild.
# 2) Docker Compose (Linux; the primary node uses host networking)
#    Mind the channel: the checked-in docker-compose.yml pins the **current
#    release** tag (single-track: identical to the VERSION build arg and the
#    frontend version fallback) - vX.Y.Z-beta during a beta cycle, vX.Y.Z once
#    the stable release is out; use `:latest` for the most recent stable.
docker compose up -d

# 3) Or build and push the image directly: VERSION equals the image tag verbatim
#    (beta carries the -beta suffix and the panel shows it; stable has no
#    suffix) - the rule is tag == APP_VERSION
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-context pro="${PRO_REPO:-../lazy-balancer-pro}" \
  --build-arg VERSION=v2.5.1-beta \
  --provenance=false --sbom=false \
  -t v55448330/lazy-balancer-v2:v2.5.1-beta --push .   # current release tag
```
</details>

## Documentation

| Document | Contents |
|---|---|
| [Deployment](docs/deployment.zh-CN.md) (中文) | Mounts, environment variables, ports, production flags |
| [Security](docs/security.zh-CN.md) (中文) | WAF policies, IP control, event collection, rule updates |
| [Cluster](docs/cluster.zh-CN.md) (中文) | Primary-replica architecture, MFA, security model, upgrades |
| [OIDC Login](docs/oidc.zh-CN.md) | Enterprise SSO via OIDC, Entra example (Chinese) |
| [Production Tuning](docs/production-tuning.zh-CN.md) (中文) | Five-layer tuning: kernel/container/LB/WAF/HTTP3 |
| [API Reference](docs/api.zh-CN.md) (中文) | REST endpoints, authentication, error codes |
| [MCP Service](docs/mcp.zh-CN.md) (中文) | AI agent integration, tool permissions, workflows |

## Community

<div align="center">

**LazyBalancer QQ Group** · **303410331**

<img src="docs/qq-group-qr.webp" alt="QQ Group" width="240">

</div>

## Tech Stack

Go 1.26+ (minimum language version per go.mod; official image builds with the Go 1.27 toolchain) · Gin · SQLite · Caddy v2.11 · Coraza v3 · OWASP CRS v4 · Vue 3 · Element Plus

## License

[Apache License 2.0](LICENSE)
