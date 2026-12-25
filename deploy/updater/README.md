# Lazy Balancer application upgrades (compose guardian container)

The management container never receives `/var/run/docker.sock` and never accepts an image, container,
command, or host path from its API; it writes a signed plan and a consistent `.lbbak` snapshot into
the shared data volume. Only the compose guardian touches the Docker socket and performs the fixed
inspect → pull/load → stop → rename → create → start → health sequence.

## The guardian container

The checked-in `docker-compose.yml` deploys one node plus its guardian `lazy-balancer-updater`; every
node of a cluster uses that same file. The development-only `docker-compose.dev.yml` is a standalone
file (`docker compose -f docker-compose.dev.yml up -d`) that runs those same two services plus a
second (replica) node on the same machine with its own guardian `lazy-balancer-slave-updater`. Each
guardian runs the same image as the application container, with:

- entrypoint `/usr/local/bin/lazy-balancer-updater watch --root /app/data/app-upgrades`;
- the node's shared data volume at `/app/data` (reads the queued plan, writes stage status and a
  heartbeat) plus `/var/run/docker.sock` as the only Docker channel;
- host networking, so the maintenance page and loopback health probe reach the node's management
  port during container replacement;
- `LAZYSOFT_RELEASE_PUBLIC_KEY` as the Ed25519 trust root for release manifests (defaults to the
  official release-manifest public key built into the image — a dedicated key, separate from the
  licensing / rule-pack root; override via `.env`);
- `LB_UPGRADE_CONTAINER_NAME` / `LB_UPGRADE_PORT` matching the application container (defaults
  `lazy-balancer`/`8000`; the dev overlay's replica uses `lazy-balancer-slave`/`8001`); plans naming other containers are
  rejected, invalid values abort the watcher at startup;
- a read-only root filesystem, tmpfs `/tmp` (16m) and `/run/lock` (1m), `cap_drop: [ALL]` with only
  `DAC_OVERRIDE` retained, `no-new-privileges`, `pids_limit: 64`;
- healthcheck `lazy-balancer-updater healthcheck --root /app/data/app-upgrades` (reports whether
  the watcher heartbeat is fresh).

The watch loop writes a heartbeat every 10 seconds and claims at most one queued job per round;
terminal or in-flight jobs are never re-claimed, and one failed apply does not stop the loop. A
fresh heartbeat (stale after 90 seconds) is how the panel recognizes the compose runtime shape;
single-container deployments get the reason and queue nothing.

## Validation before any mutation

Every execution holds the exclusive host lock `/run/lock/lazy-balancer-updater.lock` until execution
or rollback finishes; a concurrent invocation exits with `upgrade.active` before any container
mutation. The updater rejects requests older than 15 minutes, derives the actual current version
from the original container's immutable `APP_VERSION` and requires the request to match it,
verifies the manifest signature (Ed25519) against the environment trust root, and accepts
only a strictly newer signed target. Manifest verification, pull/load, digest verification, and `.lbbak`
backup validation all happen before downtime begins.

## Handoff directory probe

Before touching the handoff, the updater probes that the job directory (under the path mounted at
the container's `/app/data`, i.e. `app-upgrades/jobs/<id>`) is readable and writable. A caller
running with a minimal capability set — a restricted service account, or a container with all
capabilities dropped — cannot traverse a `0700` directory chain owned by another user even as root;
the probe then fails with `upgrade.storageUnavailable` instead of a misleading
`upgrade.requestInvalid` or a half-started run. The compose guardian retains `DAC_OVERRIDE` precisely
so this probe passes there; fix ownership of the data directory chain rather than widening
capabilities.

## Digest pinning and offline archives

Pulls use the digest-pinned reference from the signed manifest (tag stripped, `repository@sha256:…`);
after pull or archive load, the image's `RepoDigests` must contain exactly that entry — a tag alone
is never accepted. For an offline host, place a Docker image archive at
`app-upgrades/jobs/<job-id>/image.tar` before the guardian reaches the pulling stage: it loads that
file instead of pulling and still requires the digest to match. The created container reuses the
original spec with only the image replaced — no image, command, or host path from the plan is
executed beyond that pinned reference.

## Availability and recovery

The management container and data-plane containers are replaced together, so ports 80/443 have a
brief proxy-traffic gap (the maintenance page never binds them). The bilingual page serves only on
the management port (8000 for the master node, the slave's host-side port otherwise), starts only
after the old manager has stopped, must close before either the candidate or rollback manager
starts (a second brief status-page gap), shows only stable stage keys, versions, and timestamps,
and is polled by browsers every three seconds.

The candidate must return HTTP 200 from loopback `/health` within 90 seconds; failure stops/removes
it, restores the original name, starts the original container, and applies the same bounded health
gate. If final name restoration fails, the original workload starts under its backup name rather
than leaving both managers stopped, and `rollback_failed` stays visible for manual reconciliation.
The stopped previous container is retained as `<container-name>-lb-upgrade-backup-<job-id prefix>`;
it may contain writable-layer data and must be protected like the original. The `.lbbak` snapshot
(a full-configuration export containing credentials, written mode 0600 before the plan is exposed)
is never served by the maintenance server.

Security assumptions: the host root account and the guardian's environment are trusted; the
configured public key is pinned independently of the writable plan directory; Docker API access is
root-equivalent; registry TLS and Docker content trust do not replace manifest/digest verification.
Never mount the Docker socket into the application or an agent container; production never builds
an image from source.
