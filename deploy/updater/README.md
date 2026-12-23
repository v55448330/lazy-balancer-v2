# Lazy Balancer one-shot updater

The management container never receives `/var/run/docker.sock` and never accepts an
image, container, command, or host path from its API. It writes an authenticated
plan and a consistent `.lbbak` snapshot. Only this host-side updater accesses the
fixed Docker socket and performs the fixed inspect → pull/load → stop → rename →
create → start → health sequence.

## Manual invocation (no watcher required)

Assume the host directory mounted at the container's `/app/data` is
`/var/lib/lazy-balancer`. Install the packaged `lazy-balancer-updater` binary at
`/usr/local/bin/lazy-balancer-updater`, the helper at
`/usr/local/lib/lazy-balancer/updater-run.sh`, and the same Ed25519 trust root used
by the application in `/etc/lazy-balancer/updater.env`:

```sh
LAZYSOFT_PUBLIC_KEY=base64-ed25519-public-key
```

Every invocation holds the host-owned exclusive lock
`/run/lock/lazy-balancer-updater.lock` until execution or rollback finishes. A
concurrent watcher/manual loser exits with `upgrade.active` before any container
mutation. Requests expire after 15 minutes; the updater derives the actual current
version and channel from the original container's immutable `APP_VERSION`, requires
the request to match it, and accepts only a strictly newer signed target.

Before touching the handoff the updater probes that the job directory (under the
host path mounted at the container's `/app/data`, i.e. `app-upgrades/jobs/<id>`)
is readable and writable. These units run with a **minimal capability set**
(`CapabilityBoundingSet=` is empty — the systemd equivalent of the compose
guardian's `cap_drop: [ALL]`, and without that container's single retained
`DAC_OVERRIDE`). If the data directory chain contains `0700` directories owned by
another user, even root cannot traverse them and the probe fails with
`upgrade.storageUnavailable` (state directory unavailable) instead of a misleading
`upgrade.requestInvalid` or a half-started run. Re-own the data directory chain to
the user running the unit (or make the chain group/other-traversable for it); do
not widen the unit's capability set to work around it.

After starting an upgrade in the panel, run:

```sh
sudo systemctl start lazy-balancer-updater.service
```

or invoke the helper directly:

```sh
sudo /usr/local/lib/lazy-balancer/updater-run.sh /var/lib/lazy-balancer/app-upgrades
```

For an offline host, place a Docker image archive at
`app-upgrades/jobs/<job-id>/image.tar` before invocation. The archive must contain
the digest-pinned repository reference. The updater loads that file instead of
pulling, then still requires the local `RepoDigests` entry to equal the signed
manifest digest. A tag alone is never accepted.

## Optional systemd path watcher

The supplied units watch only the handoff's `current` file and start the same
one-shot service; they do not implement a second scheduler inside the application.

```sh
sudo cp deploy/updater/lazy-balancer-updater.service /etc/systemd/system/
sudo cp deploy/updater/lazy-balancer-updater.path /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now lazy-balancer-updater.path
```

If `/app/data` maps elsewhere, update the absolute path in both units and the
service's `ReadWritePaths`. Do not mount the Docker socket into the application or
an agent container.

## Availability and recovery

Image verification, pull/load, digest verification, and backup validation happen
before downtime. The management container and data-plane containers are replaced
together, so ports 80/443 have a brief proxy-traffic gap. The bilingual maintenance
page binds only `:8000`, only after the old manager has stopped. It must close
before either the candidate or rollback manager starts, producing a second brief
status-page gap; browsers retry automatically every three seconds. The page never
binds 80/443 and exposes only stable stage keys, versions, and timestamps.

The candidate must return HTTP 200 from loopback `/health` within 90 seconds.
Failure stops/removes it, restores the original name, starts the original
container, and checks its health with the same bounded polling gate used for the
candidate. If final name restoration fails, the original workload is started under
its backup name rather than leaving both managers stopped, and `rollback_failed`
remains visible for manual name reconciliation. The stopped previous container is retained as
`lazy-balancer-lb-upgrade-backup-<job-prefix>` for inspection/manual recovery; it
may contain data from its writable layer and must be protected like the original.
The `.lbbak` snapshot contains credentials and is written mode 0600. It is not
served by the maintenance server.

Security assumptions: the host root account/systemd units and
`updater.env` are trusted; Docker API access is root-equivalent; the configured
public key is pinned independently of the writable plan directory; registry TLS
and Docker content trust do not replace manifest/digest verification. Production
never builds an image from source.
