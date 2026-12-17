#!/usr/bin/env bash
# Run exactly the current signed handoff. No image, container or command argument
# is accepted; all executable identity comes from the manifest verified by updater.
set -euo pipefail

if [[ ${1:-} == --self-test ]]; then
  exec "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/tests/updater-run-selftest.sh"
fi
if [[ $# -ne 1 || $1 != /* ]]; then
  printf '%s\n' 'usage: updater-run.sh /absolute/host/path/to/app-upgrades' >&2
  exit 2
fi
root=$1
current=$root/current
if [[ ! -f $current || -L $current ]]; then
  printf '%s\n' 'upgrade.currentUnavailable' >&2
  exit 1
fi
IFS= read -r job_id < "$current"
if [[ ! $job_id =~ ^[0-9a-f]{32}$ ]]; then
  printf '%s\n' 'upgrade.requestInvalid' >&2
  exit 1
fi
request=$root/jobs/$job_id/request.json
if [[ ! -f $request || -L $request ]]; then
  printf '%s\n' 'upgrade.requestInvalid' >&2
  exit 1
fi
updater_bin=${LB_UPDATER_BIN:-/usr/local/bin/lazy-balancer-updater}
if [[ ! -x $updater_bin ]]; then
  printf '%s\n' 'upgrade.updaterUnavailable' >&2
  exit 1
fi
exec "$updater_bin" apply --request "$request"
