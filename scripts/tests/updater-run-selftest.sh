#!/usr/bin/env bash
# Self-test for scripts/updater-run.sh. Uses a recording executable and temporary
# files only; it never contacts Docker or upgrades a host.
set -euo pipefail
script=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)/scripts/updater-run.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
id=0123456789abcdef0123456789abcdef
mkdir -p "$tmp/root/jobs/$id"
printf '%s\n' "$id" > "$tmp/root/current"
printf '{}\n' > "$tmp/root/jobs/$id/request.json"
cat > "$tmp/fake-updater" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$FAKE_LOG"
EOF
chmod +x "$tmp/fake-updater"

FAKE_LOG=$tmp/calls LB_UPDATER_BIN=$tmp/fake-updater "$script" "$tmp/root"
args=()
while IFS= read -r line; do args+=("$line"); done < "$tmp/calls"
[[ ${#args[@]} -eq 3 ]]
[[ ${args[0]} == apply && ${args[1]} == --request && ${args[2]} == "$tmp/root/jobs/$id/request.json" ]]

printf '%s\n' '../escape' > "$tmp/root/current"
if FAKE_LOG=$tmp/calls LB_UPDATER_BIN=$tmp/fake-updater "$script" "$tmp/root" 2>"$tmp/error"; then
  printf '%s\n' 'path traversal was accepted' >&2
  exit 1
fi
grep -Fx 'upgrade.requestInvalid' "$tmp/error" >/dev/null

if "$script" relative/path 2>"$tmp/usage"; then
  printf '%s\n' 'relative host root was accepted' >&2
  exit 1
fi
grep -F 'usage: updater-run.sh' "$tmp/usage" >/dev/null
printf '%s\n' 'updater-run self-test: ok'
