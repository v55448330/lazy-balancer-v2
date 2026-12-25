#!/usr/bin/env bash
# 自检：scripts/lib/gate-phases.sh（全量门禁验证步骤的失败累积）。
#
# 为什么需要自检：失败累积退化会出两种相反的假象——「一处失败后全部中止」（同一批
# 问题要跑多轮全量），或更糟的「失败被吞、汇总仍绿」。用桩命令（假的 go / npm）
# 制造四处失败，断言：① 四处都被记录（不少记、不多记）；② 失败之后的所有步骤与
# 其余模块照常执行；③ 汇总以非零退出并清理失败文件；④ 全绿时汇总返回 0。
# 不真跑全量。
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() {
  echo "gate-phases selftest FAIL: $*" >&2
  # 场景运行时的 stderr（桩命令的失败输出、gate_fail 的 FAIL 行）默认收进文件，
  # 不让它出现在通过的门禁日志里；断言失败时才带出来。
  local log
  for log in "$stub_bin"/*.stderr; do
    if [[ -e "$log" ]]; then
      echo "--- $(basename "$log"):" >&2
      cat "$log" >&2
    fi
  done
  exit 1
}

# shellcheck source=../lib/gate-phases.sh
. ./scripts/lib/gate-phases.sh

stub_bin="$(mktemp -d "${TMPDIR:-/tmp}/lb-gate-phases-selftest.XXXXXX")"
trap 'rm -rf "$stub_bin"' EXIT
export STUB_CALL_LOG="$stub_bin/calls.log"
: > "$STUB_CALL_LOG"

# 桩 go：记录「子命令 当前目录名」；「子命令 目录」命中 STUB_FAILS（| 分隔）时失败；
# -list 输出以该前缀开头的假用例名（竞态门的前缀核对用）。
cat > "$stub_bin/go" <<'STUB'
#!/usr/bin/env bash
sub="$1"
dir="$(basename "$PWD")"
# 带 -race 的 go test 记成 racetest：让「go test 失败」与「竞态门失败」可以分别制造。
if [[ "$sub" == "test" ]]; then
  for arg in "$@"; do
    if [[ "$arg" == "-race" ]]; then sub="racetest"; fi
  done
fi
echo "$sub $dir" >> "$STUB_CALL_LOG"
oldifs="$IFS"
IFS='|'
for needle in ${STUB_FAILS:-}; do
  if [[ "$sub $dir" == "$needle" ]]; then
    echo "stub go failure: $sub $dir" >&2
    exit 1
  fi
done
IFS="$oldifs"
if [[ "$sub" == "test" ]]; then
  prev=""
  for arg in "$@"; do
    if [[ "$prev" == "-list" ]]; then echo "${arg#^}_fake"; fi
    prev="$arg"
  done
fi
exit 0
STUB
# 桩 npm：记录调用；STUB_FAIL_NPM=1 时失败。
cat > "$stub_bin/npm" <<'STUB'
#!/usr/bin/env bash
echo "npm $*" >> "$STUB_CALL_LOG"
if [[ "${STUB_FAIL_NPM:-0}" == "1" ]]; then
  echo "stub npm failure: $*" >&2
  exit 1
fi
exit 0
STUB
chmod +x "$stub_bin/go" "$stub_bin/npm"
export PATH="$stub_bin:$PATH"

step() { :; }
canonical_shuffle_seed=1
root_dir="$(basename "$PWD")"

run_all_steps() {
  gate_phases_init
  gate_run "go vet" gate_go_vet
  gate_run "go test" gate_go_test
  gate_run "cross-build" gate_cross_build
  gate_run "go mod tidy" gate_mod_tidy
  gate_run "go test -race" gate_race
  gate_run "frontend" gate_frontend
}

# 某条调用在日志里首次出现的行号（没出现输出空串）。
line_of() { grep -n -F -- "$1" "$STUB_CALL_LOG" | head -1 | cut -d: -f1; }

# ---- 场景一：四处失败（嵌套模块 vet、另一模块 go test、交叉编译的 go install、前端）----
export STUB_FAILS="vet wafiplist|test caddygeoip|install caddygeoip"
export STUB_FAIL_NPM=1
modules=(. caddygeoip wafiplist)

run_all_steps 2>"$stub_bin/scenario-1.stderr"

# ① 失败清单逐字相等。
failures=()
while IFS= read -r line; do failures+=("$line"); done < "$gate_fail_file"
sorted="$(printf '%s\n' "${failures[@]}" | LC_ALL=C sort | tr '\n' '|')"
[[ "$sorted" == "cross-build (caddygeoip)|frontend|go test (caddygeoip)|go vet (wafiplist)|" ]] ||
  fail "失败清单='$sorted'，want 'cross-build (caddygeoip)|frontend|go test (caddygeoip)|go vet (wafiplist)|'（少记=吞失败，多记=误报）"

# ② 失败之后的步骤与其余模块照常执行，顺序保持。
[[ -n "$(line_of 'vet caddygeoip')" ]] || fail "wafiplist 的 vet 失败后没有继续 vet 其余模块"
[[ -n "$(line_of 'test wafiplist')" ]] || fail "caddygeoip 的 go test 失败后没有继续测 wafiplist"
vet_waf="$(line_of 'vet wafiplist')"; test_cc="$(line_of 'test caddygeoip')"
[[ "$vet_waf" -lt "$test_cc" ]] || fail "步骤顺序变了：go test 应在 go vet 之后"
[[ "$(line_of 'build ')" -gt "$test_cc" ]] || fail "交叉编译没有在 go test 失败后继续执行"
[[ "$(line_of 'install wafiplist')" -gt "$(line_of 'install caddygeoip')" ]] ||
  fail "交叉编译里一个模块失败后没有继续其余模块"
[[ "$(line_of 'mod ')" -gt "$(line_of 'install caddygeoip')" ]] || fail "go mod tidy 没有在交叉编译失败后继续执行"
[[ "$(line_of 'npm run build')" -gt "$(line_of 'mod ')" ]] || fail "前端步骤没有执行到最后"
if grep -q '^test internal$' "$STUB_CALL_LOG"; then fail "桩记录了意外的目录（子 shell 的 cd 泄漏？）"; fi

# ③ 汇总非零退出并清理失败文件。
if gate_summary 2>/dev/null; then
  fail "有失败时汇总必须返回非零"
fi
[[ ! -e "$gate_fail_file" ]] || fail "汇总后失败文件未清理"

# ---- 场景二：全绿 ----
export STUB_FAILS=""
export STUB_FAIL_NPM=0
: > "$STUB_CALL_LOG"
run_all_steps 2>"$stub_bin/scenario-2.stderr"
if ! gate_summary; then
  fail "全绿时汇总必须返回 0"
fi
[[ ! -e "$gate_fail_file" ]] || fail "全绿后不得残留失败文件"
grep -q '^install wafiplist$' "$STUB_CALL_LOG" || fail "全绿场景应执行到嵌套模块的 go install"

echo "gate-phases selftest OK"
