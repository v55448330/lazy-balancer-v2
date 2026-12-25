#!/usr/bin/env bash
# 全量门禁的验证步骤（失败累积）。
#
# 为什么单列成库：步骤体要被门禁本体（scripts/test-all.sh）与自检脚本
# （scripts/tests/gate-phases-selftest.sh）共同消费——自检用桩命令让某几步失败，
# 断言「失败被记录、后续步骤照常执行、汇总以非零退出」，不必真跑一遍全量。
#
# 口径：
#   * 彼此独立的验证步骤之间失败不中止：根模块红时嵌套模块、交叉编译、竞态门、
#     前端照常跑完，一轮暴露全部问题（此前一处失败即退出，同一批问题要跑多轮
#     全量才能看全）。
#   * 同一步内按模块逐个记录：根模块 go test 红不再跳过其余模块。
#   * 失败经文件汇总而不是数组：步骤体在子 shell 里执行，数组追加带不回来。
#   * 汇总非零退出。依赖前置派生结果（模块清单、格式目标）的结构性步骤不在此列，
#     它们失败时后续步骤没有意义，仍即时中止。
#
# 步骤体读取门禁本体的全局量：modules、gofmt_targets、canonical_shuffle_seed、
# step（分步计时打印）。

gate_fail_file=""

gate_phases_init() {
  local base="${TMPDIR:-/tmp}"; base="${base%/}"
  gate_fail_file="$(mktemp "$base/lb-gate-failures.XXXXXX")"
}

gate_fail() {
  printf '%s\n' "$1" >> "$gate_fail_file"
  printf 'FAIL（后续步骤继续执行）：%s\n' "$1" >&2
}

# gate_step_header <名称>
#   验证步骤与其内部子步骤（逐模块）的分节头。步骤体在子 shell 里执行，改不了主
#   shell 的计时变量，所以这里只打名称与时刻；每一步的用时由 gate_run 回到主 shell
#   后结算打印。
gate_step_header() {
  printf '== %s == [%s]\n' "$*" "$(date +%H:%M:%S)"
}

# gate_run <步骤名> <函数> [参数...]
#   在子 shell 里以 errexit 执行步骤体；失败只记录，不中止门禁。
#
#   写法是实证出来的，别改回 `if ( set -e; … )`：bash 对「处于被忽略上下文」（if 条件、
#   || 左侧）里执行的函数体不应用 errexit，子 shell 里显式 set -e 也不生效——步骤体
#   中途失败会被当成成功，门禁就吞掉了失败。必须先在调用处 set +e，让子 shell 不在
#   被忽略的上下文里，内部的 set -e 才管用；调用后再恢复调用处的设置（恢复要写在
#   if 语句体里，&& 列表里的 set -e 不即时生效）。
gate_run() {
  local name="$1"; shift
  local rc=0 outer=0 started=$SECONDS
  if [[ "$-" == *e* ]]; then outer=1; fi
  set +e
  ( set -e; "$@" )
  rc=$?
  if (( outer )); then set -e; fi
  if (( rc != 0 )); then
    gate_fail "$name"
  fi
  printf '== 「%s」用时 %ss | 累计 %ss%s ==\n' "$name" "$((SECONDS - started))" \
    "$((SECONDS - ${_script_started:-0}))" "$([[ $rc -ne 0 ]] && printf ' | 失败（后续步骤继续）')"
}

gate_go_vet() {
  local module
  for module in "${modules[@]}"; do
    gate_step_header "go vet ./... ($module)"
    (cd "$module" && go vet ./...) || gate_fail "go vet ($module)"
  done
}

gate_gofmt() {
  gate_step_header "gofmt (${gofmt_targets[*]})"
  local unformatted
  unformatted="$(gofmt -l "${gofmt_targets[@]}")"
  if [[ -n "$unformatted" ]]; then
    echo "gofmt required:" >&2
    echo "$unformatted" >&2
    return 1
  fi
}

gate_go_test() {
  local module
  for module in "${modules[@]}"; do
    gate_step_header "go test ./... -count=1 -p 4 -shuffle=${canonical_shuffle_seed} ($module)"
    (cd "$module" && go test ./... -count=1 -p 4 -shuffle="$canonical_shuffle_seed") \
      || gate_fail "go test ($module)"
  done
}

gate_shuffle() {
  if [[ "${FULL:-0}" == "1" || -n "${SHUFFLE_GATE_SEEDS:-}" ]]; then
    ./scripts/test-shuffle.sh
  fi
}

gate_cross_build() {
  gate_step_header "cross-build equivalence (GOOS=linux CGO_ENABLED=0 go build)"
  local cross_base="${TMPDIR:-/tmp}"; cross_base="${cross_base%/}"
  local cross_bin
  cross_bin="$(mktemp -d "$cross_base/lb-crossbuild.XXXXXX")"
  local module
  for module in "${modules[@]}"; do
    case "$module" in
      .) CGO_ENABLED=0 GOOS=linux go build -o /dev/null ./cmd/server || gate_fail "cross-build ($module)" ;;
      *) (cd "$module" && GOBIN="$cross_bin" CGO_ENABLED=0 GOOS=linux go install ./...) || gate_fail "cross-build ($module)" ;;
    esac
  done
  rm -rf "$cross_bin"
}

gate_mod_tidy() {
  gate_step_header "go mod tidy -diff (module graph consistency)"
  local module
  for module in "${modules[@]}"; do
    # caddydeps 的注释型 MVS floor 会被 tidy 剥掉，差异恒存在且无害，排除。
    [[ "$module" == "caddydeps" ]] && continue
    (cd "$module" && go mod tidy -diff) || gate_fail "go mod tidy ($module)"
  done
}

gate_race() {
  gate_step_header "go test -race (concurrency cores)"
  go test -race -count=1 -p 4 ./internal/taskengine ./internal/middleware ./internal/notify ./cmd/... \
    || gate_fail "go test -race (taskengine/middleware/notify/cmd)"
  # -run 是手写前缀清单：用例改名后「匹配 0 个」仍以 0 退出，该门会静默空转。
  # 逐前缀断言至少匹配到一个用例（go test -list 只列出名字，不执行）。
  local -a race_run_prefixes=(
    Test_Lookup_concurrent_with_Reload
    TestRecordDownloadIntegrity_
    TestTrustedProxyDegradation_
    TestApplyConfigWithOptions_callsIPListGCOnlyAfterSuccessfulApply
    TestInitTaskEngine_
    TestStartRoleReconciler_
    Test_GetSetIP2RegionVersion_roundtrip
  )
  local prefix race_listed
  for prefix in "${race_run_prefixes[@]}"; do
    # 先取全量名字再 grep：`go test -list | grep -q` 在 pipefail 下会因 grep 提前
    # 退出让 go test 收到 SIGPIPE（141），把「匹配到了」误判成失败。
    race_listed="$(go test -list "^${prefix}" ./internal/services)"
    if ! grep -q "^${prefix}" <<<"$race_listed"; then
      gate_fail "-race 定向前缀 ${prefix} 未匹配到任何用例"
    fi
  done
  local race_run_filter
  race_run_filter="$(IFS='|'; echo "${race_run_prefixes[*]}")"
  go test -race -timeout=10m -count=1 -run "${race_run_filter}" ./internal/services \
    || gate_fail "go test -race (services 并发面)"
  local module
  for module in wafiplist caddygeoip; do
    echo "-- -race ${module}"
    (cd "$module" && go test -race -count=1 -timeout=10m ./...) || gate_fail "go test -race ($module)"
  done
}

gate_frontend() {
  gate_step_header "frontend coverage/tests/typecheck/build"
  (cd web && npm run build)
}

# gate_summary 打印失败汇总；有失败返回 1（并清理失败文件）。
gate_summary() {
  if [[ -s "$gate_fail_file" ]]; then
    local count
    count="$(wc -l < "$gate_fail_file" | tr -d ' ')"
    echo "FAILED：${count} 项验证未通过（其余步骤已全部执行完，以上各步的失败输出见上方）：">&2
    sed 's/^/  - /' "$gate_fail_file" >&2
    rm -f "$gate_fail_file"
    return 1
  fi
  rm -f "$gate_fail_file"
}
