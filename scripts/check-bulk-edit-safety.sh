#!/usr/bin/env bash
# 批量源码编辑安全守卫（事故：2026-10-23 全仓正则删空括号导致 1294 文件损坏）。
#
# 两道检查：
#   A. 脚本静态面：仓内同时具备「遍历源码」与「写盘替换」的脚本必须支持只读
#      模式（--dry-run / DRY_RUN），否则拒绝。枚举面=仓内全部 *.sh / *.py 的
#      已跟踪+未跟踪并集（作业序是「写脚本→跑门禁→提交」，只扫已跟踪会在关键
#      窗口假绿；而枚举面只写 scripts/ 时，放在仓根/tools/hack 的一次性批量
#      脚本完全不受第一道闸门约束——历史事故形态正是「临时脚本 + 全仓正则」）。
#      写盘特征覆盖非紧邻 -i 的常见形态（sed -E -i / sed -e … -i / perl -pi -e /
#      python -c）——只认「sed -i 紧邻」等于对最常见的批量改写作业形态失效。
#      边界（必须可见，不得给「已受控」的错觉）：仓外脚本（/tmp/xxx.py 等）
#      无法枚举，通道 B 的形态门只对空括号族有效——批量改写请先 checkpoint。
#   B. 变更形态面：对当前变更集（staged 与 worktree 各查一段，两者皆空时查
#      HEAD^..HEAD）统计空括号
#      `()` / `（）` 的删除量；一次删除 ≥100 且新增不足其 1/5，判为「批量删括号」
#      事故形态。阈值可用 BULK_PAREN_MIN / BULK_PAREN_RATIO 覆盖。
#      干净树时只能看到最近一条提交——多提交变更集请用 BULK_EDIT_RANGE 显式
#      指定范围（CI/评审传 origin/<base>...HEAD），否则中段提交的批量删除不可见。
#      该通道依赖 python3 计数：缺失或统计失败一律 fail-closed（拒绝静默通过），
#      与 check-no-audit-artifacts.sh 对缺 perl 的取向一致。
#      通道 A 的豁免面是**显式文件名**清单（本守卫 + 六个守卫自检），不是目录
#      前缀：按 `^scripts/tests/` 排除会让放进该目录的任何脚本免检，把真实批量
#      改写脚本挪进去即绕过唯一一道「必须先 checkpoint」的静态闸门。
#
# 用法：bash scripts/check-bulk-edit-safety.sh [--self-test]
set -euo pipefail
script_dir="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$script_dir/.." && pwd)"
cd "$root"

paren_min="${BULK_PAREN_MIN:-100}"
paren_ratio="${BULK_PAREN_RATIO:-5}" # removed > added*ratio 视为异常

# 自检豁免面：显式文件名清单 + 长度断言，口径与 check-no-audit-artifacts.sh 的
# content_exempt_paths 一致。此前按目录前缀 `^scripts/tests/` 排除，导致该目录下
# 任何脚本（不限于自检）都免检——把真实批量改写脚本挪进去即绕过唯一一道
# 「必须先 checkpoint」的静态闸门。新增自检必须在此显式登记并同步下面的计数。
selftest_exempt_paths=(
  scripts/tests/bulk-edit-safety-selftest.sh
  scripts/tests/dockerfile-copy-gate-selftest.sh
  scripts/tests/guard-selftest.sh
  scripts/tests/race-gate-selftest.sh
  scripts/tests/shuffle-gate-selftest.sh
  scripts/tests/startup-chain-gate-selftest.sh
)
if [[ ${#selftest_exempt_paths[@]} -ne 6 ]]; then
  echo "ERROR: 自检豁免面清单长度漂移（期望 6，实际 ${#selftest_exempt_paths[@]}）——豁免面必须逐项显式登记" >&2
  exit 1
fi
selftest_exempt_re=""
for exempt_path in "${selftest_exempt_paths[@]}"; do
  selftest_exempt_re+="${selftest_exempt_re:+|}^$(printf '%s' "$exempt_path" | sed 's/[.]/\\./g')\$"
done

scan_scripts() {
  local bad=0 f
  while IFS= read -r f; do
    [[ -f "$f" ]] || continue
    local traverses=0 writes=0 dry=0
    # 遍历特征三类同权：文件系统遍历（find/for/glob）、仓库文件枚举
    # （git ls-files / git grep -l / rg -l）、管道逐文件（xargs）——事故等价
    # 写法 `git ls-files -z '*.go' | xargs -0 perl -pi -e ...` 不含 find/for，
    # 只认前一类会让第一道闸门对它静默放行。
    grep -Eq '(os\.walk|os\.scandir|glob\.glob|Path\([^)]*\)\.glob|find[[:space:]].*-name|for[[:space:]].*in[[:space:]].*\*\.(go|ts|vue)|xargs|git[[:space:]]+ls-files|git[[:space:]]+grep[[:space:]]+[^|;&]*-[A-Za-z]*l|rg[[:space:]][^|;&]*-[A-Za-z]*l)' "$f" && traverses=1 || true
    # 写盘特征必须覆盖「非紧邻 -i」的全部常见形态（sed -E -i / sed -e … -i /
    # perl -pi -e / python -c）：紧邻匹配漏掉它们等于第一道闸门对最常见的
    # 批量改写作业形态失效（事故形态正是「全仓 sed/perl 正则替换」）。
    grep -Eq '(re\.sub|re\.compile|sed[^|;&]*[[:space:]](-[A-Za-z]*i|--in-place)|perl[[:space:]][^|;&]*-[A-Za-z]*i|python[0-9.]*[[:space:]]+-c|shutil\.(copy|move)|\.write_text\(|open\([^)]*["'\'']w|writeFileSync|writeFile\()' "$f" && writes=1 || true
    # dry-run 判据必须在可执行位置：先剥掉不是可执行上下文的部分再匹配——
    # 注释（含行内 # 之后）、Python docstring、heredoc 正文块、echo/printf 的
    # 提示参数（含续行）、非判据位置的引号串，里头提一句 --dry-run 都不构成
    # 只读模式。运行期判据保留：比较/case 选项位置（[[ "$1" == "--dry-run" ]]、
    # [ "$1" = "--dry-run" ]、case --dry-run）、处于测试/比较操作数位置的
    # 带引号 $DRY_RUN/${DRY_RUN…} 引用（[[ -n "${DRY_RUN:-}" ]]）、argparse
    # add_argument 的选项名，以及未加引号的 DRY_RUN= 赋值与 $DRY_RUN 引用。
    # 引号状态逐字符跟踪：注释里的撇号、注释里提及的 <<EOF、算术里的左移
    # 都不是字符串/heredoc 起点，否则会把中间的真判据一并吞掉（误拦）。
    python3 - "$f" "${f##*.}" <<'PY' && dry=1 || true
import re, sys

path, ext = sys.argv[1], sys.argv[2]
text = open(path, encoding='utf-8').read()


def scan(line, start=0, stop=None):
    """从 start 起逐字符跟踪引号状态，返回第一个「引号外」的 stop 子串位置
    （没有则 -1）。引号内的字符一律不参与判定。"""
    quote = ''
    i = start
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == '\\':
                i += 1
            elif ch == quote:
                quote = ''
        elif ch in '\'"':
            quote = ch
        elif stop is not None and line.startswith(stop, i):
            return i
        i += 1
    return -1


def cut_shell_comment(line):
    """截掉 shell 行内注释：只认引号外、且处于词首（行首或空白/命令分隔符
    之后）的 #。${v#prefix}、$# 不是注释。"""
    i = 0
    while True:
        at = scan(line, i, '#')
        if at < 0:
            return line
        if at == 0 or line[at - 1] in ' \t;|&(':
            return line[:at]
        i = at + 1


def heredoc_at(line):
    """行内第一个可作 heredoc 起点的 <<：引号内、算术展开/算术命令
    （$(( )) / (( ))）里的 << 是左移，不算。没有则 -1。"""
    quote, arith, i = '', 0, 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == '\\':
                i += 1
            elif ch == quote:
                quote = ''
        elif ch in '\'"':
            quote = ch
        elif line.startswith('((', i):
            arith += 1
            i += 1
        elif arith and line.startswith('))', i):
            arith -= 1
            i += 1
        elif not arith and line.startswith('<<', i):
            return i
        i += 1
    return -1


if ext == 'py':
    # 行内注释先剥，且只认引号外的 #：注释里的撇号不是字符串起点（否则会与
    # 后文的引号并成一段假字符串），注释里提及的三引号也不是块起点（否则会
    # 与后文真实的块配对）——两种情形都会把中间的真判据一并吞掉。
    lines = []
    for line in text.split('\n'):
        cut = scan(line, 0, '#')
        lines.append(line if cut < 0 else line[:cut])
    text = '\n'.join(lines)
    # 三引号 docstring/字符串块（含跨行）整体剥掉
    text = re.sub(r'("""|\'\'\').*?\1', '', text, flags=re.S)
    # 单/双引号串不跨行（Python 的 \' 是转义）
    string_re = r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
    # argparse 选项声明区：add_argument(...) 的括号区（跳过字符串内的括号）
    option_spans = []
    pos = 0
    while True:
        hit = text.find('add_argument', pos)
        if hit < 0:
            break
        depth, quote, i = 0, '', text.find('(', hit)
        while 0 <= i < len(text):
            ch = text[i]
            if quote:
                if ch == '\\':
                    i += 1
                elif ch == quote:
                    quote = ''
            elif ch in '\'"':
                quote = ch
            elif ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth == 0:
                    break
            i += 1
        option_spans.append((hit, i))
        pos = i
    # 判据位置：==/!=/in（含 not in）前后任一侧；startswith/endswith/getenv/
    # .get(/environ[ 之前。选项声明区里只有「选项名」串算判据，help= 文案不算。
    keep_before = re.compile(r'(==\s*$|!=\s*$|\bin\s*$|\bnot\s+in\s*$|startswith\(\s*$|endswith\(\s*$|getenv\(\s*$|\.get\(\s*$|environ\[\s*$)')
    keep_after = re.compile(r'^\s*(==|!=|\bin\b|\bnot\s+in\b)')
    option_name = re.compile(r'^[\'"]-{1,2}[A-Za-z0-9][\w-]*[\'"]$')

    def keep(m):
        if any(a <= m.start() <= b for a, b in option_spans):
            return bool(option_name.match(m.group(0)))
        return bool(keep_before.search(text[:m.start()]) or keep_after.match(text[m.end():]))
else:
    # 续行折叠：行尾反斜杠把下一行并入同一逻辑行（echo 用法续行仍是提示参数）
    text = re.sub(r'\\\r?\n[ \t]*', ' ', text)
    # 注释先剥（整行与行内）：注释里提及的 <<EOF 不是 heredoc 起点，必须先于
    # heredoc 识别剥掉，否则会从注释一路剥到后文真实终止行、吞掉中间的判据。
    text = '\n'.join(cut_shell_comment(line) for line in text.split('\n'))
    # heredoc 正文块：逐行状态机——识别 <<[-]? 定界符（<<\EOF、<<'END-USAGE'
    # 同样算），正文到终止行为止；终止行缺失则剥到文件尾（残缺脚本的正文
    # 同样不是判据）。here-string（<<<）与算术左移不匹配。
    heredoc = re.compile(r'<<-?\s*\\?[\'"]?([A-Za-z_][\w-]*)[\'"]?')
    lines = text.split('\n')
    kept, i = [], 0
    while i < len(lines):
        line = lines[i]
        kept.append(line)
        at = heredoc_at(line)
        i += 1
        m = heredoc.match(line, at) if at >= 0 else None
        if not m:
            continue
        term, dash = m.group(1), line[at:at + 3] == '<<-'
        while i < len(lines):
            body = lines[i]
            reached = (body.lstrip('\t') if dash else body).rstrip() == term
            kept.append(body if reached else '')
            i += 1
            if reached:
                break
    text = '\n'.join(kept)
    # 判据位置：前邻比较运算符（==/!=/=~、[ " $x " = ] 的单等号）、-n/-z 测试
    # 或 case/选项分隔符（case/in/|/;;/;&/esac）。比较的左操作数形态同样是
    # 判据：选项字面量后接比较运算符或 case 分支括号（[ "--dry-run" = "$1" ]、
    # "--dry-run") dry=1）；变量引用串（"$DRY_RUN"、"${DRY_RUN:-}"）后接比较
    # 运算符或测试右括号（[[ "$DRY_RUN" == 1 ]]、[ "$DRY_RUN" ]）。裸赋值
    # x="$DRY_RUN"、空操作 : "${DRY_RUN}" 不构成门控；提示串里的 DRY_RUN
    # 字样（无 $ 引用）不是判据。
    keep_at = re.compile(r'(==|!=|=~|\bcase|\bin|\||;;|;&|\besac)\s*$|[ \t]=(?!=)\s*$|-[nz][ \t]+$')
    compare_after = re.compile(r'^\s*(==|!=|=|-eq\b|-ne\b|-gt\b|-lt\b|-ge\b|-le\b|\))')
    operand_after = re.compile(r'^\s*(==|!=|=|-eq\b|-ne\b|-gt\b|-lt\b|-ge\b|-le\b|\]|\]\])')
    option_literal = re.compile(r'^[\'"]--dry-run[\'"]$')

    def keep(m):
        if keep_at.search(text[:m.start()]):
            return True
        s, after = m.group(0), text[m.end():]
        if option_literal.match(s):
            return bool(compare_after.match(after))
        if '$DRY_RUN' in s or '${DRY_RUN' in s:
            return bool(operand_after.match(after))
        return False
    # shell 单引号内反斜杠不是转义，且字符串不跨行：x='a\' 不得与后文的引号
    # 配成一段假字符串而吞掉中间的判据
    string_re = r'"(?:\\.|[^"\\\n])*"|\'[^\'\n]*\''

# 引号串按位置分判（不跨行：行内引号不成对时只影响本行）
text = re.sub(string_re, lambda m: m.group(0) if keep(m) else '', text)
if ext != 'py':
    # echo/printf 的提示参数剥到下一个命令分隔符（; & |）或行尾为止：同一
    # 命令行里更晚出现的真判据不受影响（判据在前的常见写法本就保留）。
    text = re.sub(r'\b(?:echo|printf)\b[^;\n&|]*', '', text)
sys.exit(0 if re.search(r'--dry-run|DRY_RUN', text) else 1)
PY
    if (( traverses && writes && !dry )); then
      echo "ERROR: 批量改写脚本缺少 --dry-run 只读模式：$f" >&2
      bad=1
    fi
  # 枚举面必须含未跟踪脚本：事故作业序是「写批量脚本 → 跑门禁 → 提交」，
  # 只扫已跟踪文件使通道 A 在最需要它的时间窗（脚本刚写好、尚未 git add）
  # 完全失效——同仓 test-all.sh（bash -n）与 check-no-audit-artifacts.sh
  # （未跟踪文件入面）都取「受控 + 未跟踪」并集，三处口径必须一致。
  # 枚举面=仓内全部 .sh/.py（不限 scripts/）：仓根/tools/hack 的一次性批量脚本
  # 与 scripts/ 内的脚本按同一口径受检。
  done < <(git ls-files --cached --others --exclude-standard '*.sh' '*.py' \
    | grep -v -E '(^|/)check-bulk-edit-safety\.sh$' \
    | grep -v -E "$selftest_exempt_re" \
    | grep -v '^web/node_modules/' || true)
  return "$bad"
}
# diff_ranges 列出全部需要检查的变更集（每行一个），而不是互斥取一段：
# 常见的「部分暂存」工作流下 staged 非空会让未暂存改动完全跳过通道 B——
# 而第二段改动往往正是批量变换。
#
# BULK_EDIT_RANGE 显式指定范围（CI/评审传 origin/<base>...HEAD）：干净树时
# 本脚本只能看到最后一条提交，多提交 PR 的中段批量删除不可见——需要全范围
# 检查的调用方必须显式传入。
diff_ranges() {
  if [[ -n "${BULK_EDIT_RANGE:-}" ]]; then
    printf 'RANGE:%s\n' "${BULK_EDIT_RANGE}"
    return 0
  fi
  local any=0
  if ! git diff --cached --quiet; then
    echo "--cached"
    any=1
  fi
  if ! git diff --quiet; then
    echo "WORKTREE"
    any=1
  fi
  if (( any == 0 )) && git rev-parse -q --verify HEAD^ >/dev/null 2>&1; then
    echo "HEAD^..HEAD"
  fi
}

count_parens() {
  python3 - "$1" "$2" <<'PY'
import subprocess, sys
rng, tok = sys.argv[1], sys.argv[2]
paths = ['--', '*.go', '*.ts', '*.vue', '*.js', '*.css']
if rng == 'WORKTREE':
    args = ['git', 'diff', '-U0', '--no-color'] + paths
elif rng == '--cached':
    args = ['git', 'diff', '--cached', '-U0', '--no-color'] + paths
else:
    args = ['git', 'diff', '-U0', '--no-color', rng] + paths
proc = subprocess.run(args, capture_output=True, text=True)
if proc.returncode != 0:
    sys.stderr.write(proc.stderr)
    sys.exit(1)
added = sum(line.count(tok) for line in proc.stdout.splitlines() if line.startswith('+') and not line.startswith('+++'))
removed = sum(line.count(tok) for line in proc.stdout.splitlines() if line.startswith('-') and not line.startswith('---'))
print(added, removed)
PY
}

check_diff_shape() {
  local ranges; ranges="$(diff_ranges)"
  if [[ -z "${ranges}" ]]; then
    echo "bulk-edit safety: 无可检查的变更集（干净 HEAD）"
    return 0
  fi
  # fail-closed：统计依赖 python3。缺失时旧实现让 read 拿到空值、阈值按 0
  # 处理，通道 B 静默失效并打印「变更形态正常」——门禁在最需要时变绿。
  # 与 check-no-audit-artifacts.sh 对缺 perl 的取向对齐：拒绝静默通过。
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: 需要 python3 统计变更形态（缺失时拒绝静默通过）" >&2
    return 1
  fi
  local bad=0 range tok counts added removed git_range label
  while IFS= read -r range; do
    [[ -n "${range}" ]] || continue
    case "${range}" in
      RANGE:*)
        git_range="${range#RANGE:}"
        label="${git_range}（BULK_EDIT_RANGE 显式范围）"
        ;;
      HEAD^..HEAD)
        git_range="${range}"
        label="${range}（干净树：仅检查最近一条提交；多提交变更集请设 BULK_EDIT_RANGE）"
        ;;
      *)
        git_range="${range}"
        label="${range}"
        ;;
    esac
    for tok in '()' '（）'; do
      # 统计命令自身失败（python3 运行时错误 / git diff 失败）同样 fail-closed：
      # 命令替换失败不会触发 set -e（read 自身成功），必须显式判定。
      if ! counts="$(count_parens "${git_range}" "$tok")"; then
        echo "ERROR: 变更形态统计失败（范围：${label}，形态：「${tok}」）" >&2
        return 1
      fi
      read -r added removed <<<"${counts}"
      if [[ -z "${added}" || -z "${removed}" ]]; then
        echo "ERROR: 变更形态统计输出异常（范围：${label}，形态：「${tok}」）" >&2
        return 1
      fi
      if (( removed >= paren_min )) && (( removed > added * paren_ratio )); then
        echo "ERROR: 变更集疑似批量删除空括号「${tok}」：删除 ${removed}，新增 ${added}（范围：${label}）" >&2
        bad=1
      fi
    done
    if (( bad == 0 )); then
      echo "bulk-edit safety: 变更形态正常（${label}）"
    fi
  done <<<"${ranges}"
  return "$bad"
}

if [[ "${1:-}" == "--self-test" ]]; then
  exec bash "$script_dir/tests/bulk-edit-safety-selftest.sh"
fi

status=0
# 作用域必须可见：输出里明写「仓外不受控」，让假绿的边界变成可读事实，而不是
# 让人以为两条闸门覆盖了任何位置的批量改写。
echo "== 通道 A：批量改写脚本静态面（作用域=仓内受控+未跟踪 *.sh/*.py；仓外/临时脚本不受控——批量改写请先 checkpoint）=="
scan_scripts || status=1
check_diff_shape || status=1
exit "$status"
