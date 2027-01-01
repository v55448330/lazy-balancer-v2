// 正则预览编译（前端语法预校验 + 高亮着色共用单源）。
//
// 合法以后端 RE2(coraza) 为准；RE2 支持组合内联 flag(?im)/中置 flag(a(?i)b)/
// flag 组((?i:...))/命名组((?P<name>))/flag 取反((?-i))，不支持 lookaround/
// 反向引用（这些先挡掉，避免把 RE2 不支持形态当合法）。
//
// 中置 flag 在 JS 不识别，剥离后试编译。剥离正则**不得要求 flag 后紧跟非 ')'**
// ——RE2 允许 flag 紧邻分组闭括号（`(a(?i)b)`、`(?:abc(?i))`），旧 lookahead
// `(?=[^)]|$)` 会漏剥离并把合法规则误判语法错误。
//
// 试编译顺序：原文 → 剥离中置 flag → flag 组转普通分组；真语法错误（未闭合
// 括号等）在三段全失败后判 invalid，不被兜底掩盖。

interface RegexPreviewCompile {
  re: RegExp | null
  valid: boolean
}

export function compileJSRegex(pattern: string): RegexPreviewCompile {
  // 合法性以后端 RE2(coraza)为准。
  if (/\(\?<?[=!]/.test(pattern) || /\\[1-9]/.test(pattern) || /\\k</.test(pattern)) {
    return { re: null, valid: false }
  }
  // lead 捕获含取反 '-'——白名单 {i,m,s,U,-} 真正生效（此前捕获组不含 '-'，
  // 取反形态连 lead 都匹配不上）。
  const lead = pattern.match(/^\(\?([-a-zA-Z]+)\)/)
  if (lead && !/^(?:[imsU]+(?:-[imsU]+)?|-[imsU]+)$/.test(lead[1])) {
    return { re: null, valid: false }
  }
  let src = pattern
  let flags = ''
  if (lead) {
    // RE2 取反语义：'-' 后的 flag 关闭、前缀开启；JS 无原生取反，预览近似：
    // '-' 前的正向 flag 照收（!negated 守卫），'-' 后的跳过（不重置累积——
    // (?i-s) 保留 i、丢弃 s，比全清更接近 RE2）；纯取反((?-i))不加任何 flag。
    let negated = false
    for (const f of lead[1].toLowerCase()) {
      if (f === '-') { negated = true; continue }
      if (!negated && (f === 'i' || f === 'm' || f === 's') && !flags.includes(f)) flags += f
    }
    src = src.slice(lead[0].length)
  }
  // RE2 专属记号转 JS 等价语义：\A 串首（不受 m 影响）→ (?<![\s\S])、\z 串尾 → (?![\s\S])、
  // \Q...\E 字面引用转义；\p{...}/\P{...} 需 JS u 标志才按 Unicode 属性解析而非字面 p{...}。
  let hasUnicodeProp = false
  let re2Converted = ''
  let inClass = false
  for (let i = 0; i < src.length; i++) {
    const ch = src[i] as string
    if (ch === '\\') {
      const next = src[i + 1]
      if (next === undefined) { re2Converted += ch; continue }
      if (next === 'Q') {
        const end = src.indexOf('\\E', i + 2)
        const literal = end === -1 ? src.slice(i + 2) : src.slice(i + 2, end)
        re2Converted += literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        i = end === -1 ? src.length - 1 : end + 1
        continue
      }
      if (!inClass && next === 'A') { re2Converted += '(?<![\\s\\S])'; i++; continue }
      if (!inClass && next === 'z') { re2Converted += '(?![\\s\\S])'; i++; continue }
      if (!inClass && (next === 'p' || next === 'P') && src[i + 2] === '{') {
        hasUnicodeProp = true
        const close = src.indexOf('}', i + 3)
        if (close !== -1) {
          const prop = src.slice(i + 3, close)
          // JS u 模式只认 gc=/sc= 前缀、泛类别短码与二元属性；RE2 脚本简写（如 Han/Greek）需补 sc= 前缀。
          const gcCode = /^(?:L|Lu|Ll|Lt|Lm|Lo|M|Mn|Mc|Me|N|Nd|Nl|No|P|Pc|Pd|Ps|Pe|Pi|Pf|Po|S|Sm|Sc|Sk|So|Z|Zs|Zl|Zp|C|Cc|Cf|Co|Cn|Cs)$/
          if (!prop.includes('=') && !gcCode.test(prop)) {
            re2Converted += '\\' + next + '{sc=' + prop + '}'
          } else {
            re2Converted += src.slice(i, close + 1)
          }
          i = close
          continue
        }
      }
      re2Converted += ch + next
      i++
      continue
    }
    if (ch === '[') inClass = true
    else if (ch === ']') inClass = false
    re2Converted += ch
  }
  src = re2Converted
  if (hasUnicodeProp && !flags.includes('u')) flags += 'u'
  src = src.replace(/\(\?P</g, '(?<')
  // 中置内联 flag((?i)a(?m)b)——JS 不识别，剥离后重试（RE2 合法）。
  const midFlagStripped = src.replace(/\(\?(?:[imsU]+(?:-[imsU]+)?|-[imsU]+)\)/g, '')
  // flag 组((?i:...))——JS 不识别，替换为普通分组后再试。
  const flagGroupsOpened = src.replace(/\(\?[-imsU]+:/g, '(')
  // 两种 RE2 形态可同时出现（a(?i)b(?m:c)）：单形态候选都失败，需链式
  // 先剥中置 flag 再展开 flag 组，否则前端比后端更严、合法规则保存被拦。
  const combined = midFlagStripped.replace(/\(\?[-imsU]+:/g, '(')
  const candidates = [src, midFlagStripped, flagGroupsOpened, combined]
  for (const candidate of candidates) {
    try {
      return { re: new RegExp(candidate, flags), valid: true }
    } catch {
      continue
    }
  }
  return { re: null, valid: false }
}
