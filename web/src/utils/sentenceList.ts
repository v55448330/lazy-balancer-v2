// 长说明拆分短句列表（DESIGN_SPEC §27.32，2026-11-26 用户裁定）。
//
// 用户实测：策略阶段说明这类「一段多句」的文案在弹框里读起来没有结构（
// 「文案复杂无结构」）。口径是**不改语义、不新增词条**——把既有字符串按已存在的
// 句末标点（。！？；/ . ! ? ;）拆成短句逐条渲染成列表项，一句一行。
//
// 边界：分隔符保留在前一句末尾；拆出的空段丢弃；没有任何分隔符时返回原文一条，
// 调用方不必判空（length 恒 ≥0，空输入返回空数组）。
const SENTENCE_END = /([。！？；!?;]|\.(?=\s|$))/g

export const splitSentences = (text: string): string[] => {
  const raw = (text || '').trim()
  if (!raw) return []
  const out: string[] = []
  let start = 0
  SENTENCE_END.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = SENTENCE_END.exec(raw)) !== null) {
    const end = match.index + match[0].length
    const piece = raw.slice(start, end).trim()
    if (piece) out.push(piece)
    start = end
  }
  const tail = raw.slice(start).trim()
  if (tail) out.push(tail)
  // 句末只有标点（如「……；」被上一句吞掉后残留的分号）不再单独成条。
  return out.filter((s) => /[\p{L}\p{N}]/u.test(s))
}
