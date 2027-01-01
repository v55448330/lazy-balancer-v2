package services

// CC 豁免路径文案契约（引擎行为保持不变，说明与文档如实披露）：
// lbhuman 的 isExempt 分支在 ServeHTTP 最前段直通，跳过整个阶段 2（人机挑战、
// CC 异常触发动作、路径限流 cc_path_rules、等待室排队与 CC 计数），仅 WAF / IP 检查照常。
// 既有引擎测试（如路径规则豁免优先级）钉住了该直通优先级，因此修复口径为文案对齐：
// 策略编辑器豁免说明与场景豁免 note、部署/安全文档必须如实说明跳过整个 CC 阶段，
// 且策略编辑器中的豁免范围说明放在常驻 FormNote 中（有豁免条目时仍可见），而非仅藏在 placeholder。

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func tsStringValues(t *testing.T, src, key string) []string {
	t.Helper()
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(key) + `"\s*:\s*"((?:\\.|[^"\\])*)"`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		s, err := strconv.Unquote(`"` + m[1] + `"`)
		if err != nil {
			t.Fatalf("unquote %s: %v", key, err)
		}
		out = append(out, s)
	}
	return out
}

func singleTSString(t *testing.T, src, key string) string {
	t.Helper()
	vals := tsStringValues(t, src, key)
	if len(vals) != 1 {
		t.Fatalf("键 %s 期望唯一出现，实得 %d 处", key, len(vals))
	}
	return vals[0]
}

func TestCCExemptScope_copyAndPersistentNoteMatchEngineBypass(t *testing.T) {
	// Given 引擎现行豁免语义（整阶段直通）与四处用户可见说明文件。
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", path, err)
		}
		return string(raw)
	}
	zhSrc := read("../../web/src/locales/zh/security.ts")
	enSrc := read("../../web/src/locales/en/security.ts")
	vueSrc := read("../../web/src/views/security/SecurityPolicies.vue")
	docSrc := read("../../docs/security.zh-CN.md")

	zhTip := singleTSString(t, zhSrc, "exemptPathsTip")
	enTip := singleTSString(t, enSrc, "exemptPathsTip")
	zhGuide := singleTSString(t, zhSrc, "exemptIpGuide")
	enGuide := singleTSString(t, enSrc, "exemptIpGuide")

	// Then 1) 豁免提示如实说明跳过挑战、CC 触发/路径限流与排队等待室，且 WAF/IP 照常。
	if !strings.Contains(zhTip, "跳过") || !(strings.Contains(zhTip, "挑战") || strings.Contains(zhTip, "人机")) ||
		!(strings.Contains(zhTip, "限流") || strings.Contains(zhTip, "限速")) ||
		!(strings.Contains(zhTip, "排队") || strings.Contains(zhTip, "等待室")) ||
		!strings.Contains(zhTip, "WAF") || strings.Contains(zhTip, "只跳过人机挑战") {
		t.Errorf("中文 exemptPathsTip 未如实披露跳过整个 CC 阶段（挑战/限流/排队）且 WAF 照常：%q", zhTip)
	}
	lvEnTip := strings.ToLower(enTip)
	if !strings.Contains(lvEnTip, "skip") || !strings.Contains(lvEnTip, "challenge") ||
		!(strings.Contains(lvEnTip, "rate") || strings.Contains(lvEnTip, "limit")) ||
		!(strings.Contains(lvEnTip, "queue") || strings.Contains(lvEnTip, "waiting room")) ||
		!strings.Contains(lvEnTip, "waf") || strings.Contains(lvEnTip, "skips the challenge only") {
		t.Errorf("英文 exemptPathsTip 未如实披露跳过整个 CC 阶段且 WAF 照常：%q", enTip)
	}
	if strings.Contains(zhGuide, "只跳挑战") || strings.Contains(zhGuide, "只跳过人机挑战") ||
		strings.Contains(strings.ToLower(enGuide), "skip challenge only") {
		t.Errorf("exemptIpGuide 仍以错误的「只跳挑战」口径对比阶段 0：zh=%q en=%q", zhGuide, enGuide)
	}

	// Then 2) 策略编辑器把 exemptPathsTip 放进 block 型常驻 FormNote，不再仅靠 el-select placeholder 承载。
	labelIdx := strings.Index(vueSrc, "exemptPathsLabel")
	if labelIdx < 0 {
		t.Fatal("SecurityPolicies.vue 未找到 exemptPathsLabel 表单项")
	}
	start := strings.LastIndex(vueSrc[:labelIdx], "<el-form-item")
	endRel := strings.Index(vueSrc[labelIdx:], "</el-form-item>")
	if start < 0 || endRel < 0 {
		t.Fatal("未能定位豁免路径 el-form-item 区块")
	}
	itemBlock := vueSrc[start : labelIdx+endRel]
	noteRe := regexp.MustCompile(`(?s)<FormNote\b[^>]*(?:>.*?</FormNote>|/>)`)
	foundPersistent := false
	for _, tag := range noteRe.FindAllString(itemBlock, -1) {
		openEnd := strings.Index(tag, ">")
		openTag := tag
		if openEnd >= 0 {
			openTag = tag[:openEnd+1]
		}
		if strings.Contains(tag, "exemptPathsTip") {
			if strings.Contains(openTag, "block") {
				foundPersistent = true
			} else {
				t.Errorf("引用 exemptPathsTip 的 FormNote 缺少 block 属性，长文案无法按块级换行展示：%s", tag)
			}
		}
	}
	if !foundPersistent {
		t.Errorf("豁免路径说明未放入常驻 block FormNote（用户添加豁免路径后 placeholder 即隐藏）：\n%s", itemBlock)
	}
	if strings.Contains(itemBlock, `:placeholder="t('app.security.policies.human.exemptPathsTip')"`) {
		t.Errorf("exemptPathsTip 仍只绑定在 el-select 的 placeholder 上，应移入常驻 FormNote")
	}

	// Then 3) 场景防护 CC 设置里的 exempt_paths note 也说明跳过范围而非仅「不计入 CC 统计」。
	var zhNotes, enNotes []string
	for _, v := range tsStringValues(t, zhSrc, "exempt_paths") {
		if len([]rune(v)) > 15 {
			zhNotes = append(zhNotes, v)
		}
	}
	for _, v := range tsStringValues(t, enSrc, "exempt_paths") {
		if len([]rune(v)) > 15 {
			enNotes = append(enNotes, v)
		}
	}
	if len(zhNotes) == 0 || len(enNotes) == 0 {
		t.Fatalf("未找到场景豁免路径说明 note（zh=%d en=%d）", len(zhNotes), len(enNotes))
	}
	for _, n := range zhNotes {
		if !strings.Contains(n, "跳过") || !(strings.Contains(n, "挑战") || strings.Contains(n, "人机")) ||
			!(strings.Contains(n, "限流") || strings.Contains(n, "限速") || strings.Contains(n, "排队") || strings.Contains(n, "等待室")) {
			t.Errorf("场景中文 exempt_paths note 未写清跳过整个 CC 阶段的范围：%q", n)
		}
	}
	for _, n := range enNotes {
		ln := strings.ToLower(n)
		if !strings.Contains(ln, "skip") || !strings.Contains(ln, "challenge") ||
			!(strings.Contains(ln, "rate") || strings.Contains(ln, "limit") || strings.Contains(ln, "queue")) {
			t.Errorf("场景英文 exempt_paths note 未写清跳过整个 CC 阶段的范围：%q", n)
		}
	}

	// Then 4) 安全文档不再宣称「只跳过人机挑战」，并同步披露跳过限流与排队。
	if strings.Contains(docSrc, "只跳过人机挑战") {
		t.Errorf("docs/security.zh-CN.md 仍包含误导文案「只跳过人机挑战」")
	}
	docLine := ""
	for _, line := range strings.Split(docSrc, "\n") {
		if strings.Contains(line, "human_exempt_paths") && strings.Contains(line, "豁免路径") {
			docLine = line
			break
		}
	}
	if docLine == "" || !(strings.Contains(docLine, "限流") || strings.Contains(docLine, "限速")) ||
		!(strings.Contains(docLine, "排队") || strings.Contains(docLine, "等待室")) {
		t.Errorf("docs/security.zh-CN.md 的 human_exempt_paths 段落未同步说明跳过路径限流与排队：%s", docLine)
	}
}
