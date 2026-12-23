package i18n

// 后端界面文案守卫（2026-11-25 项目所有者裁定，web/docs/I18N.md 第 0 节）：
// 后端只下发语言无关的标识（业务码 + 稳定语义键 + 结构化参数），展示文案只归
// 前端词条。本守卫是这条裁定的机械闸口：扫 internal/、cmd/ 的**非测试生产代码**
// 里的汉字字符串字面量，按「这串字会去哪里」分类：
//
// 允许（不是界面文案，或本身就是文案的唯一合法来源）：
//   catalog       Register(key, zh) / i18n.Text / apimsg.T(f) 的参数 —— 中文母本目录；
//   audit         recordAudit / RecordAuditLog / AuditRawDetail / recordSystemAudit …
//                 —— 审计明细口径恒中文（库值与历史行，属数据/内容，不翻译）；
//   internal-error fmt.Errorf / errors.New / fmt.Sprintf —— 内部错误文本，进日志与
//                 错误包装；面向用户的 5xx 走 internalErrorKeyed/securityErrKeyed；
//   log           *.Logf / log.Printf / logLine / backupTee … —— 开发者日志；
//   task          TaskLogf* / mustRegisterTask / WriteCertJobLogByRule … —— 任务注册
//                 与任务日志（任务名与日志是内容层，前端按 name_key 渲染）；
//   notify        notify.Publish* / testNotificationMessageFor … —— 通知投递正文
//                 （模板正文=用户内容，有独立的正文语言）；
//   sql           *.Exec/Query/QueryRow/QueryContext … —— SQL 语句与其注释；
//   data-format   append/add/deltaStr/model 赋值等值装配 —— 数据字典与状态码表；
//   compare-parse strings.Contains / regexp.MustCompile … —— 匹配后端旧中文口径；
//   data-literal  没有调用上下文、也不在响应字段里的字面量 —— 数据字典/常量表。
// 禁止（违反裁定：中文可读结果句直接回给接口/弹框）：
//   response-field   gin.H / 响应结构体里 message/msg/detail/error/reason 字段的值；
//   response-writer  c.JSON / c.AbortWithStatusJSON / c.String / c.Data 的实参；
//   response-helper  respond* / reply* 等响应装配函数的实参；
//   unknown:*        未归入上述任何上下文的调用实参（默认拒绝：新出现的写入路径
//                    必须先显式归类，否则守卫红）。
//
// 判据读 AST（字符串字面量与结构体字段名），不读注释——注释里写中文说明是合规的。
//
// 已知边界（不在本守卫射程内，审计时另行处理）：
//   - 把 err.Error()（内部错误文本，可能含中文）直接塞进响应体的写法没有字面量，
//     本守卫看不到；它属于「错误原文透传」类问题，靠消息键契约与审计覆盖。
//   - 裸中文字面量常量（data-literal）若之后被拼进响应，同样看不到；新增响应路径
//     请走 apimsg 键化，不要新增中文常量。

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// hanText 报告 s 是否含汉字（与前端守卫同一判据：Unicode Han 脚本）。
func hanText(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

// responseFieldNames 是响应载荷里承载「给人看的文案」的字段名（gin.H 的字符串键
// 与结构体字段都按同名比较）。这些字段出现汉字 = 中文可读结果句直接回给接口。
var responseFieldNames = map[string]bool{
	"message": true, "Message": true,
	"msg": true, "Msg": true,
	"detail": true, "Detail": true,
	"error": true, "Error": true,
	"reason": true, "Reason": true,
	"successMsg": true, "SuccessMsg": true,
}

// responseWriters 是直接写 HTTP 响应的 gin 方法（实参里的汉字即响应文案）。
var responseWriters = map[string]bool{
	"c.JSON":                true,
	"c.AbortWithStatusJSON": true,
	"c.String":              true,
	"c.Data":                true,
}

// respondHelperPattern 是响应装配辅助函数（respondRuleApplyError 等）：它们的实参
// 进入响应体，汉字即违规。
var respondHelperPattern = regexp.MustCompile(`(^|\.)(respond|reply)[A-Za-z]*$`)

// allowedContexts 是「允许写中文」的调用上下文族，带理由。键是匹配到的分类名。
// 顺序有意义：先匹配先生效。
var allowedContexts = []struct {
	name    string
	pattern *regexp.Regexp
	reason  string
}{
	{
		name:    "catalog",
		pattern: regexp.MustCompile(`^(Register|i18n\.Text|apimsg\.T|apimsg\.Tf)$`),
		reason:  "中文母本目录：键 + 母本，前端按 message_key 渲染",
	},
	{
		name: "import-audit",
		pattern: regexp.MustCompile(`(^|\.)(failImportTx|failImportAbort|failImportValidation|` +
			`failImportLockedStage|failImportBegin|notifyImportOutcome|` +
			`importPartialSuccessResponse|importSucceededResponse|` +
			`h\.importConfigBackupCore|h\.beginConfigImport)$`),
		reason: "导入/还原动作词与失败阶段描述：只进操作审计明细、通知正文与运行日志（内容层，恒中文）；" +
			"面向用户的响应正文由 key + 参数装配，不取这些实参",
	},
	{
		name: "backup-content",
		pattern: regexp.MustCompile(`^(insertAutoBackupRow|triggerAuditContext|rowsAffectedOrUnknown|` +
			`failStage|validateImportedSources|h\.readAutoBackupRowData|h\.autoBackupRowByID|` +
			`failAutoBackupAccessKeyed|requireMasterResult)$`),
		reason: "自动备份动作词/DB failed 行 detail/内部错误标签：库值、审计与日志属内容层；" +
			"响应面由 key 装配（failAutoBackupAccessKeyed 的响应 key 与参数为独立实参）",
	},
	{
		name: "audit",
		pattern: regexp.MustCompile(`^(recordAudit.*|RecordAuditLog|services\.RecordAuditLog|` +
			`(services\.)?AuditRawDetail|(services\.)?AuditRawPart|recordSystemAudit.*|` +
			`auditAdminTLSFailure|auditFailureShouldLog|recordRuleWriteFailure|` +
			`AppendThreatUpdateLog|WriteIP2RegionUpdateLog|WriteCRSUpdateLog|` +
			`recordCAProviderUpdateFailure|retireOldDomainCertJobOrAudit|` +
			`rejectWriteDuringImport|rejectConcurrentConfigImport)$|` +
			// 规则域：审计明细/动作词/横幅对象短语的装配点（数据层，恒中文）——
			// ruleConflictDetail 只产出 AuditDetail；abortIfRuleConcurrentlyModifiedAs
			// 的动作词进审计与日志；caddyApplyFailureSubject/writeApplyFailureBanner
			// 的对象短语进系统审计与 caddy_apply_error 横幅正文（与审计同属内容层，
			// 横幅键化是独立子系统，不在这些调用点决定）；recordCompensationSideEffects
			// 的失败对象同样只进日志与 audit.compensationSideEffectsFailed 参数；
			// abortIfRuleDeletedAs 的入口动作词（更新/禁用）同理，只分流审计与日志措辞。
			`(^|\.)(ruleConflictDetail|abortIfRuleConcurrentlyModifiedAs|abortIfRuleDeletedAs|` +
			`caddyApplyFailureSubject|writeApplyFailureBanner|` +
			`recordCompensationSideEffects|recordClusterServiceControlAudit.*|` +
			`s\.syncFailureAuditDue|syncFailureAuditDue|formatSectionAction|` +
			`deltaRefs|auditFieldLabel|h\.clusterNodeAction|` +
			`services\.AuditSourcePart)$`),
		reason: "审计明细/动作词/横幅对象短语：库值与历史行恒中文（数据/内容，不翻译）；" +
			"cluster 控制/同步失败节流/分节动作词/clusterNodeAction 动作词只进 RecordAuditLog 明细；" +
			"deltaRefs 与 AuditSourcePart 是审计段标签（段键渲染，原值恒中文）",
	},
	{
		name:    "internal-error",
		pattern: regexp.MustCompile(`^(fmt\.Errorf|fmt\.Sprintf|errors\.New|panic|wxDoJSON)$`),
		reason: "内部错误文本与断言 panic：进日志/崩溃栈，不出现在界面；面向用户的 5xx 走键化响应。" +
			"wxDoJSON 的接口名标签只进它返回的错误文本（经键化 502 的参数原样透传，同错误原文）",
	},
	{
		name: "log",
		pattern: regexp.MustCompile(`(^|\.)(Logf|Log|Printf|Print|Println|Fatalf|` +
			`logLine|warnf|logf|log|backupTee|Fprintf|` +
			// 日志标签/作用域/超时等待主题：只进 Logf/日志正文，不出现在响应。
			`mfaInternalFailure|certWriteGate|waitDoneOrTimeout|generationFailure|` +
			`loadIP2RegionDistReadOnly|wafFileStartupWritesAllowed|throttledAuditFailureLogf|` +
			`WriteCertJobLog|cleanupLog|warnLog|DiscardClusterForwardSpool|` +
			`checkClusterReportStatus|awaitChannelWithin|runWithin|` +
			`ipListsReferencedByEnabledPolicyLabeled|catalogWarnLog)$`),
		reason: "开发者日志与日志标签：不出现在界面（超时等待主题/作用域/日志域标签同族）",
	},
	{
		name: "task",
		pattern: regexp.MustCompile(`^(TaskLogf.*|taskLog.*|mustRegisterTask|` +
			`services\.WriteCertJobLogByRule|services\.TaskLogf.*|scanDailyCount|` +
			`markCrawlerSourceFailed|h\.startLibUpdate|h\.libAutoUpdate|updateLibSourceFlags)$`),
		reason: "任务注册与任务日志：任务名/日志是内容层，前端按 name_key 与词条渲染",
	},
	{
		name: "notify",
		pattern: regexp.MustCompile(`^(notify\.Publish.*|publishCertConfigChanged|notifyLoginFailed|testNotificationMessageFor|` +
			`Publish|markDelivery|channelValidationBody|BindConfirmReply|sendSMTPMail|sendFeishuBindHintText|stopAll|qqLinks\.stopAll|wxLinks\.stopAll|` +
			// 邮件信函的信息行标签（事件/节点/时间）：通知正文的一部分，与正文同一语言口径。
			`emailLetterRow)$`),
		reason: "通知投递正文与投递结果/绑定确认：模板正文=用户内容（有独立正文语言），" +
			"notification_deliveries.error 的发送前终止原因已键化（error_key/error_params），" +
			"分通道发送器错误仍是等宽原样展示的错误原文；不在后端翻译",
	},
	{
		name:    "sync-error-content",
		pattern: regexp.MustCompile(`^(s\.)?(persistSyncError|combineOrReplaceSyncError|encodeSyncError|bumpRegistrationConfirmFailure)$`),
		reason: "global_config.last_sync_error 列内容（错误原文/机内标记）：节点页原样显示，" +
			"属数据层的错误原文（键化是同步错误子系统的独立迁移）",
	},
	{
		name: "content-status",
		pattern: regexp.MustCompile(`^(markCrawlerSourceSkipped|markCrawlerSourceTerminal|` +
			`db\.EnsureSystemIPList|recordDownloadIntegrity|verifyDownloadIntegrity|` +
			`autobanApplyMergeOutcomeLocked|autobanReportCapacityOutcome|libUpdateStatus|` +
			`services\.TriggerTaskAsync)$`),
		reason: "DB 状态/资源标签：爬虫源 update_status.message 与内置名单 category、" +
			"下载完整性资源名、自动封禁收敛范围、库更新服务标签、任务触发审计上下文——" +
			"均为内容/数据层（前端另有状态词表渲染），错误原文不翻译不键化",
	},
	{
		name: "sql",
		pattern: regexp.MustCompile(`(^|\.)(Exec|ExecContext|Query|QueryContext|QueryRow|` +
			`QueryRowContext|Prepare|Scan|queryRowsAsMaps|multiTable)$`),
		reason: "SQL 语句/DDL 与语句内注释：发给数据库，不是界面文案",
	},
	{
		name: "data-format",
		pattern: regexp.MustCompile(`^(append|add|idSchema|deltaStr|deltaBool|deltaInt|` +
			`params\.Set|common\.StringPtr|b\.WriteString|m\.setStage)$|(^|\.)ReplaceAllString$`),
		reason: "数据字典与状态码表装配（值不直接作为文案渲染）；ReplaceAllString 是端点脱敏占位短语（错误原文内）",
	},
	{
		name: "compare-parse",
		pattern: regexp.MustCompile(`^(strings\.(Contains|HasPrefix|HasSuffix|TrimPrefix|` +
			`TrimSuffix|ReplaceAll|Split|NewReplacer|Index)|regexp\.MustCompile|time\.Parse)$`),
		reason: "匹配/解析后端旧中文口径（协议值与宽松解析器，不是渲染文案）",
	},
}

// allowedFieldNames 是「汉字可用作该结构体字段值」的字段名：审计与任务注册的
// 元数据字段，以及通知事件的模板正文字段（库值/内容层）。响应字段
// （responseFieldNames）优先判定，先命中先判。
var allowedFieldNames = map[string]bool{
	"AuditAction": true,
	"AuditDetail": true,
	"Action":      true,
	"Resource":    true,
	"ActionName":  true,
	"TaskName":    true,
	"phaseName":   true,
	"PhaseName":   true,
	// notify.Event.Fields：通知投递正文的模板参数（动作词/对象名）——模板正文是
	// 用户内容，有独立的正文语言（裁定：通知正文不属界面文案），不键化。
	"Fields": true,
}

// copyExemptPrefixes 是整目录/整文件豁免：这些位置的汉字是**透传的上游错误原文**
// （内容层，裁定明确「错误原文」不翻译、不键化），不是后端拼出来的界面文案。
var copyExemptPrefixes = []struct {
	prefix string
	reason string
}{
	{"internal/dnsprovider/", "DNS 提供商适配层：上游 API 返回的错误原文透传（错误原文=内容，不翻译不键化）"},
}

// copyFileExempt 报告该文件是否整体豁免（返回理由）。
func copyFileExempt(rel string) string {
	for _, entry := range copyExemptPrefixes {
		if strings.HasPrefix(rel, entry.prefix) {
			return entry.reason
		}
	}
	return ""
}

// copyHit 是一处命中：位置 + 分类 + 原文（分类以 response-/unknown: 判违规）。
type copyHit struct {
	file string
	line int
	cat  string
	text string
}

// backendCopyScan 扫一个 Go 源文件的全部汉字字符串字面量并分类。
// f 必须已用 parser.ParseFile 解析；fset 提供行号。
func backendCopyScan(fset *token.FileSet, path string, f *ast.File) []copyHit {
	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		if len(stack) > 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})

	var hits []copyHit
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		text, err := strconv.Unquote(lit.Value)
		if err != nil || !hanText(text) {
			return true
		}
		context := "lit"
		cat := ""
		fieldAllowed := false
		for p := parents[lit]; p != nil; p = parents[p] {
			if cat == "" {
				if kv, ok := p.(*ast.KeyValueExpr); ok {
					name := ""
					switch key := kv.Key.(type) {
					case *ast.Ident:
						name = key.Name
					case *ast.BasicLit:
						if key.Kind == token.STRING {
							if v, err := strconv.Unquote(key.Value); err == nil {
								name = v
							}
						}
					}
					if responseFieldNames[name] {
						cat = "response-field:" + name
					} else if allowedFieldNames[name] {
						fieldAllowed = true
					}
				}
			}
			if cat == "" {
				// 索引写入形态：`out["message"] = "中文…"`。左侧索引键是响应字段名时，
				// 右侧字面量就是回给接口的文案（复合字面量之外的第二种常见写法）。
				if assign, ok := p.(*ast.AssignStmt); ok {
					for _, lhs := range assign.Lhs {
						index, ok := lhs.(*ast.IndexExpr)
						if !ok {
							continue
						}
						if key, ok := index.Index.(*ast.BasicLit); ok && key.Kind == token.STRING {
							if v, err := strconv.Unquote(key.Value); err == nil && responseFieldNames[v] {
								cat = "response-field:" + v
							}
						}
					}
				}
			}
			if call, ok := p.(*ast.CallExpr); ok {
				context = callContext(fset, call.Fun)
				if cat == "" {
					switch {
					case responseWriters[context]:
						cat = "response-writer:" + context
					case respondHelperPattern.MatchString(context):
						cat = "response-helper:" + context
					default:
						for _, allowed := range allowedContexts {
							if allowed.pattern.MatchString(context) {
								cat = "allowed:" + allowed.name
								break
							}
						}
					}
				}
				break
			}
		}
		if cat == "" {
			switch {
			case fieldAllowed:
				cat = "allowed:audit-field"
			case context == "lit":
				cat = "allowed:data-literal"
			default:
				cat = "unknown:" + context
			}
		}
		hits = append(hits, copyHit{
			file: strings.TrimPrefix(path, backendRepoRoot()),
			line: fset.Position(lit.Pos()).Line,
			cat:  cat,
			text: shortenRunes(text, 80),
		})
		return true
	})
	return hits
}

// callContext 把调用表达式渲染成短名（pkg.Func / recv.Method），用于分类。
func callContext(fset *token.FileSet, e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return callContext(fset, x.X) + "." + x.Sel.Name
	case *ast.CallExpr:
		return callContext(fset, x.Fun) + "()"
	case *ast.IndexExpr:
		return callContext(fset, x.X)
	case *ast.FuncLit:
		return "funclit"
	}
	return fmt.Sprintf("%T", e)
}

// backendRepoRoot 返回仓库根的绝对路径前缀（本包在 internal/i18n 下，走查根是
// ../../internal 与 ../../cmd）。报告里的路径据此压成仓库相对路径。
func backendRepoRoot() string {
	root, err := filepath.Abs("../..")
	if err != nil {
		return ""
	}
	return root + string(filepath.Separator)
}

func shortenRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

// isCopyViolation 报告该分类是否违规（响应路径或未归类上下文）。
func isCopyViolation(cat string) bool {
	return strings.HasPrefix(cat, "response-") || strings.HasPrefix(cat, "unknown:")
}

// TestBackendNoHardcodedUICopy 后端生产代码不得用中文拼响应文案：响应字段/响应写入
// 方法的实参里出现汉字即违规；未归类的调用上下文也按违规处理（新写入路径必须先
// 显式归类）。
func TestBackendNoHardcodedUICopy(t *testing.T) {
	fset := token.NewFileSet()
	files := backendProductionFiles(t)
	total := 0
	var violations []copyHit
	byFile := map[string]int{}
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("%s 解析失败: %v", path, err)
		}
		for _, hit := range backendCopyScan(fset, path, file) {
			total++
			if copyFileExempt(hit.file) != "" {
				continue
			}
			if isCopyViolation(hit.cat) {
				violations = append(violations, hit)
				byFile[hit.file]++
			}
		}
	}
	// 扫描面：包结构调整会让守卫空转（当前约一万处汉字字面量）。
	if total < 5000 {
		t.Fatalf("只扫到 %d 处汉字字面量——扫描面异常", total)
	}
	if len(violations) == 0 {
		return
	}
	sort.SliceStable(violations, func(i, j int) bool {
		if violations[i].cat != violations[j].cat {
			// 响应路径优先展示（它们是裁定的直接违反面）。
			return violationRank(violations[i].cat) < violationRank(violations[j].cat)
		}
		if violations[i].file != violations[j].file {
			return violations[i].file < violations[j].file
		}
		return violations[i].line < violations[j].line
	})
	byCat := map[string]int{}
	for _, hit := range violations {
		key := hit.cat
		if strings.HasPrefix(key, "unknown:") {
			key = "unknown"
		}
		byCat[key]++
	}
	// 未归类上下文按调用点聚合：修一批 = 一处归类（或一处键化），不要逐条猜。
	unknownByCtx := map[string]int{}
	for _, hit := range violations {
		if strings.HasPrefix(hit.cat, "unknown:") {
			unknownByCtx[hit.cat]++
		}
	}
	unknownTop := make([]string, 0, len(unknownByCtx))
	for ctx, count := range unknownByCtx {
		unknownTop = append(unknownTop, fmt.Sprintf("%s×%d", ctx, count))
	}
	sort.Slice(unknownTop, func(i, j int) bool {
		return unknownCount(unknownTop[i]) > unknownCount(unknownTop[j])
	})
	if len(unknownTop) > 20 {
		unknownTop = unknownTop[:20]
	}
	var lines []string
	for _, hit := range violations {
		if len(lines) >= 30 {
			break
		}
		lines = append(lines, fmt.Sprintf("%s:%d: [%s] %s", hit.file, hit.line, hit.cat, hit.text))
	}
	t.Fatalf("后端有 %d 处汉字落在界面文案路径上（%d 个文件，扫描面共 %d 处汉字字面量）：\n"+
		"  分类计数: %v\n  未归类上下文（前 12）: %s\n  前 30 条:\n    %s",
		len(violations), len(byFile), total, byCat,
		strings.Join(unknownTop, "、"), strings.Join(lines, "\n    "))
}

// unknownCount 从 "ctx×N" 形态里取出 N（仅用于报告排序）。
func unknownCount(label string) int {
	if i := strings.LastIndex(label, "×"); i >= 0 {
		n := 0
		fmt.Sscanf(label[i:], "×%d", &n)
		return n
	}
	return 0
}

// violationRank 让 response-* 排在 unknown:* 之前（报告可读性）。
func violationRank(cat string) int {
	if strings.HasPrefix(cat, "response-") {
		return 0
	}
	return 1
}

// TestBackendCopyGuardDiscriminates 判别自检：合成的 Go 片段里，响应路径的汉字必须
// 被判违规，母本/日志/审计/未归类的数据字面量不得误报。
func TestBackendCopyGuardDiscriminates(t *testing.T) {
	source := strings.Join([]string{
		"package handlers",
		"",
		"func f(c *gin.Context) {",
		"\tRegister(\"rule.x\", \"规则已更新\")",                             // 允许：中文母本
		"\tservices.Logf(\"warn\", \"渲染跳过: %v\", 1)",                    // 允许：日志
		"\trecordAudit(c, \"更新\", \"规则\", \"详情\")",                      // 允许：审计库值
		"\tc.JSON(400, gin.H{\"message\": \"规则名称不能为空\"})",               // 违规：响应字段
		"\tc.AbortWithStatusJSON(403, gin.H{\"message\": \"需要管理员权限\"})", // 违规：响应写入
		"\th.respondRuleApplyError(c, err, nil, nil, \"删除\")",           // 违规：响应装配
		"\tmysteryHelper(c, \"未知来源的中文\")",                               // 违规：未归类上下文
		"\t_ = mysqlAdapt(\"数据字典\")",                                    // 违规：未归类上下文
		"\tout := map[string]string{}",
		"\tout[\"message\"] = \"索引写入的中文\"", // 违规：索引写入响应字段
		"\t// 注释里的中文不算",                    // 注释
		"}",
	}, "\n")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "synthetic.go", source, 0)
	if err != nil {
		t.Fatalf("合成源码解析失败: %v", err)
	}
	hits := backendCopyScan(fset, "synthetic.go", file)
	var got []string
	for _, hit := range hits {
		if isCopyViolation(hit.cat) {
			got = append(got, hit.cat+"|"+hit.text)
		}
	}
	want := []string{
		"response-field:message|规则名称不能为空",
		"response-field:message|需要管理员权限",
		"response-helper:h.respondRuleApplyError|删除",
		"unknown:mysteryHelper|未知来源的中文",
		"unknown:mysqlAdapt|数据字典",
		"response-field:message|索引写入的中文",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("判别失败\n  实际:\n    %s\n  期望:\n    %s", strings.Join(got, "\n    "), strings.Join(want, "\n    "))
	}
	// 母本/日志/审计/注释不得进违规面。
	for _, hit := range hits {
		if strings.Contains(hit.text, "规则已更新") && isCopyViolation(hit.cat) {
			t.Fatalf("Register 母本被误判为违规：%s", hit.cat)
		}
	}
}
