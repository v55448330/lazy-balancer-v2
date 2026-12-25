# 前端组件设计规范（lazy-balancer-v2 面板）

**建立：** 2026-11-19（用户裁定：从安全总览/仪表盘/任务监控提取标准，后续所有前端组件变动必须遵循）
**适用范围：** web/src 全部页面与组件。新页面/新组件 MUST 先对照本规范；既有页面改动时顺带对齐。
**机械守卫：** tests/designGuard.spec.ts（全仓设计守卫）、tests/notificationsCenter.spec.ts、apiAccessRename.spec.ts、exportSurface.spec.ts、notificationKeyCoverage.spec.ts、settingsConfirmationGuards.spec.ts、formFreeze.spec.ts 及布局类钉测（npm test 必跑，违规即红）。

## 1. 形状语言
- 全站直角：`--el-border-radius-base/small/round: 0`（main.css）。卡片/按钮/输入/弹框/标签一律直角。
- 例外白名单：stat-icon 8px、stat-item 8px、通道类型图标 10px、饼图扇区 4px（语义图形，非容器）。

## 2. 卡片（el-card）
- **阴影**：不写 shadow 属性（默认 always）或显式 `shadow="always"`；`shadow="never"` 禁止（用户裁定）。
  全站统一 computed = `0 0 12px rgba(0,0,0,0.12)`（Element Plus 默认，无 override）。
- **边框色**：`--el-card-border-color: #ebeef5`（安全总览定案值）。新页面 scoped 必须带
  `.el-card { --el-card-border-color: #ebeef5; }`；禁止沿用默认 #e4e7ed（偏深，与安全总览不一致）。
- **卡头**：`card-header`（flex space-between，flex-wrap，row-gap 8px）+ `card-title`（图标+14px/600/#111827）+ `title-icon`（16px，主色 #3b82f6；图表卡 #f59e0b，分布卡 #8b5cf6）。
- **卡头右侧**：操作/筛选放 `card-header-actions`（flex gap 12px）。
- **禁止**：卡片嵌套卡片（list-card 套自带卡组件）；空态用 el-empty 直接放卡内，不再包 empty-card。
- **表格卡**：`el-card.list-card` + 卡头标题；表格 `stripe`。（**表头视觉已由 §27 DS-TB-1 取代**：只来自 `.ds-table` 契约，禁 `header-cell-style`。）
- **图表卡**：`chart-card`，body 定高（240-280px）+ padding 16px；容器 `.chart-container` 定高，v-chart autoresize。

## 3. 统计项（stat-item，Dashboard 单源）
```css
.stat-item { display:flex; align-items:center; gap:14px; padding:16px; background:#f9fafb; border-radius:8px; }
.stat-icon { width:40px; height:40px; border-radius:8px; display:flex; align-items:center; justify-content:center; font-size:18px; }
.stat-blue{background:#eff6ff;color:#3b82f6} .stat-purple{background:#f5f3ff;color:#8b5cf6}
.stat-green{background:#ecfdf5;color:#10b981} .stat-orange{background:#fff7ed;color:#f59e0b} .stat-red{background:#fef2f2;color:#ef4444}
.stat-value { font-size:20px; font-weight:600; color:#111827; line-height:1.2; }
.stat-label { font-size:12px; color:#6b7280; margin-top:2px; }
```
- 布局：el-row :gutter=16 + el-col 响应式（xs=12 sm=8/6 md=4/6）。统计项入卡，不裸奔。

## 4. 图表（ECharts，utils/chartBase.ts 单源）
- 注册：`import '@/utils/echarts'`（全站单点副作用注册）+ `VChart from 'vue-echarts'`。
- 构建：MUST 经 `axisChartBase / pieChartBase / lineSeries / barSeries / chartColors`；禁止手搓 div bar、禁止各持一套轴色值。
- 视觉基线：tooltip 白底 95%/灰边 #e5e7eb/12px #374151；类目轴轴线 #e5e7eb、标签 10px #9ca3af；数值轴无轴线、分隔线 #f3f4f6；折线 smooth/2px/10% 面积；饼环形 45%-68%、白描边 2px、扇区圆角 4px；legend 11px #6b7280（轴图底部或顶部 itemGap 24，饼图底部 scroll）。
- 空态：卡片/图表数据为空渲染 `EmptyState`（§27 DS-CH-8；表格空态口径见 DS-TB-6），不渲染空坐标系。（原「裸 el-empty」口径已取代。）
- 语义色：成功 #10b981、失败 #ef4444、主序列 #3b82f6、次序列 #8b5cf6、警示 #f59e0b。

## 5. 页头与页签
- 页头：page-header（page-title 带图标 + page-desc）。**全局操作按钮必须归属其功能页签**，
  不放全局页头（例：创建密钥属于「密钥管理」tab，不属于 API 接入页头）。
- 页签名：跨页面同语义同名（「概览」不叫「接入概览」）。
- 同族功能对称：API 与 MCP 同为对外接入，开关/统计/明细/会话（或调用记录）必须成对设计；
  一方独有的能力要么补齐要么都不做。
- 单 tab 无实质内容时合并入相邻页签（保留功能，去掉空壳 tab）。

## 6. 表格
> ⚠ 本节表格口径已由 **§27 DS-TB** 取代（表头 44 左对齐、行 52、单元格 12×16、禁 `align="center"`、禁
> `header-cell-style`、空态 `EmptyState`、控件宽 160/320、分页 `TablePager`）。以下条目仅保留历史语义。
- stripe + 表头底色 #f9fafb + 操作列 `size=small link type=primary`（或小型 plain 按钮组）。
- 列内控件紧凑：级别/枚举选择用 el-select（宽 ≤120px），禁止 radio-button 组在窄列竖排堆叠。
- 列头文案必须是名词性标题（「事件」不是「个事件」）；列内容与列名语义一致（级别列不放预览按钮）。
- 事件/枚举展示 MUST 用用户可读标题（catalog title），禁止裸事件键（cert.expiry_warning 类）。
- 空态：el-empty 卡内直出；加载失败显性 error-banner + 重试，不得伪装「暂无数据」。

## 7. 弹框（el-dialog）
- class="dialog-body-inset" + DialogHeader（icon/title/subtitle/tone）。
- 宽度、限高、页脚、分区标题由布局类型决定：见 §26（2026-11-25 用户裁定「根据弹框内容、样式、布局决定」，取代本条原来的两档宽度写法）。
- footer：右侧「取消 + 主操作」（主操作 primary、loading；向导为「上一步 + 下一步 / 保存」；只读弹框只给「关闭」），辅助动作放左侧，细则见 §26-3。文案走词条，禁止硬编码。
- 代码编辑：CodeEditor（Prism 高亮叠层）——JSON 用 language=json，HTML 用 language=markup；
  只读展示用 SyntaxHighlight。HTML 类模板必须提供渲染预览（iframe sandbox srcdoc）。
- 确认删除：ElMessageBox.confirm，禁止 window.confirm。

## 8. 表单与控件
- 数字输入：el-input-number（全站 28px 高/13px/左对齐，main.css 统一），禁止 el-input v-model.number 手搓。
- 输入+动作：并排 flex（input + 独立按钮），不用 append slot 塞测试按钮（视觉挤压）。
- 说明文字：**只有一种默认形态**——控件右侧同行说明（`FormNote`，见 §26-5）；长说明走分区级说明块。
  控件下方成行的说明行（旧 `form-tip-line`）在弹框内废止；每条说明的形态与判据见 §26-5。
- 字段宽度按内容四档（短 160 / 中 320 / 长 480 / 满字段列，§27.35）；页面卡片内单行字段封顶 480。
- 密码行：input + 状态 tag flex 对齐。

## 9. 词条（i18n）
- 全部可见文案走 t()；zh 母本 en 同位（叶子键集一致，spec 钉）。
- 值含 @ 用 {'@'} 转义；含 {{x}} 用 {'{{x}}'} 转义（vue-i18n linked-message 语法）。
- 死键随组件删除同步清理；新键先有消费方（导出面守卫同口径）。
- 标题描述必须指明主体（「API 最近调用」不是「最近调用」）；同族区块空态文案风格一致。

## 10. 按钮一致性
- 同一卡头/同一行的同族按钮形态必须一致（同为 link 或同为 small default）。
- 外链按钮 `tag="a"` 必须 `text-decoration:none`（.header-actions :deep(a.el-button) 范式），
  禁止一个有下划线一个没有。
- code 展示值必须完整可见（word-break:break-all + 换行），禁止省略号截断关键端点/URL。

## 11. 反馈
- 写操作成功：mfaAwareSuccess（MFA 感知）；失败：ElMessage.error 或 error-banner。
- 测试类操作：成功/失败都必须有明示反馈，禁止静默 catch。
- 轮询：setInterval 必须配对清理（关闭/卸载/成功三路径），禁止泄漏。

## 12. 验收
- 交付前：npm test 全绿 + vue-tsc 0 + build ✓ + dist 特征 grep + 容器 chunk hash 一致 + 浏览器 DOM/console 实测。
- 视觉验收以浏览器 computed style 为准（阴影/边框/圆角逐项对比参考页），不凭代码推理。

## 13. 增补裁定（2026-11-19 第三轮）
- **tab 内卡片阴影**：`el-tabs__content` 默认 overflow:hidden 裁剪四周阴影——
  tab 页 scoped 必须 `:deep(.el-tabs__content){overflow:visible}` + `.el-tab-pane{padding:6px;margin:-6px}`。
- **行内按钮高度**：与输入框并排的按钮一律 `size="small"`（24px 对 28px 输入框，
  视觉齐平）；default 尺寸（32px）禁止出现在输入行内。
- **表单提示**：统一 `info-note-bar`（虚线浅底），禁止自管红字/裸 div 提示；
  条件提示必须有常驻占位槽（min-height）保证卡片等高。
- **表格操作列**：文字按钮（`size=small link`），禁止 plain/filled 按钮组；
  状态独立列（不混名称列）；审计维度（更新时间/更新人）随表呈现。
- **模板编辑归属**：消息正文模板归通知规则（每通道模板）；通道编辑只保留
  传输配置（请求方式/请求头/消息类型/日报格式）。
- **空选语义**：通道选择全不选=不投递（'[]' 落库），不是「全部」；缺省才是全部。
- **规则页按配置渲染**（2026-12-26 用户裁定）：没有显式订阅行的组，默认配置=目录默认订阅的事件（已勾选、开关开），由规则接口直接给出，页面正常渲染；不得出现「默认订阅中」之类的解释性标识，也不得在前端另算默认集。默认没有通知通道，不会真的投递。守卫：`tests/notificationFailureVisibility.spec.ts` + 后端 `notification_rules_default_config_test.go`。
- **双协议对称**：API/MCP 的开关、只读、统计、明细必须成对设计；Key 级与全局级同构。
- **投递记录**：恒全量（不区分用户视角），用户/通道维度经行内列呈现；禁止裸事件键。
- **每日摘要**：定时摘要与事件规则形态不同，独立卡片交互，不混事件表格。

## 14. 增补裁定（2026-11-19 第四轮，designGuard 机器化）
- **表头左对齐**：表格列头一律左对齐（设计标准）；通知/密钥面禁 `align="center"/"right"`（designGuard 钉）。其余页面逐步对齐。
- **图表直角**：概览及所有图表柱/饼 `borderRadius:0`、图例 `icon:'rect'`（直角语言延伸到数据图形容器；饼扇区白描边保留）。
- **操作确认**：测试/保存/启用/禁用/删除等状态变更或外发操作必须 `ElMessageBox.confirm`（取消不执行）；开关启停取消需回滚。
- **创建人显示名**：列表创建人/属主优先 display_name，回退 username/#id；更新人同口径入详情。
- **列表列取舍**：创建时间不重要入详情；更新时间/过期时间/最后使用保留在列表；列宽按内容优化避免省略号/换行。
- **详情完整**：密钥详情必含 IP 白名单（空=不限制来源）。
- **webhook 请求头**：下拉预设（Authorization/X-API-Key/Content-Type/Accept/User-Agent）+可创建 X-* 自定义+值输入，网格对齐；禁裸 input 名。
- **机器人传输配置**：QQ 消息形态由官方协议固定，通道编辑不提供消息类型/传输配置；飞书
  （2026-12-08）消息形态三选一（interactive 卡片=缺省 / post 富文本 / text 纯文本），编辑弹框
  传输配置区提供单选、卡片传输摘要展示所选形态，正文模板仍归通知规则；日报格式对机器人固定，
  弹框仅决定高亮/预览样式。**本条已被同日稍后的条款收窄**（见下方「暂时只允许卡片」）：当前
  富文本/纯文本置灰，放开时沿用本条的单选与摘要形态。
- **飞书配对绑定**（2026-12-08）：通道类型 `feishu` 的绑定=用户自建应用凭据（app_id/app_secret/
  receive_id_type 表单结构化提交）+ REST 配对（生成 6 位配对码 → 用户在飞书里向机器人发
  「绑定 <码>」→ 事件长连接入站匹配 → 轮询捕获接收者）与 QQ 扫码绑定并存。app_secret 读侧
  三视角口径（与 QQ 机器人通道一致）：非属主=掩码去 app_secret；非管理员属主=凭据键剥除
  （ownRestricted 读侧剥除，属主不经手凭据）；管理员属主=原文（排障口径）。密钥留空保存=
  沿用库内。app_secret 是凭据键（键白名单+读侧剥除/掩码单源），身份排他=同 app 同 open_id
  单属主（群不排他）。
- **飞书弹框引导与错误回执**（2026-12-08 用户裁定）：配对说明块须写明创建路径
  （open.feishu.cn 企业自建应用→启用机器人→事件订阅选长连接→发布版本→“凭证与基础信息”页
  取 App ID/App Secret）与绑定输入的逐字格式（“绑定”+空格+6 位码）；格式合法但不匹配的
  绑定指令，机器人回执引导文案（私聊回 open_id、群聊回 chat_id，同 app+接收者 60s 限流
  一次；sessionSecretOf 无在用凭据时静默）。
- **飞书消息形态暂时只允许卡片**（2026-12-08 用户裁定）：`msg_type` 白名单收窄为
  interactive（后端 validateChannelStyle 拒绝 post/text，前端富文本/纯文本置灰、卡片恒
  选中）；发送器三形态渲染路径保留，放开时放宽白名单与禁用态即可。
- **飞书卡片正文整形**（2026-12-08 e2e 实测裁定）：飞书卡片 lark_md 单 \n 为软换行，
  多行正文直接进卡片会糊成一段——interactive 路径统一整形：纯分隔线行与署名行剔除
  （卡片 header/footer 已承载）、空值标签行（`* **事件名称**：`）剔除、相邻非列表行补
  空行（\n\n）分段、连续列表行保持单 \n 同列表。只作用于卡片路径（post/text 版式自承载）。
- **飞书缺省模板=卡片原生版式**（2026-12-08 e2e 实测裁定）：多行正文包 `**…**` 在
  lark_md 是坏 markdown（** 字面量残留）——feishu 缺省模板正文裸放，标签列表 + 页脚
  引用收尾，无 `---` 分隔行（分隔面由卡片结构承载）；绑定成功确认卡片正文只放
  channelValidationBody 信息层级（卡片头已承载标题，不再复用含「【品牌】标题+署名」的
  BindConfirmReply 全文）。
- **飞书弹框说明块排版**（2026-12-08 用户裁定，三轮+四轮收敛）：建应用+取凭据合并为
  **应用 ID 字段的字段级说明**（FormNote block scope="field"，标准配置项说明样式）；
  绑定格式说明不单独出现（生成配对码后的等待说明已承载，防重复）；接收者类型控件
  **隐藏**（暂不支持群聊，仅 open_id 私聊，表单态恒 open_id）；卡片正文的 KV 行
  （通道/状态/说明，中英闭集）转**加粗标签列表项**，与模板标签行同形态——有的加粗
  有的不加粗=样式不一致。飞书「传输配置」分区不放 transportMovedHint 块。
- **模板弹框统一**：日报每通道模板编辑复用事件规则同一弹框（全类型可编辑）；日报基本配置=投递时间/包含项目/目标通道（三态），label 与控件垂直对齐。
- **命名统一**：bot 绑定输入统一「接收者」，placeholder 区分 openid；webhook 地址 label「URL」。
- **设计守卫豁免**：shadow="never"/v-model.number 仅限登记 legacy（PathRulesEditor 内嵌面板/百分号输入），条目失效即红；新增违规无法交付。

## 15. 增补裁定（2026-11-20 第五轮，状态标签与日报署名）
- **状态指示统一标签**：表格内过期/永不过期/即将过期/有效/从未使用等状态 MUST 用
  `el-tag size="small" effect="plain"`，颜色区分语义（success=有效/永不过期、warning=即将过期/只读、
  danger=已过期/失败、info=从未使用/关闭）。时间文本用 `.cell-time{color:#6b7280;font-size:13px}`，
  与标签同格用 `.cell-tags{display:inline-flex;gap:6px;flex-wrap:wrap}`。
- **过期标签归属**：已过期/即将过期标签放「过期时间」列（日期+标签），状态列仅保留启用开关。
- **日报统计补全**：每日摘要含 请求/放行/观察/独立IP/拦截/攻击TOP规则/TOP攻击源/自动封禁/证书/集群
  十项（DailyItemIDs 单源），分节 全局概览/安全风险/证书/集群；缺失值显「无」不省略行。
- **消息署名**：机器人文本/邮件/日报统一附加品牌+时间署名（`{{brand}}`/`{{time}}` 变量，
  BrandName() 单源）；QQ 用 markdown 表格、邮件内联样式 HTML、webhook JSON。
## 16. 增补裁定（2026-11-20 第六轮，表单描述/分区标题/弹框与预览/多选/表格）
- **表单描述 MUST 用标准件**（`components/common/FormNote.vue`，样式 main.css 单源，禁组件内重定义）：
  - 默认行内右置：`<FormNote :text="…" />`；多句/枚举长说明：`<FormNote block>…</FormNote>`。
  - 判据与间距 token 见 §26-5；旧版 `form-tip-inline` / `form-tip-line` 为历史类，新代码与弹框内不得再用。
- **分区标题 MUST 用 `DialogSectionHeader`**：标题前带彩色竖条（primary/danger/success/warning tone）；
  事件弹框的级别分区标题同样用竖条（严重=红/警告=橙/信息=蓝）。禁止纯文本裸标题。
- **弹框高度**：弹框体 MUST `max-height: calc(100vh - 240~300px); overflow-y:auto`，footer 不贴屏/不超屏；
  用全局类选择器（append-to-body 下 scoped `:deep` 不可靠）。
- **预览区**：
  - 上半正文即源码，预览区只渲染（HTML=iframe、Markdown=渲染 HTML、文本/JSON=占位符替换样例后的纯文本）；
    禁止提供「渲染/源码」切换。
  - 预览容器固定高度（统一 `height:360px; max-height:46vh`；日报预览 `.daily-preview-body` 四格式同高）。
  - 禁横向滚动条（容器 `overflow-x:hidden`，iframe 100% 宽）。
- **多选控件**：bordered el-checkbox 组自适应换行（无固定 max-width）；**隐藏勾选对号**（`.el-checkbox__inner{display:none}`），
  仅以边框/选中态表达；禁用通道 disabled 且已选自动移除并提示。
- **选择浮层**：popover 宽度=触发器 `offsetWidth`（点击时测量）；placement 底部优先，底部不足翻到上方，
  `preventOverflow altAxis:false` 不横向位移；高度超限内部滚动。
- **卡头操作**：保存/取消放卡片 header，保存为 `size=small type=primary`，取消为 `size=small`；
  顺序在用户选择器左侧；表格行内不再放保存/取消。
- **表格填满**：末列/主内容列用 `min-width` 吸收剩余宽度，禁止右侧大片空白；列宽按内容设定。
- **时间显示**：统一 `formatDate`（面板时区设置），禁裸 UTC 字符串。
- **协议固定**：QQ 日报=Markdown（表格）。
- **更新人/更新时间**：列表体现最近更新用户（display_name 优先）与更新时间；订阅表 updated_at/updated_by 单源。

## 17. 如何避免新改动违反规范（执行机制）
1. 开始任何前端改动前：读本规范 §1-§25；对照参考页（Dashboard/SecurityPolicies/通道编辑弹框）实际实现，不凭记忆。涉及文案、后端文本的显示或映射时，另读 `docs/I18N.md` 第 0 节（多语言架构裁定）。
2. 复用标准类/组件：`form-tip-inline/line`、`DialogSectionHeader`、`el-card.list-card`、`formatDate`；
   禁止在 scoped CSS 重新定义标准类或新造近似类。
3. 机械门禁（npm test 必跑，违规即红）：
   - `tests/designGuard.spec.ts` — 通知面设计标准守卫（描述类/DialogSectionHeader/弹框体高度/预览固定高度/多选隐藏对号/表格填宽）。
   - `tests/notificationsCenter.spec.ts` — 交互契约（卡头保存、事件分区、浮层宽度/定位、语言切换、消息模板列删除等）。
   - `tests/ansiHtml.spec.ts` — 所有 v-html 面登记。
   - `tests/layoutAlignment.spec.ts` — 输入框同高契约（32px 双壳/禁 :deep 锚组件根）与工具栏居中。
   - `tests/channelEdit.spec.ts` — target_masked 编辑不回写/占位提示/编辑体省略 target（§19-2）。
   - `tests/channelHealth.spec.ts` — 复合健康态顺序：未验证早于验证失败（§19-3 同族判定口径）。
   - `tests/deliveryLog.spec.ts` — 同通道多尝试只保留最新结果行（§19-5）。
   - `tests/mdPreview.spec.ts` — fenced code 内 `---` 不隔断 + 日报摘要跨栈夹具（§19-1/4 前端侧）。
   - `tests/channelStyleConfig.spec.ts` — 日报渲染模式跨键/不 trim 与后端同口径（§19-6）。
   - `tests/securityLibraries.spec.ts` — 自动更新开关失败回滚完整行（§19-7）。
   - `tests/frontendEdgeGuards.spec.ts` — TaskMonitor hasOwn / IP 查询提示 / 删除负下标（§19-8）。
   - §18 条款对应守卫：v-html scoped 直写拦截、同选择器单声明（行首锚定）、通道就绪 channelSendable 单源。
4. 新增标准时：先加规范条款 + 机械断言，再改实现；无守卫的新约定视为未落地。
5. 交付前视觉核验：浏览器 computed style/DOM 对照参考页（阴影/边框/直角/间距/高度），不凭代码推理。

## 18. 增补裁定（2026-11-22 第七轮，scoped 深选择器/同行输入框同高/预览收敛/通道就绪门）
1. **:deep 锚定必须用原生元素**：Element 组件根（el-time-picker/el-select 等）只透传 class、
   **不带 scoped data-v 属性**——挂在 `.xxx[data-v]` 上的 `:deep()` 规则永不匹配（通知预览与定时更新
   行多轮修复空转的共同根因）。组件内部元素的 scoped 覆写一律锚定**本组件模板里的原生容器**
   （如 `.schedule-editor__controls`）再向下 `:deep(.el-input__wrapper)`。
2. **v-html 后代样式必须 `:deep()`**：marked/prism 等注入的子元素不带组件 data-v，scoped 直写
   （`.容器 子元素`）永不匹配；守卫见 `notificationsCenter.spec.ts`（v-html 面禁 scoped 直写）。
3. **同行输入框严格同高**：同一行两个及以上输入控件，可见边框高度必须相等（用户裁定「不接受
   一高一低」）。对齐基准=全局输入壳规则 `.el-input.el-input:not(--large) .el-input__wrapper`
   （28px，特异性 (0,4,0)）与多选框自然高度（单行标签 32px）；覆写须 (0,4,0)+ 后源注入
   （`.组件根 .行容器 :deep(.el-input__wrapper)` 形态，参照 RuleLibScheduleEditor 终版）。
   验收=浏览器实测 `heightDelta=0 / centerDelta=0`，代码推理不算。
4. **预览收敛在编辑弹框内**：消息模板的预览（自定义模板实时渲染 + 内置模板端点渲染）统一在
   「编辑消息模板」弹框的预览区；不得另设独立预览弹框（已下线日报预览弹框）。预览格式跟随
   弹框格式行的当前选择（`tplFormats`），不按通道类型猜。
5. **通道就绪门**：已停用通道从选择面剔除（显示层 prune）；保存侧剔除（`sanitizeRuleChannelIDs`）；
   派发侧跳过并留可见原因（不触网）。已知测试失败同样剔除（未测≠失败）。
6. **同选择器单声明 + 行首锚定**：同一选择器只允许一条声明（后值静默覆盖前值=不可维护）；
   守卫统计用行首锚定（`^选择器 {`），后代作用域窄覆写（`.A .B {`）合法不算重复。

## 19. 增补裁定（2026-11-22 第八轮，脱敏编辑/健康态/投递收敛/日报口径）
1. **HTML 模板占位符转义纪律**：占位符值进入 HTML 上下文（`body_format=html` 的通道
   正文模板、事件邮件卡片、日报 HTML 模块）必须先 `html.EscapeString` 再拼接——模板
   字面量由用户声明结构，变量内容（正文/标题/IP/UA/规则名/品牌/日期）一律视为不可信
   输入；非 HTML 格式（text/markdown/json）不得进入 HTML 上下文，`{{body}}` 在邮件
   主题模板中保留字面量（防整篇正文顶进主题）。守卫：`internal/notify/
   notify_semantics_hardening_test.go`（转义面）、`internal/notify/sender_email_test.go`
   （Content-Type 跟随渲染格式）。
2. **target_masked 编辑不回写**：通道列表 DTO 带 `target_masked`（true=后端已脱敏非属主
   target）。编辑弹框必须置空目标输入框并给「已脱敏，重新输入完整目标」占位提示
   （`targetMaskedPlaceholder`）；未重新输入时 PUT 体不得包含 `target`（后端保留原值），
   输入后才按通道类型 target JSON 键提交。脱敏串展示不得二次切片。守卫：
   `tests/channelEdit.spec.ts`。
3. **通道选择=last_test_ok 且 sanitize 剔除已知失败**：规则/日报的通道选择面只允许
   `enabled && last_test_ok===true`（`channelSendable`
   单源）；已选通道失效时显示层 `pruneChannelIds` 自动取消，保存侧 `sanitizeRuleChannelIDs`
   以服务端就绪事实剔除（含已知测试失败），派发侧跳过并留可见原因（不触网）。守卫：
   `tests/notificationsCenter.spec.ts`。
4. **日报摘要键=SlaveNodeLabel**：日报节点摘要（`nodes_summary`）与集群节点日报统计的归属键
   必须使用 `notify.SlaveNodeLabel(name, ip, port)` 同形串（「从节点 name(ip:port)」，无
   ip/port 退化为「从节点 name」）；前端 `dailyMultiValueMd` 与后端 `mdMultiValueTable`
   共用跨栈夹具逐字对齐。守卫：`tests/mdPreview.spec.ts`（`fixtures/daily-multivalue-md.json`）
   + `internal/notify/daily_template_mode_test.go`。
5. **投递流水同通道只保留最新结果行**：一次投递的每次尝试都会追加同 `channel_id` 的
   `notification_delivery_channels` 行；展示层按 `channel_id` 收敛（有 id 取最大 id，
   无 id 依赖接口 `ORDER BY nc.id` 的后出现者），否则展开列表重复、成功/失败计数被
   历史重试放大。守卫：`tests/deliveryLog.spec.ts`。
6. **日报渲染模式与后端同口径**：`effectiveDailyMode` = 显式 `daily_mode` 优先；缺省
   时 `payload_template`/`body_template`/`content_template` **任一非空串**即 template
   （不按通道类型挑键、不 trim——后端判据 `Key == ""`）。守卫：
   `tests/channelStyleConfig.spec.ts`。
7. **规则库自动更新开关失败回滚用完整行**：回滚值必须取完整 `LibRow` 的 `autoUpdate`
   （`restoreLibRow` 单源）；合成半行/未加载行的非布尔值回落 `false`，禁止把
   `undefined` 写进展示态。守卫：`tests/securityLibraries.spec.ts`。
8. **展示层查表/只读提示/删除下标防御**：任意字符串键查普通对象前必须 `hasOwn`
   （原型链键不得渲染为函数）；只读操作（IP 名单查询）成功提示走 `ElMessage.success`，
   不消费 MFA 宽限提示；按分页映射删除前必须拒绝负下标（`splice(-1)` 误删末条）。守卫：
   `tests/frontendEdgeGuards.spec.ts`。

## 20. 增补裁定（2026-11-24 第九轮，保存/删除的后果清单与证书告警分流）
1. **删除确认必须列级联清单**：删除类操作（负载规则/安全策略/用户/证书任务等）的
   `ElMessageBox.confirm` 必须列出「一并移除的关联对象」（名称或数量），不得只有一句
   「确定删除吗」——用户必须能看见这次删除会带走什么。清单形态固定为
   `h('ul', { class: 'confirm-scope-list' }, items.map(...))`，首行保留既有确认文案；
   `.confirm-scope-list` / `.confirm-scope-lead` 为全局单源类（main.css，紧邻
   `.el-message-box` 样式块），组件内禁止另写列表样式。清单条目必须对应后端真实级联
   （如规则删除：上游/路径规则/策略绑定/证书任务/历史指标），不得凭猜测新增条目。
   被带走的是「关联了多少条规则」这类可计数的业务对象时**只报数量，不逐条列名称**
   （2026-11-24 用户裁定：把数量写成一串名称属过度设计）。
2. **保存响应 warnings 以同一清单形态披露**：保存接口返回的 `data.warnings`（握手失败
   类证书问题、可用性变化）必须在 `ElMessageBox.alert` 中以 `.confirm-scope-list` 逐条
   展示，用户确认后才消失；创建与更新同口径（创建同样携带证书材料）。
3. **证书警告响应面分流**：域名不匹配/链不完整 → 保存响应 `warnings`（面板弹框披露）；
   过期/未生效 → 只进审计与证书列表标记（可轮换状态），不得在每次保存时重复弹框。
   守卫：`internal/handlers/rules_cert_warning_response_test.go`、
   `tests/designGuard.spec.ts`（.confirm-scope-list 单源 + 规则删除确认含清单）。

## 21. 增补裁定（2026-11-24 第十轮，用户实测追加的界面口径）
1. **说明文字内的行内链接随正文字号**：`.info-note-bar` / `.form-note-block` / `.form-hint-inline`
   （历史页面仍可能是 `.form-tip-line` / `.form-tip-inline`）内的 `el-link`（含 `AccessibleLink`）
   `font-size: inherit` 并基线对齐，不得比所在说明文字大一号（全局规则在 main.css，组件内不得另写）。
2. **证书有效期文案单源**：带符号的剩余天数不得上屏——过期显示「已过期 N 天」（danger），
   当天到期显示「今天到期」，否则「N 天后」（≤30 天 warning）。结论与色阶由
   `utils/certExpiry.ts` 的 `certExpiryConclusion` 单源给出：规则向导预览行、TLS 步骤
   提示框、规则列表 TLS 列的证书提示、处理流程弹框的剩余天数行、证书任务页的有效期列
   **五处同源**（含阈值与配色，不得各自维护「N 天」或按后端 status 自定义色阶）。
   后端天数按整天截断，刚过期时天数也是 0：手里有过期状态位的面（列表 TLS 列、流程
   弹框、证书任务页）必须把 `status === 'expired'` 作为第二入参传给单源，不得只传天数。
   提示框固定三段（结论 / 证书事实：域名、过期时间 / 警告列表），过期时间只出现一次；
   预览行的证书类型、域名标签、过期时间同一行对齐。守卫：`tests/certExpiry.spec.ts`。
3. **从节点 / 只读页面整体只读**：含写操作的表单用 `el-form :disabled`（输入框、开关、
   按钮一并禁用），不得只禁用保存按钮；纯筛选类控件（搜索、视图过滤）除外。
4. **规则选择器次行提示的对齐与间距**：「未绑定策略 / 本策略排第 x 位」这类次行提示，左
   边缘与上一行协议标签的左边缘对齐（缩进 22px = 复选框 14px + 标签内边距 8px）；首个
   chips 的文字列与协议标签文字列同列。落点提示**恒独占一行、位于已绑策略标签区下方**，
   与标签区之间留 8px——标签正好占满一行时提示换行后也不得与标签紧贴；无已绑策略时该
   间距归零、改为与标题行留出间距。两个规则选择器（策略页「选择关联规则」与「绑定规则」
   弹框）同口径。
5. **请求速率口径**：CC 阈值的每个渲染点都写「N 次/秒（{sec} 秒内 > N×W 次）」，窗口内
   总数一律经 `ccWindowBudget` 计算，不得再写成「N 次 / W 秒」；默认值不变。
   守卫：`tests/designGuard.spec.ts`（第 1–4 条）、`tests/ccRateWording.spec.ts`（第 5 条）。

## 22. 增补裁定（2026-11-24 第十二轮，级联清单 / 深链值域）
1. **删除策略须披露绑定解除的数量**：§20-1 的延伸——除后端真实级联对象外，
   「同时解除与 N 条规则的绑定」必须出现，只报数量、不列规则名。0 绑定时保持原一句
   确认。（本条原第 1 项「启用 · 未关联规则」复合状态已按用户裁定撤回：列表已有
   关联规则数量列，再加状态标签属过度设计，不得重做。）
2. **跨页深链参数消费端必须过值域**：解析走单源（`utils/deepLink.ts`），枚举型参数只认
   白名单取值（如 `eventsAutoban` 仅 `config`），非法值丢弃；消费后
   `history.replaceState` 清除 query，刷新不得重复触发。守卫：`tests/designGuard.spec.ts`、
   `tests/deepLink.spec.ts`。深链参数必须有产生方：`eventsAction` 已随「查看全部」
   不带筛选一并删除，无产生方的参数不得留存（§24-8）。

## 23. 增补裁定（2026-11-24 第十三轮，操作前预览 / 失败可见 / 未保存守卫 / 本地化）
1. **覆盖型操作提交前必须有预览，且还原与导入共用同一个弹框**：导入 / 还原是
   同一件事（还原 = 以服务器上的备份为数据源的导入），必须用同一个「导入配置备
   份」弹框与同一个预览接口（`POST /config/import/validate`，带 `backup_id` 时读取
   服务器备份），确认前可见跨版本告警、将被置为禁用的规则清单、其余告警与分类
   数量摘要；不得为还原另做确认框或另写一套预览（2026-11-25 用户裁定）。
   预览获取失败或预览无效时，在弹框内披露原因并**禁用确认**（服务器备份模式下
   可导入分类要等预览成功才知道，失败时同样显示原因，不得显示成「未选择导入分类」）。
2. **轮询类查看器的失败必须可见**：日志 / 事件流等自动刷新面的 `onError` 必须置位
   页面错误态（文案 + 重试入口，当前内容保留并注明），禁止只 `console.error`。
   分钟级同步写请求（`timeout: 0`）断连时必须提示「可能仍在后台执行」并给出审计入口。
3. **设置页未保存守卫：离开当前配置页即提示**：有未保存改动时，切到任何其它页面
   （含设置内的其它页，如基础设置 → 集群管理）都弹确认；确认离开 = 丢弃全部未保存
   改动（共享模型回滚到服务端值，切回来不得还看到改动）；设置页内任何直接切页的
   入口走同一守卫；刷新被 `beforeunload` 拦截。脏态以「当前表单 vs 最近一次保存/
   加载快照」判定，登记走 `useSettingsDraft` 单例（卡片卸载不清除）。
   （2026-11-24 用户裁定，取代此前「切设置内分页不触发」。）
4. **后端下发的展示名不得直出模板**：任务名、日志存储项名等由后端返回的中文字段，
   模板必须经 `utils` 词条映射渲染；映射用的标识应是语言无关的稳定键（§25-2、
   §25-3）。日志类接口的本地化提示由前端按标志（如 `truncated`）渲染，不得混进
   `content` 正文。后端拼装的成功文案与日志存储条的 `config_source` /
   `retention_note` 目前仍由后端按请求语言取译文——这是偏离 §25 的遗留实现，
   不得沿用，也不得新增。
5. **可配置跳转不缓存**（前后端共同口径）：由用户配置控制的 301 / 302（HTTP→HTTPS
   跳转、路径规则跳转、面板入口跳转）必须带 `Cache-Control: no-store`，否则修改或
   关闭跳转后浏览器仍沿用缓存的旧跳转。请求已是 HTTPS（`X-Forwarded-Proto: https`）
   时不得再跳到同一 https 地址（无限跳转），改为 400 + 说明。守卫：
   `internal/services/caddy_https_redirect_loop_test.go`、
   `caddygeoip/https_redirect_loop_test.go`。

## 24. 增补裁定（2026-11-24 第十四轮，用户复核裁定 3）
1. **状态列即开关**：有启停能力的列表对象（负载均衡规则、安全策略），「状态」列
   直接放启停开关——不再并列「启用/禁用」标签，也不把开关另放到操作列；形态与
   规则列表的状态开关一致（加载态、只读禁用并带提示）。
2. **字段描述只描述字段本身**：作用、取值范围、默认值；不得写变更说明
   （「不再…」「改为…」「之前…」「现已…」）。
3. **卡片内容与入口一致**：仪表盘的流量排行卡只呈现流量，不放跳转到规则列表的
   入口（「查看全部规则」已按用户裁定移除）。
4. **功能开关关闭 = 关联字段清空**（后端不变量）：受信代理开关关闭时，网段 /
   引用名单 / 请求头一并归一为空并落库，不再校验引用名单是否存在；保存与备份
   校验两条路径同一口径，不留失效引用。
5. **事件触发类型不单列威胁情报库**：经 IP 访问控制策略引用威胁情报库名单生效的
   拦截，触发类型记为「IP 访问控制」（归属策略仍是该 IP 访问控制策略）。威胁库
   不做独立归因，不为记录事件做任何额外的比对或查询，用户通过策略名识别。
6. **安全域叫法对照**（按业务逻辑统一，用户授权主审定名）：名单对象统称「IP
   名单」；阶段 1 的能力名统一「IP 访问控制」（不出现「IP ACL」缩写）；负载均衡
   规则不简称「转发规则 / 负载规则」；CC 阈值口径叫「请求速率」（不叫「突刺」）；
   事件表里指负载均衡规则的「规则」列头写全。保留成对词：「关联规则」（关系）/
   「绑定规则」（动作）、「手动黑名单」（名单）/「手动封禁」（动作）；「规则集」/
   「自定义规则」、「WAF」/「内容防护」不动。
7. **阶段编号保留**：阶段 0–3 是有意设计（展示请求处理管线），出现在安全策略页的
   类型页签与向导步骤、规则页「处理流程」弹框、事件日志的阶段标签，不得去掉。
8. **「查看全部」不带隐含筛选**：安全总览「最近拦截事件」的「查看全部」打开的是
   全部事件，不附加「仅拦截」条件（用户裁定不需要）。

## 25. 增补裁定（2026-11-25 第十五轮，多语言架构：后端给标识，前端出文案）
> 依据：项目所有者 2026-11-25 裁定「后端返回统一标准的状态码，前端根据选择的语言
> 展示即可」；原始设计记录是 2026-11-09 确认的「方案 C：键化存储」（后端存「键 +
> 参数」，前端有键就按语言渲染、缺键回落原文）。全文见 `docs/I18N.md` 第 0 节。
> 本节取代此前任何「后端按请求语言返回译文」的做法。

1. **界面文案只来自前端词条**。模板、脚本里给人看的文本一律走 `t()` / `tSafe`；
   后端 `message` 整句只作缺键时的回落，不是界面文案的来源。
2. **后端字段是标识或数据，不是文案**。渲染后端下发的名称、状态、分类、说明时，
   必须经「语言无关的标识（`message_key`、枚举码、稳定 ID）→ 词条」映射；映射
   未命中原样回落，不猜测。
3. **禁止把后端中文文本当标识**。不得新增：以后端中文为键的映射表（如
   `'删除': 'danger'`）、与中文字面量的比较（如 `x === '绕过'`）、对后端
   `message` 的子串或正则判断（如 `includes('失败')`）。需要区分语义时让后端
   返回稳定码/键——这属于接口变更，先呈报再实施。存量写法登记为遗留，只减不增。
4. **不得让后端产出界面文案**。前端改动不附带后端译文登记（`internal/i18n` 的
   catalog / 错误模板、`internal/apimsg`）。英文界面出现后端中文时：前端缺词条
   → 补词条；后端缺标识 → 呈报接口变更。
5. **结构化优先**。后端能给出结构化数据（计数、列表、标志位）时，前端用词条自己
   组句；不解析后端的整句文本。
6. **例外**：语言名称（「中 / EN」）、用户自己录入的数据、地理数据表里的中文原名，
   不算硬编码违规。
7. **守卫（2026-11-25 用户批准，已落地；基线钉、只减不增）**：
   - `tests/i18nArchitecture.spec.ts`——前端「把中文当标识」只减不增（与中文字面量的比较、
     含中文的子串 / 前缀判断）；模板不得写死中文（语言名称除外）。
   - `tests/i18nEnglishValues.spec.ts`——英文词条不得残留汉字（例外逐条登记白名单）。
   - 后端 `internal/apimsg/backend_text_ratchet_test.go`——后端英文译文登记数必须为 0、
     错误模板登记数必须为 0，响应 `Message` 直接写中文字面量的处数不得高于基线；
     `internal/i18n/backend_language_guard_test.go`——生产代码不得出现语言协商机制。
   新增「后端中文 → 词条键」映射表随迁移改为用稳定码，由第一条守卫在改成比较写法时拦下。
8. **响应消息按键渲染**（2026-11-25，语义键改造后；同日收尾：后端不再出译文）。响应信封带
   `message_key`（语义键 `域名.驼峰名`）时，前端用**自己的接口消息词条**按当前语言渲染提示
   文字。词条由 `npm run gen:api-messages`（在 `web/` 下）拼装到 `src/i18n/apiMessages.ts`：
   中文母本取后端目录 `internal/i18n/catalog_*.go`（只有 `Register(key, zh)`），英文取唯一
   维护源 `src/locales/apiMessages.en.json`（手写）；键集合双向对等由守卫钉住，不并入
   vue-i18n 词条树（键是语义键而非路径）。渲染与回落的顺序：
   - `message_params`：模板参数，JSON 字符串数组，按占位符顺序排列；元素就是后端填进
     `message` 的那段文本（后端 `Tf` 对每个实参做 `fmt.Sprint`）。带键响应一律经
     `apimsg.Envelope(code, key, args...)` 构造：一次调用同时产出业务码、中文母本
     `message`、`message_key` 与 `message_params`，实参只求值一次（实参常含
     `apimsg.ErrMsg`、脱敏、时间计算等函数调用，调用点不得再抄一份参数）。签名里没有
     请求上下文/语言参数：响应与 `Accept-Language` 无关。
   - 渲染与后端 `Tf` 同口径：`%s/%d/%v/%q` 各消费一个参数并原样填入（`%q` 两侧加引号），
     `%%` 输出一个 `%`，槽外写法原样保留；参数用完占位符原样留下、多出的忽略。
   - 有键、词条里有、参数具备（模板带占位符时 `message_params` 必须存在且元素全是字符串）
     → 前端渲染；其余情况（无键、词条缺失、参数缺失或形态不对）→ 回落后端 `message`
     原文，再回落既有的 `t('common.app.api.requestFailed')` 等兜底。
   - 只在响应拦截器做，调用方不必各自处理：两条失败路径（业务码失败、HTTP 失败）的
     提示文字与 `ApiRequestError.message` 同源；成功信封能按键渲染时，`message` 就地换成
     渲染结果（直接显示 `res.message` 的成功提示因此自动本地化），渲染不出则原样保留。
   - 5xx 固定文案不随请求语言变化：`internalErrorKeyed` / `securityErrKeyed` /
     `clusterErrorKeyedResponse` / `failAutoBackupAccessKeyed` 保留既有日志与审计口径，响应按
     「中文母本 + message_key + message_params」装配（`message` 取键的中文母本，前端按界面
     语言渲染）。
   - 守卫：`tests/apiMessagesParity.spec.ts`（生成文件与两侧来源逐字相等、键集合双向对等、
     英文译文无汉字与词间双空格、解析器判别自检）、`tests/apiMessage.spec.ts`（渲染与回落
     边界、覆盖后端目录全部占位符形态）、`tests/fixtures/apiMessage_format.json`（两侧共享
     夹具：后端渲染镜像与前端渲染器同一结果，Go 侧见 `internal/apimsg/envelope_test.go`）。

## 26. 增补裁定（2026-11-25 第十六轮，弹框与表单尺度）
> 依据：项目所有者 2026-11-25 裁定——弹框宽度「根据弹框内容、样式、布局决定」；说明文字两种位置都可以，原则是「尽量不要宽度不够导致折行，如果要折行则直接使用换行样式」；页脚按钮高度「根据内容决定」；短字段并排「根据设计和布局决定」；遵循直角原则。下表的数值与判据由主审按上述原则确定。

1. **弹框宽度按内容决定，档位表只作参考。** 宽度写作 `min(Wpx, 94vw)`（内容自适应的弹框可写
   `fit-content`），W 取恰好容纳内容的像素值，不限于表内数值（2026-12-26 用户裁定：宽度不需要固定
   标准，应根据内容调整——内容放不下就加宽，两侧留白多就收窄）。下表是常见布局的起点：一个弹框同时
   符合多档时从较大的一档试起，再按内容微调。顶边一律 6vh。不得使用其它视口上限。

| 布局类型 | 判据 | 宽度 |
|---|---|---|
| 紧凑表单 | 单列，不超过 4 个字段，且都是短输入（无多行文本、长地址、表格） | 520 |
| 标准表单 | 单列表单，可含多行文本或长地址，不超过 12 个字段 | 640 |
| 分栏表单 | 双列布局、含分区标题，或超过 12 个字段 | 760 |
| 复合编辑 | 含表格、代码编辑器、向导步骤条或预览区 | 960 |
| 数据控制台 | 以表格加筛选为主，没有表单编辑 | 1200 |

> 向导例外（2026-11-26 定稿）：**简单线性向导**（单列短字段 + 一个二维码/图示，无表格或编辑器）按内容取 520，不因「含步骤条」升到 960——960 会在窄内容两侧留下数百像素空白。复合编辑向导（含表格/编辑器/预览区）仍取 960。当前实例：MFA 绑定向导 = 520。

2. **弹框体一律限高。** 全局规则
   `.el-dialog .el-dialog__body { max-height: calc(100vh - 260px); overflow-y: auto }`，
   页脚始终在视口内；需要内部子区域各自滚动的弹框可在组件内覆写。各组件自写的限高
   公式（100vh − 300px、90vh − 130px 等）统一删除。
3. **页脚。** 右侧「取消 + 主操作」；主操作用动词（保存 / 创建 / 下一步），primary、
   loading；向导为「上一步 + 下一步 / 保存」；只读弹框只给「关闭」。辅助动作（测试连接、
   立即备份）放左侧。按钮高度跟随弹框内控件：标准表单 32；弹框内控件统一为 small 时 24。
4. **分区标题一律 `DialogSectionHeader`。** `<el-divider class="section-divider">` 这类
   分隔线式标题，在弹框与页面卡片内都废止，改用标准件。
5. **说明文字（2026-11-26 二次修订：折行取代省略号与文案压缩）。** 一律经
   `components/common/FormNote.vue` 渲染，全站只有两种形态：
   - **行内右置（默认）**：控件右侧同一行——`margin-left: 8px`、12px muted、**最多 2 行**
     折行（`line-height: 1.35`、`overflow-wrap: anywhere`，长单词可断），全文仍进
     `title` 悬停；**不得为了说明新增一行**，也不使用省略号裁掉文案。超过 2 行或含多句
     的说明降级为分区级说明块（不是改短英文）。只挂在短/中宽度控件（≤320px）旁：长控件
     （地址、域名列表、多行文本、满宽下拉、表格）放不下行内说明，其说明归入该分区说明块。
   - **分区级说明块**：仅「多句 / 含枚举解释 / 需要列表 / 带操作链接」的长说明使用——
     全宽虚线块、12px / 行高 1.6、上下 8px，置于该分区标题下，**每分区最多 1 条**
     （同一分区多条长说明合并进同一条块内分行呈现）；不得每个字段各一条。
   - 同一弹框内禁止「行内右置」与「控件下方说明行」并存；控件下方成行的说明行
     （旧 `form-tip-line` 形态）在弹框内废止。
   - 守卫：`tests/dialogFormRhythm.spec.ts`（R1 旧写法 / R2 每分区一条块 / R3 间距
     token / R4 标签列自适应（label-position="left" label-width="auto"）/ R5 无硬编码 hex，并含判别自测防守卫空转）。
6. **标签列按内容自适应（2026-11-30 用户裁定，取代 112/144 两档）。** `el-form` 一律写
   `label-position="left" label-width="auto"`：EP 以本表单最长标签为标签列宽，短标签与控件之间
   只隔右内边距 12——固定 144 让短标签离控件一大截（用户实测「表单标题距离输入框太远」）。
   不写固定宽、不写 `$flw()`；标签最长 240，超出折行（最多 2 行）。**一步 / 一个弹框一个表单**：
   自适应是按表单取最长，同一步拆成多个表单会让各分区控件列起点错开。
7. **字段宽度按内容四档（§27.35，2026-11-30 用户裁定：根据内容给合理宽度，不撑满）。**
   短 160 = 数字 / 端口 / 时长 / 时间 / 短枚举下拉；中 320 = 名称 / 邮箱 / IP / 日期时间 / 一般单选下拉；
   长 480 = URL / 域名 / 路径 / 长标识；满字段列 = 多值（多选 / 标签 / 级联多选）、多行文本、
   结构化编辑器。模板用令牌 `--form-control-w-short|mid|long` 内联声明，满列写 `width: 100%`。
   **控件基准宽不得超过字段列**（2026-12-03）：页面卡片封顶 `min(480px, 100%)`，其余输入类控件兜底
   `max-width: 100%`——行高带伪元素在首行占位，flex 换行判定看的是经 min/max 钳制后的基准宽（不看
   flex-shrink，收缩发生在分行之后），基准宽超列的控件会被
   整体挤到第二行（en 长标签字段实测比标签低 32px）。守卫 `dsForm.spec.ts`。
   同一表单里同类内容同档；带边框的内容块（卡片 / 表格）右缘 = 字段列右缘。
8. **短字段并排。** 同一行可以并排的只有「短」「中」宽度且没有块级说明的字段；长
   文本、地址、多行、带块级说明的字段独占整行。并排的两个字段标签宽度一致、输入壳
   严格同高（§18-3）。
9. **输入壳高度一律 28**（含日期、时间选择器与数字输入；多行文本域除外）。
10. **直角。** 卡片、图标块、步骤卡、标签、徽标、提示条、代码块一律 0 圆角；只有真正
    的圆点、头像、加载圈保留圆形。§1 白名单相应收窄为：stat-icon 与 stat-item 8px、
    通道类型图标 10px、饼图扇区 4px。
11. **遮罩层级高于页脚与侧栏底部用户区。**
12. **页面卡片表单。** 同一页里相邻卡片的版式一致：说明文字位置、分组标题样式（用
    `DialogSectionHeader`）、保存与取消的位置（卡头右侧，§16）都相同。
13. **守卫**（`tests/dialogFormScale.spec.ts`，基线钉、只减不增）：弹框宽度必须写作 `min(Wpx, 94vw)`
    或 `fit-content`（W 按内容取值，§26-1）；分隔线式分区标题的出现次数；样式里白名单外的非零圆角选择器数；页脚
    里排在主操作右侧的其它按钮数。表单基座（说明形态 / 间距 token / 标签宽 / 硬编码色）
    由 §26-14 的 `tests/dialogFormRhythm.spec.ts` 承担。

14. **弹框表单基座 `.dlg-form`（2026-11-26 定稿，token 全部在 main.css；弹框内禁止自写间距）。**
    - **三段式留白**：标题区左右 32 / 上下 20（2026-11-30 用户裁定：24 太贴边）；标题 18px/600、
      副标题 13px muted、与标题间距 4；标题区→正文 16；正文左右 32 / 底部 8；正文→页脚 16；
      页脚内边距 16 / 32，页脚右对齐、按钮间距 12。卡片正文与卡头左右留白同为 32（`--card-pad`），
      卡头标题、分区标题、标签、说明同一条左缘。
    - **字段行**：标签列按内容自适应（§26-6，文字**左对齐**，左缘 = 分区标题 / 说明左缘；
      右内边距 12；同一表单内控件列起点一致）；字段宽度按内容四档（§27.35）；
      行间距 12、分区间距 24、分区标题上间距 20。
    - **英文标签过长时的优先级（2026-11-30 修订：标签位置不随长度改变）**：① 允许折行到
      2 行（`white-space: normal`、`line-height: 1.25`、`overflow-wrap: anywhere`，长单词
      可断）② 超过 2 行则升 144 档 ③ 仍超 2 行就保持 144 档继续折行——**不改标签上置**
      （§27.34：全站只有「标签在左」一种形态）。**不靠精简英文文案、不靠 nowrap+省略号**。
    - **留白分层（2026-11-26 二次修订，用户实测「编辑消息模板」语言行贴头后确立）**：
      三段 padding 钉在 **Element 部件**上（`.el-dialog__header` / `.el-dialog__body` /
      `.el-dialog__footer`，token 见 main.css「弹框三段式」），**不依赖任何组件类名**——
      未挂 `.dlg-form` 的自定义布局弹框同样拿到 24px 正文留白；`.dlg-form` 只表达表单行/
      标签/说明语义。**组件内禁止覆写这三段的 padding**（守卫 R6），要贴边的内容做成内部
      子元素（代码编辑器滚动区、表格容器）。正文首末子元素 margin 归零。
    - **页面级表单（`.page-form`）**：页面卡片内的 `<el-form>` 挂 `.page-form`，与弹框共用
      同一套字段行（行距 12）、标签（112/144，允许 2 行）、说明（FormNote 两种形态）口径；
      说明默认行内右置，不再保留 `form-tip-line` / `form-tip-inline` 裸类。
    - **对齐与网格**：开关与单行文本基线对齐，开关右侧说明同样行内单行；单选卡（负载策略
      等）3 列网格——图标 16 + 标题 13/500 + 描述 12 muted 单行，卡高固定 64，间距 12。
    - **分区标题**：竖条 3×14、标题 14/600，竖条左边缘与字段/卡片内容左边缘对齐。
    - **窄屏 <560**：标签自动上置、控件满宽、行距 10；弹框宽度仍按 §26-1 写作 `min(Wpx, 94vw)`。
    - **落地批次**：2026-11-26 首批 = 规则向导、策略向导全部步骤；同日第二批铺满全站
      27 个含 `<el-dialog>` 的 SFC（61 个弹框）及其内部说明片段组件（PathRulesEditor /
      ProxyTimeoutFields），全部挂 `.dlg-form`、说明改 FormNote、标签宽收到 112/144。
      `components/settings/RestoreResultDialog.vue` 由另一批次整改，守卫里显式排除。
    - 守卫：`tests/dialogFormRhythm.spec.ts`（R1 旧写法 / R2 每分区一条块 / R3 间距 token /
      R4 标签宽两档 / R5 无硬编码 hex / **R6 三段留白不得在组件内覆写** / **R7 标签与行内
      说明允许折行、行高收紧、不得 nowrap 或省略号**，均含判别自测）。


## 27. 全站设计系统 v1.1（10 家族覆盖；**取代** §2/§3/§4/§6 与旧表格/按钮口径）

> 来源：`.omp/local/design-system-v11.md`（草案，2026-11-26）。本节是该方案并入仓库的**权威落地版**：
> 条款编号 `DS-<域>-<n>` 与守卫一一对应，未落地部分显式标 **待做（B4/B5）**。
> **落地状态**：B0 令牌 ✅、B1 骨架/卡片 ✅、B2 表格 ✅、B3 表单与控件 ✅、B4 颜色与语义 ✅、B5 图表与交互件 ✅。
> 本节新增/修订的条目优先于 §1–§26 的同主题旧文；冲突时以本节为准（下方「取代清单」逐条列明）。

### 27.1 取代清单（旧文失效，保留供溯源）

| 旧条目 | 本节裁定 | 原因 |
|---|---|---|
| §2 卡片「表格卡必须 `:header-cell-style`」 | **删除**；表头视觉只来自 main.css 表格契约（27.4） | 23 处分叉表头字面量，颜色/字重各写一套 |
| §4 图表「空态渲染 `el-empty`」「body 定高 240–280」 | 空态走 `EmptyState`；高度只 280/360/480（B5） | 裸 el-empty 53 处、5 种高度 |
| §6 表格整节（stripe/header-cell-style/`el-select` 宽 ≤120/空态裸 el-empty） | 由 27.4 DS-TB 取代：表头 44 左对齐、行 52、单元格 12×16、控件宽 160/320、空态 EmptyState | 87 处 `align="center"`、12 处空串空态 |
| §10 按钮一致性（按页各定尺寸） | 由 27.5 DS-BT 取代：位置→尺寸矩阵、size 显式、text 废止 | 186 个无 size 按钮、10 个 text |
| §8 表单「控件宽度按需」 | 由 27.5 DS-IN 取代：只 160/320/满宽，标签只 112/144 | 19 种内联宽、38 处越档、`$flw` 运行时加宽 |
| v1 §3.3 DataTable「td padding 8 / 行高 38–46」 | **行高 52、单元格 12×16、表头 44** | 52 = 操作列 28 + 2×12，操作列不再撑行 |
| v1 §5.4 行高 CDP 断言 38–46 | **52** | 同上 |
| §2.2 卡片边框 `#e5e7eb` | **`#ebeef5`（现值）** | B0 落地值与 designTokens 同值；改色属视觉变更 |

### 27.2 令牌（唯一声明处：`src/styles/main.css :root`；颜色区由 `tests/dsTokens.spec.ts` 与 `src/designTokens.ts` 逐值对表）

几何/控件/交互令牌（本节新增，均在 `:root`，组件禁再写字面量）：

| 令牌 | 值 | 用途 |
|---|---|---|
| `--row-h` / `--row-h-head` | 52 / 44 | 表格行高 / 表头高 |
| `--cell-pad-y` / `--cell-pad-x` | 12 / 16 | 单元格纵横内边距 |
| `--tag-h` | 22 | 标签高度 |
| `--table-h-sm/md/lg` | 240/360/480 | 表格容器高度三档 |
| `--icon-2xs/xs/sm/ms/md/lg` | 12/14/16/18/20/24 | 图标六档（禁 `<el-icon :size>`）；12 = 行内小图标（下拉箭头），14 = 辅助小图标（字段帮助问号、还原结果弹框的提示与警告图标、服务控制卡勾选），18 = 统计卡图标（2026-12-26 用户裁定） |
| `--icon-btn` | 28 | 纯图标按钮正方形 |
| `--focus-ring` | `2px solid var(--primary)` | 全局焦点环 |
| `--motion-fast` | `150ms ease` | 交互过渡 |
| `--tooltip-max-w` / `--tooltip-delay` | 360px / 200ms | tooltip 宽度/延迟单源 |

间距尺（DS-SP-1）：`padding/margin/gap` 只允许 `{0,1,2,4,6,8,12,16,20,24,32}px`（1px=描边）与 `auto/100%`；负间距 0。
字号 9 档、行高 4 档、圆角/阴影/层级沿用 B0 值。

### 27.3 家族条款总表（97 条既有 + 27.10 并入 92 条；✅=已落地并有守卫，⌛=待做）

| 家族 | 条款 | 关键取值 | 状态 |
|---|---|---|---|
| 图表 DS-CH 12 | 只经 `v-chart`+`chartBase`；3 档高 280/360/480；色序 c1–c6；空态 EmptyState；骨架加载 | ✅ B5 |
| 图标 DS-IC 8 | 尺寸 16/20/24；纯图标按钮=IconButton 28；装饰 `aria-hidden` | ✅ IC-1/4/5 守卫 |
| 按钮 DS-BT 10 | 位置→尺寸矩阵；每容器 ≤1 primary；`text` 废止；原生 button 白名单 | ✅ B3 |
| 输入 DS-IN 10 | 高 28；宽 160/320/满宽；标签 112/144；rows 3–6；large 白名单 | ✅ B3 |
| 标签 DS-TG 8 | 高 22、`small`、`plain`、5 语义色单源 `statusTone`（唯一例外：多选框内标签 20 高，见 DS-IN-16） | ✅ B4 |
| 表格 DS-TB 14 | 表头 44 左对齐；行 52；单元格 12×16；空态 EmptyState；分页单源 | ✅ B2 |
| 注释 DS-NT 9 | 说明只经 FormNote；tooltip 延迟 200/宽 360；警示条四型 el-alert | ✅ NT-1/5/6/7；NT-2/3/4 待 CDP |
| 状态 DS-ST 8 | 焦点环全局单源；禁 JS hover；transition 150ms | ✅ ST-2/4/8；ST-6 待 B4 |
| 间距 DS-SP 6 | 令牌尺；负间距 0；gutter 16 | ✅ SP-1/5（白名单外 0） |
| 交互件 DS-WD 12 | 分页只 TablePager；Switch 16（2026-11-30 由 20 调小）；Tabs/Steps/CodeEditor 尺寸 | ✅ B5 |
| 外壳 DS-SH 8 | 侧栏 220/64、菜单 44、折叠无障碍、浮层 1901/1900 | ✅ 冻结钉（27.11） |
| 认证 DS-AU 8 | 卡 400、large 白名单、错误单通道、QR 220 | ✅ 冻结钉（27.12） |
| 大屏 DS-TS 10 | `--ts-*` 域隔离、KPI 32/11、aria-pressed、减少动效 | ✅ 令牌 + 例外（27.13） |
| 日志 DS-LG 12 | `.log-viewer` 55vh/320/700、13px、工具条在页签外（结构归 DS-TL）；库更新弹框日志持续自动刷新可关闭 | ✅ 27.14 |
| 流程 DS-FL 8 | 节点/连线语义、单展开、90ms、reduced-motion | ✅ 冻结钉（27.15） |
| 行编辑 DS-RE 7 | 弹框内 1 层分组卡、行操作 aria、行级错误 | ✅ 冻结钉（27.16） |
| 导入 DS-IM 8 | 文件选择、分类 chip aria-pressed、确认四门 | ✅ 本批补 aria（27.17） |
| 筛选 DS-FT 8 | `.filter-bar`/`.table-toolbar` 单源、宽 160、日期 320/360 | ✅ **本批落地**（27.18） |
| 实时 DS-LV 7 | 5/15/30/60s、可见性停表、暂停保留内容 | ✅ 冻结钉（27.19） |
| 输入扩展 DS-IN 11–15 | 级联/自动完成 320 或满宽、日期精度两档、搜索 320 | ✅ 本批令牌化（27.20） |
| 向导 DS-WD 13–15 | 步骤跳转门、三态、退出确认 | ✅ 冻结钉（27.21） |
| 详情 DS-NT 10–12 | KV 标签 112、gap 8×24、禁与 descriptions 并用 | ✅ 本批落地（27.22） |
| 排序 DS-TB 15–17 | 只时间/数值列、三处白名单、禁 default-sort | ✅ **本批落地**（27.23） |
| chip DS-TG 9–13 | StatusTag 收敛 + 12 类白名单锁定 + 摘要 chip「对象 › 操作」结构 | ✅ 27.24 |
| 工具行 DS-TL 6 | 两槽：左上下文、右动作簇；三种位置；组间 1×14 分隔线；单源 | ✅ **27.38** |
| 视口 DS-VW 3 | 验收 1920×1080 唯一基线；1568/1280 仅回归；中英双态各截一次 | ✅ **27.39** |

### 27.4 表格（DS-TB，B2 已落地）

取值：表头 44（13px/600/`--text-regular`/`--surface-head`/**左对齐**）、行 52、单元格 `.cell` 12×16、
文字 13/1.5；数值列 `align="right" + header-align="left" + class-name="is-num"`（tabular-nums）；
操作列统一 `.row-actions`（flex/center/gap 8/28，包裹层同 28）；空态 `EmptyState` 或非空 `:empty-text` 纯文本（口径见 DS-TB-6）；
分页唯一实现 `components/common/TablePager.vue`（layout=`total, sizes, prev, pager, next, jumper`，
page-sizes=`10/20/50/100`，容器 `.ds-table__pager` 右对齐、上距 16）；表格高度只 240/360/480 或 `TABLE_HEIGHT`。

- **DS-TB-1** 表头视觉只来自 main.css `.ds-table` 契约；组件 `header-cell-style` = 0。✅
- **DS-TB-2** 表头左对齐；`align="center"` 全站 0。✅
- **DS-TB-3** 每个 `align="right"` 同标签含 `header-align="left"` + `is-num`。✅
- **DS-TB-4** 行高 52、单元格 12×16、表头 44（CDP 断言见 `check:row-align`）。✅
- **DS-TB-5** 列表表 stripe；键值详情表可 `ds-table--plain`（未强制改造，随 B4 颜色批收口）。✅（保持现状，不再逐表改造）
- **DS-TB-6** 空态口径（2026-12-07 用户裁定，措辞对齐落地，见 §27.42）：禁裸 `<el-empty>` 与 `empty-text=""`；图文空态用 `EmptyState`；表格内允许**非空** `:empty-text` 的纯文本空态（EP 默认或一句话文案，不配图）；密钥页主表是有意保留的纯文本例外（`keysAccessOverview.spec.ts` 钉住）。✅（守卫 `dsTable.spec` DS-TB-5/6：裸 el-empty、空串、`#empty` 槽三种形态）
- **DS-TB-7** 分页单源（`<el-pagination>` 只在 TablePager；无自建 `*-pagination` 容器类）。**分页行说明位**（2026-12-03 用户裁定；2026-12-16 纳入日志统计）：说明与 `LogStorageBar` 只经 `TablePager` 的 `#notes` 插槽，说明只在位内换行、分页器恒在行尾；页面不得把说明或日志统计直接放在分页器旁，也不得另建页脚 flex 或用 `margin-right:auto` 拼接（操作日志整句提示曾把分页器挤到第二行；安全/操作日志的统计条曾因双页脚链路与分页器错位）。说明位正文与分页器统一 13px，`LogStorageBar` 继承该字号；徽标保持组件自身语义尺寸。✅
- **DS-TB-8** 操作列（含无表头 `label=""` 单按钮操作列，如弹框内删除/查看列）必须包 `.row-actions`、按钮 `size="small"`，且无表头文字操作列固定 `width >= 80`（扣除 `2×16px` `--cell-pad-x` 后留足 `≥48px` 内容宽，确保中英文「删除 / Delete / 查看 / View」不截断且与 28px 行内控件中线对齐）；定义只在 main.css；`.op-buttons` 已删除。✅
- **DS-TB-9** 加载态统一 EP `v-loading`；遮罩底色单源 main.css，组件禁写。✅
- **DS-TB-10** 高度 ∈ {240,360,480} 或 `TABLE_HEIGHT`。✅
- **DS-TB-11/12** 排序仅数值/时间列、单列、无 `default-sort`；固定列只右。→ **被取代，不再独立跟踪**：排序三要求由 DS-TB-15/16/17 承接（可排序列白名单 + 显式 `sort-orders`、单列客户端排序、三处现状白名单），固定列由 DS-TB-19/20 承接（操作列 `fixed="right"`、横向滚动时必须无固定列）。
- **DS-TB-13** 表格字号 13，英文不缩小（12px 特例已删）。✅
- **DS-TB-14** 表格内控件不改变行高（switch 16/tag 22/button 28）。✅ CDP 随 `check:row-align`。

### 27.5 表单与控件（DS-IN / DS-BT / DS-IC / DS-NT / DS-ST，B3 已落地）

- **DS-IN-1** 输入/选择/数字框高 28（`large` 白名单：Login/MfaBindingWizard/RestoreResultDialog）。✅
- **DS-IN-2** 控件内联宽只 160 / 320 / 100%（或 `--form-control-w-short|mid`）；标签宽只 112/144，`$flw` 已删除（语言无关）。**DS-IN-11**：独占一行的输入类控件不写内联宽度（全局规则撑满）。✅
- **DS-IN-3/10** 控件 size 只 default/small；行内按钮 24。✅
- **DS-IN-5/6** 数字走 `el-input-number`；文本域 rows 3–6。✅
- **DS-IN-7** 日期/时间宽 320，无内联宽。✅
- **DS-IN-8/9** 聚焦/错误/禁用/只读走 EP 令牌；多选高度 auto。✅
- **DS-BT-1/2** 位置→尺寸矩阵；每容器 ≤1 primary。✅（CDP 页头 32/卡头 24/行内 28 随实拍）
- **DS-BT-3** `<el-button text>` = 0（全部 `link`）。✅
- **DS-BT-4** 组件不给 `.el-button` 写字面高度（走 `--btn-h-sm` 等令牌）。✅
- **DS-BT-9** 原生 `<button>` 仅 10 个文件/27 处白名单（暗色大屏、分页箭头、语言切换、折叠头、OIDC、自绘触发器/卡片/chip），逐类理由见 `tests/dsControls.spec.ts`。✅
- **DS-BT-10** `size="large"` 只在 Login / MfaBindingWizard / RestoreResultDialog。✅
- **DS-IC-1/4** 图标尺寸走 `--icon-*`（禁 `:size`）；纯图标按钮用 `IconButton`（28×28、`label` 必填、aria-label）。✅
- **DS-NT-1** 说明只经 `FormNote`；legacy `form-tip-inline/line` = 0。✅
- **DS-NT-5/6** tooltip `:show-after="200"` 唯一；宽度全局 360（错误详情 420，`popper-style` 白名单）。✅
- **DS-NT-7** 警示条只 `el-alert` 四型（error/warning/success/info）；`closable=true` = 0。✅
- **DS-ST-2** `:focus-visible` 全局单源（main.css 一条，`--focus-ring`，不带 `#app` 前缀以覆盖 teleport 弹框）；组件侧只留 `.cell-tip` / CodeEditor / ThreatScreen 白名单。✅
- **DS-ST-8** `outline:none` 只允许有替代焦点环（EP 表单控件内层、代码编辑器、暗色画布）。✅
- **DS-SP-1/5** 间距令牌尺，负间距白名单外 0（ThreatScreen 32 条随 B4；AccessibleLink/IPLocationAction 命中区扩展 2 条登记）。✅

### 27.6 组件层（`src/components/common/`）

| 件 | 状态 | 契约 |
|---|---|---|
| `PageHeader` | ✅ B1 | 标题 18/600、desc 13/单句；操作 32；纵向节奏由 `.page` gap 提供 |
| `SectionCard` | ✅ B1 | 卡头 48、标题 14/600、图标 16、操作 24；`flush` 表格卡 |
| `FormNote` | ✅ 既有 | 行内右置（≤2 行）/ 分区块（每区 ≤1） |
| `EmptyState` | ✅ B2 | `variant: page/card/table/inline`；包 `el-empty`；禁裸用 |
| `TablePager` | ✅ B2 | 分页唯一实现（layout/page-sizes 单源；其余属性透传） |
| `IconButton` | ✅ B3 | 28×28、图标 16、`label` 必填、disabled 无 hover |
| `FormRow` | ✅ 27.29.2 | 自绘行唯一形态（DS-FR-1）：标签 112/144 文字左对齐、盒 32 高、#unit/说明同中线 |
| `StatCard` | ✅ 27.31 | KPI 唯一实现（DS-SC-1/6）：唯一形态「图标块 + 数值 + 指标名」（row/split/plain 三种布局），页面禁自写 `.stat-value` 等 |
| `DataTable` | ⌛ | 仅剩 DataTable 未抽取（当前由全局契约 DS-TB-* + 页面组合承担） |
| `StatusTag` + `utils/statusTone.ts` | ✅ B4 | 5 语义 tone 单源；`el-tag` 高度 22/plain/small |

### 27.7 守卫映射（`npm test` 必跑；R-1 变异自检内建）

| spec | 覆盖 | 说明 |
|---|---|---|
| `tests/dsTokens.spec.ts` | 颜色/面/线令牌、EP 公式 | B0 |
| `tests/dsPageSkeleton.spec.ts` | 页面骨架/卡片/PageHeader | B1 |
| `tests/tableRowActions.spec.ts` + `npm run check:row-align` | `.row-actions` 单源 + 真实几何 dy ≤0.5px、说明 ≤2 行 | 既有 + B2 |
| `tests/dsTable.spec.ts` | DS-TB-1/2/3/4/6/7/8/9/10/13 | **B2 新增** |
| `tests/dsForm.spec.ts` | DS-IN-1/2/6、DS-IN-16 多选换行节奏、标签两档、`$flw` 删除、form-tip=0 | **B3 新增** |
| `tests/dsControls.spec.ts` | DS-BT-1/3/4/9/10、DS-IC-1/4、tooltip 200/360、警示条四型 | **B3 新增** |
| `tests/dsSpaceFocus.spec.ts` | DS-SP-1/5、DS-ST-2/4/8 | **B3 新增** |
| `tests/dsColor.spec.ts` / `dsTag.spec.ts` | 颜色/标签 | COL-1~3、TG-1~4/8；威胁域两侧对表 | **B4 新增** |
| `tests/dsChart.spec.ts` / `dsWidgets.spec.ts` | 图表/交互件 | CH-1/2/3/4/8/9/10/12；WD-1/2/3/4/7/9/10/11 | **B5 新增** |
| `tests/dsSemantics.spec.ts` | 语义/基线行为 | statusTone 全函数、chartBase 三档基线、feedback 三类参数、threatAlpha | **B4/B5 新增** |
| `tests/dsPatterns.spec.ts` | G/S 并入条款 | DS-FT/LG/TB/NT/TG/SH/AU/TS/IM 共 11 组断言（每组含 R-1 自检） | **27.10 新增** |
| `tests/dsLayout12.spec.ts` + `npm run check:layout` | 27.28 实测补条 | DS-TB-18/19/20、DS-DG-2/3/5、DS-FM-1/2/5、DS-C-6、DS-P-8、DS-COL-4（静态）；几何判据用真实 Chromium | **27.28 新增** |
| `dsNote / dsResponsive` | 注释/响应式 | — | ⌛（不属于 B4/B5） |
| `tests/zeroRadius.spec.ts` + `check:layout` RAD-0 | 27.31 零圆角 | 全域非 0 圆角=0；EP 皮肤归零；圆点改 8×8 方点；ECharts 图例 rect/无 borderRadius；CDP 抽样 computed=0px | **27.31 新增** |
| `tests/statCard.spec.ts` + `check:layout` SC-1 | 27.31 KPI 单源 | 20/600 等宽数字、单位 13/600、指标名 12/400 灰字（27.37.3）、说明 12；四类 KPI 面必须消费 StatCard | **27.31 新增** |
| `tests/dsTable.spec.ts`(TB-22 放宽) + `check:layout` TB-23 | 27.31 时间列 auto-fit | 列宽=文本自然宽+单元格内边距（留白 ≤24）且域名列吸收 ≥60% 剩余宽 | **27.31 新增** |
| `tests/dsDialogDescriptions.spec.ts` + `check:layout` D-1…D-6/D-8 | 27.33 全弹框说明布局 | 63 弹框清单与 DialogHeader、说明容器不在字段壳、字段必有标签（按 `.el-form-item` 容器配对可见标签）、同弹框形态唯一、ad-hoc 说明类冻结、禁截断（带 `:title` 全文的元信息行除外）；几何 D-1…D-6 在 18 组弹框 recipe 上实测（左缘/行数/宽度/重叠/溢出），R-1 各一条 | **27.33 新增** |
| `tests/dsPatterns.spec.ts`/`dsFormScope.spec.ts` + `check:layout` FT-12 | 27.31 筛选行单行 | 1568 视口筛选行数=1、控件总宽 ≤ 内容宽；1280 换行后末行无孤儿 | **27.31 新增** |
| `tests/dialogToolbarTwoSlot.spec.ts` | 27.38 工具行系统 | DS-TL-2/4/6：两槽 CSS 形态、分隔线位置、禁内联；含变异自检 | **27.38 新增** |
| `tests/customRuleCondChip.spec.ts` | 27.24 摘要 chip | DS-TG-13：两段结构、不带头名、nowrap、两段颜色可区分；含变异自检 | **27.24 新增** |
| `tests/rulesTableLayout.spec.ts` | 27.28.2 列宽分配法 + 27.41 三档预算 | DS-TB-21/26：规则表各列绑定单源、三档合计 ≤ 容器、断点与档内不变量、宽档像素表；含变异自检 | **27.28.2 新增，27.41 重写**（原 `rulesTableEnWidthBudget.spec.ts`） |
| `npm run check:layout`（TB-21/FT-12 @1568/1280）+ 1920×1080 实拍 | 27.39 验收视口 | DS-VW-1/2：几何测量与截图只在 1920；1568/1280 只做已登记回归项 | **27.39 新增** |

### 27.8 B2/B3 验收数字（落地前 → 落地后）

| 项 | 前 | 后 |
|---|---|---|
| `align="center"` | 87 | **0** |
| `header-cell-style` | 23 | **0** |
| `empty-text=""` / 裸 `<el-empty>` | 12 / 53 | **0 / 0**（54 处 EmptyState） |
| 直写 `<el-pagination>` | 18 | **0**（18 处 TablePager；唯一实现内 1 处） |
| 操作列 `.row-actions` | 7 列 | **21 列**（14 列补包裹） |
| 原生 `<button>` | 34 / 11 文件 | **27 / 10 文件**（IP 弹层 7 处改 el-button；其余逐类白名单） |
| 无 `size` 的 `<el-button>` | 186 | **0**（IconButton 内部 1 处由组件固定 28） |
| `text` / `circle` 按钮 | 10 / 1 | **0 / 0** |
| 控件内联宽越档 | 38 / 19 值 | **0**（160/320/100% 三档） |
| 控件高度越档（32px 覆写） | 1 | **0**（28） |
| legacy `form-tip-*` | 24 使用 / 10 文件 + 4 条 CSS | **0** |
| tooltip 无延迟 / 非 200 延迟 | 86 / 10 | **0 / 0**（全 200）；宽 360 全局 + 420 错误详情 |
| 本地 `:focus-visible` | 16 / 11 文件 | **1**（`.cell-tip` 白名单）+ main.css 全局 1 条 |
| `outline:none` | 4 | **2**（CodeEditor / ThreatScreen 画布）+ main.css EP 控件例外 |
| 间距越档声明 | 211 | **35**（全部白名单：ThreatScreen 32 随 B4、命中区 3） |
| 块级说明（FormNote block）在 flex 行内的宽度 | 被压成控件右侧窄柱/溢出卡片（英文 5–7 行） | **basis 100% + 容器 wrap**，独占一行（守卫 dsForm DS-NT-3） |

### 27.8b B4/B5 验收数字（落地前 → 落地后）

| 项 | 前 | 后 |
|---|---|---|
| 白名单外色值字面量 | 921 | **0**（仅 6 个单源文件持有字面量，逐条理由见 `tests/dsColor.spec.ts`） |
| 威胁大屏色值 | 111 hex + 83 rgb（页面内联） | **0**（`--ts-*` 35 令牌 + `threatTokens` JS 镜像，两侧逐值对表） |
| 图表色板套数 | 6 | **1**（designTokens c1–c6；`chartTheme` 仅别名） |
| `el-tag` 直用 | 223 | **0**（223 → `StatusTag`；唯一实现内部 1 个 `el-tag`） |
| 动态 `:type`（标签） | 91 处 / 80 种写法（含三元） | **0**（全部经 `utils/statusTone` 函数；模板禁三元与裸字面量） |
| 标签高度 | small=20，仅操作列 22 | **22 全站**（`--tag-h` 全局契约；`size` 调用方 0） |
| `effect="dark"` / `effect="light"` | 2 / 23 | **0 / 25（10 文件白名单：统计/健康汇总块）** |
| 图表页接 `chartBase` | 2/5 页 | **5/5 页（15/15 实例）** |
| 图表容器高度 | 5 种 px + 2 处内联 | **3 档令牌**（`--chart-h-sm/md/lg`；当前全用 sm=280） |
| 图表 tooltip/legend 字面量 | 5 页 7 组 | **0** |
| 图表加载态 | 3 种（含自绘 shimmer） | **`el-skeleton` 单源**（`tm-skeleton`/`tm-shimmer` = 0） |
| `el-switch size` / 高度 | 13 small / 20 | **0 / 20 全局** |
| Tabs 内容边距 hack | 2 文件 | **0**（全局 `.el-tabs__content` 上距 16） |
| Steps 英文放大 | 1（14px 特例） | **0**（13 全语言） |
| `ElMessage` 直用 | 40 文件 / 242 调用 | **1 文件**（`utils/feedback`；offset 20 / duration 3000 / grouping；阻塞警告唯一 `toast.block`） |
| CodeEditor 高度 | 220 / 420 | **240 / 480**（aria-label 全量） |
| Markdown 预览排版 | 页内两份 `:deep` 规则 | **`.md-preview` 单源**（正文 13/1.6、表格 12、标题 16/14） |
| 滚动条 thumb | `--border-light`（废弃别名） | **`--border-strong`** |

### 27.9 门禁命令（每批必跑）

```bash
cd web
npm test                 # 全量 spec（含本节全部守卫）
npm run typecheck:src
npm run typecheck:test
npm run build            # 含覆盖率定向门禁 + vite build
npm run check:row-align -- --base <实例> --user <u> --password <p>
```
- **覆盖率定向口径（取代全局阈值阻断）**：全局分支阈值 91 贴实测区间上沿（V8 分支统计非确定，纯数据/词条改动也假红），不再作为阻断位。阻断 = `scripts/coverage-gate.mjs` 两判据：①「本轮」改动集 = 自**最近发布 tag**（`git describe --tags --match 'v[0-9]*' --abbrev=0 HEAD`，取不到可达 tag 时回落 HEAD 工作树口径并打印一行说明）以来的 `web/src` 差异 + 未跟踪，限 `src/**/*.ts`（排除 `*.d.ts` 与 `src/types/**` 纯声明面），逐文件分支覆盖率 ≥ **55**（塌方检测下限——改动模块没配真测试会落到 0-40%；不取更高是给 V8 单文件分支统计 ±0.3-1pt 抖动留余量，避免贴线假红回潮）；②改动文件必须出现在覆盖率报告（未被任何 spec 加载 = 无覆盖率行 = 红）。全量行/分支/函数（80/91/88）只在脚本输出里作参考打印，不阻断。git 解析的**异常失败**（tag 存在而 describe 失败、diff/ls-files 非 0——tarball/tag 对象损坏等形态）必须非零退出并打印原因，不得与「确定无 v* tag 的回落」「本轮无改动」混同；测试子进程异常死亡（signal 终止 / 非数值或负退出码）一律判失败，不得 `exit(null)=0` 假绿。`.vue` 组件不进 node 覆盖率面（由字面量钉测承担）。守卫：`tests/viewsWiringGuards.spec.ts` build 门禁测试钉脚本路径、阈值区间 [55,91) 与两判据存在。

---

## 27.10 覆盖矩阵缺项并入（G-01…G-14 / S-01…S-15）

> 来源：`.omp/local/content-coverage.md`（2026-11-26 只读采集，17 页现场 + 源码 + 现有标准三分法）。
> 该矩阵给出 **14 项标准缺项 G** 与 **15 项特殊形态 S**，此前不在任何条款内——界面照旧、
> 但「改成什么样算对」无据可判，也无法阻止劣化。本节把它们逐项并入 §27，并写明处置档位。
>
> **约束（本批未越界）**：不改任何文案（需新增词条只登记待批，见 27.26-14）；不减任何功能
> （矩阵 §6 的能力表逐页核对）；不臆造能力（批量选择、日志导出等现状为 0 的不得新增）。

### 27.10.1 三档处置（每项必须落一档，禁止留空）

| 档 | 含义 | 要求 |
|---|---|---|
| **A 落地** | 形态可统一且收益可度量 | 本批改代码 + `tests/dsPatterns.spec.ts` 断言「新形态存在 + 旧形态 0」 |
| **B 冻结** | 形态成立但重做风险 > 收益，或跨域耦合深 | 不改代码；断言**现状值/唯一实现**（防漂移、防第二套写法），条款写「现值即标准」 |
| **C 白名单** | 确实不能统一（能力超出通用件、或域隔离） | 进 27.26 表格，逐条写「为什么不能统一」，并由守卫锁住**集合本身**（新增成员即红） |

### 27.10.2 G 项归属总表

| ID | 缺什么 | 归属家族/条款 | 档 | 本批动作 | 断言 |
|---|---|---|---|---|---|
| G-01 | 应用外壳（侧栏/子菜单/折叠/面包屑/语言切换/用户块/页脚） | **DS-SH-1…8** | B（12–16 号折叠/浮层项除外） | 冻结现值 + 尺寸单源断言 | 源 |
| G-02 | 认证页族（登录/首次安装/MFA/资料改密） | **DS-AU-1…9** | B | 冻结现值（卡 400/大控件白名单/错误单通道）；DS-AU-9 登录页装饰背景 | 源 |
| G-03 | 暗色大屏域（布局/交互/自绘图/状态） | **DS-TS-1…10** | A（令牌口径）+ C（自绘图形例外） | 令牌单源沿用；尺寸/状态断言 | 源 + 既有 dsColor |
| G-04 | 日志查看器族 | **DS-LG-1…10** | **A** | 5 处实现收敛为 `.log-viewer` / `.log-toolbar` 单源 | 源 |
| G-05 | 流程时间线 | **DS-FL-1…8** | A（KV 对齐）+ B（结构冻结） | `.flow-kv-label` 定宽令牌；动画/单展开断言 | 源 |
| G-06 | 内嵌行编辑器（与「禁卡片嵌套」冲突） | **DS-RE-1…7** | B + 例外登记 | 例外进 27.26-9；行结构/aria 断言 | 源 |
| G-07 | 导入/导出/还原 | **DS-IM-1…8** | B（补 aria-pressed） | 分类 chip 补 `aria-pressed`；预览/禁用条件断言 | 源 |
| G-08 | 筛选工具栏 | **DS-FT-1…8** | **A** | 5 处工具条样式收敛 main.css；宽档令牌化 | 源 |
| G-09 | 实时/轮询状态 | **DS-LV-1…7** | B | 间隔枚举/可见性助手/陈旧提示断言 | 源 |
| G-10 | 级联 / 自动完成 | **DS-IN-11/12** | B | 宽度档与面板断言 | 源 |
| G-11 | 日期 / 时间区间 | **DS-IN-13/14** | **A** | 日期区间按精度令牌化（date 320 / datetime 360，原两页各写死）；工具栏搜索框 300/280 → 320 | 源 |
| G-12 | 向导步骤交互 + 自定义 KV 详情 | **DS-WD-13…15 / DS-NT-10…12** | A（KV）+ B（步骤跳转） | `.flow-kv-label` 72→112 令牌；步骤点击门断言 | 源 |
| G-13 | 表格排序 | **DS-TB-15…17** | **A** | 审计时间列、任务执行时间列补 `sortable` | 源 |
| G-14 | 自绘 chip / 徽标 / 状态点 | **DS-TG-9…12** | A（1 处收敛）+ C（其余白名单） | `tm-cq-domain-chip` → `StatusTag`；其余入白名单 | 源 + dsTag |

### 27.10.3 S 项归属总表

| ID | 形态 | 归属 | 档 | 处置 |
|---|---|---|---|---|
| S-01 | 自绘 chip / 徽标 / 状态点 | DS-TG-9…12 | A/C | 同 G-14 |
| S-02 | 元素内嵌表格（弹框内 small 表） | DS-TB-1…14 + **DS-FL-4** | B | 沿用表格条款；弹框内表 height 只 240/360/480 |
| S-03 | 双列卡片 + 页面级断点 | **DS-P-13 / DS-P-14**（DS-SH-6） | B | 设置双栏等宽、按列独立堆叠，≤1280 断点回落单列顺序（页面级组合，不抽通用件） |
| S-04 | 代码编辑器 / 高亮 | DS-WD-9 | ✅ 既有 | 不改 |
| S-05 | 富文本 / HTML 预览 iframe | §16 + 27.26-12 | B | 三口径（16:9 / 360 / 46vh）登记，不统一 |
| S-06 | 图形化大屏 | DS-TS | A/C | 同 G-03 |
| S-07 | 动态级联（geoip 省/市） | DS-IN-11 | B | 面板 min-width 260 冻结 |
| S-08 | 内嵌行编辑器 | DS-RE | B | 同 G-06 |
| S-09 | 流程时间线 | DS-FL | A/B | 同 G-05 |
| S-10 | 日志查看器 | DS-LG | **A** | 同 G-04 |
| S-11 | MFA 二维码 + 恢复码 | **DS-AU-6/7** | B | canvas 220 与复制断言 |
| S-12 | 导入/还原预览 | DS-IM | B | 同 G-07 |
| S-13 | 只读内置页/只读弹框 | **DS-RE-7 / 27.26-13** | B | 页面级只读说明位（现状：删除按钮 disabled + 无说明条）登记为已知欠账，不新造入口 |
| S-14 | 应用外壳组合 | DS-SH | B | 同 G-01 |
| S-15 | 统计块 / KPI（三种实现） | DS-TS-3（大屏）+ 27.26-10 | C | 大屏 KPI 属暗色域；页面统计块已由 §3 约束 |

### 27.11 应用外壳（DS-SH，8 条｜B 档：现值即标准）

取值来源唯一：`components/layout/AppLayout.vue`（视图）+ `utils/sidebarLayout.ts`（宽度/折叠/无障碍名）。
面包屑**不新增**：现状用页头 + 父级下拉表达层级（矩阵 §2.1 M-05 记录），改造不得凭空加面包屑行。

- **DS-SH-1** 侧栏宽只两档：展开 **220**、折叠 **64**；唯一来源 `sidebarWidth()`，模板只写 `:width="sidebarWidth(effectiveCollapsed)"`。（源）
- **DS-SH-2** 菜单项/子菜单标题高 **44**、纵向 margin 4、横向 8、图标 18/右距 12；子菜单与父级图标同列（缩进 = 图标列宽，不再是纯文本 44+18）。（源）
- **DS-SH-3** 激活态 = `--primary-bg` 底 + `--primary` 字；hover = `--surface-hover`；只允许 `:deep()` 覆写 EP，禁内联色值。（源 + dsColor）
- **DS-SH-4** 选中态与折叠态必须对读屏可见：折叠入口带 `aria-expanded` + `aria-controls="app-sidebar-nav"`；折叠后用户块保留可见首字 + `aria-label`（退出登录唯一入口在用户下拉里）。（源）
- **DS-SH-5** 窄屏 ≤768 默认折叠；展开走浮层（`position:fixed`）且层级 **1901 / 遮罩 1900**，恒 < 2000（EP 遮罩号段，§26-11）。守卫：`tests/layerStacking.spec.ts` + 本节 dsPatterns。（源）
- **DS-SH-6** 设置页布局以 DS-P-13 / DS-P-14 为准（2026-12-20 用户裁定）：基础设置域是等宽双栏外壳（`minmax(0, 1fr) minmax(0, 1fr)`），左列依次为基础设置、版本与升级，右列依次为 Caddy 全局设置、系统维护，两列各自独立纵向堆叠；禁止退回全宽单列，也禁止恢复 5.2:6.8 的左窄列。集群服务控制仍可 1:1 双列并保留 560 断点。页面按自身内容密度定义栅格，不抽通用栅格件。守卫：`tests/panelShellRevision.spec.ts` + `tests/settingsPages.spec.ts`。
- **DS-SH-7** 语言切换唯一实现 `components/LanguageSwitcher.vue`，只出现在外壳与登录页两处；页脚/顶栏不得再放语言入口。（源）
- **DS-SH-8** 全局提示条（配置漂移/应用失败/Caddy 停摆/同步失败）只经 main.css `.error-banner` / `.info-note-bar`；外壳不新增自绘提示样式。（源）

### 27.12 认证页族（DS-AU，9 条｜B 档）

覆盖：`views/Login.vue`（登录 + 首次安装 + MFA 校验）、`components/MfaBindingWizard.vue`、`components/ProfileDialog.vue`。
认证页**无外壳**（无侧栏/页头/面包屑），因此 §27.11 不适用。

- **DS-AU-1** 登录卡宽只一档：`max-width: 400px`，直角、`--shadow-card`；页面垂直居中，上下留白 32（语言切换占一行不压卡）。（源）
- **DS-AU-2** 控件 `size="large"` 只允许三处（Login / MfaBindingWizard / RestoreResultDialog）；提交按钮高 **42**、满宽、`type=primary`（DS-IN-1/DS-BT-10 同源）。（源）
- **DS-AU-3** 认证错误只用**内联** `el-alert type=error show-icon closable=false`，单通道；提交路径 `silent`，禁与全局 toast 叠同一条文案。（源）
- **DS-AU-4** 加载态：卡片 `v-loading` + `element-loading-text`（初始化探测）；提交按钮 `loading` + 文案切换（creating/verifying…），禁另造 spinner。（源）
- **DS-AU-5** 语言切换在卡片**之外**右上（top/right 16），卡片内不得再放语言入口；三种形态（首次安装/MFA/登录）共用同一位置。（源）
- **DS-AU-6** MFA 校验：OTP 6 位单行居中；QR 画布 **220×220**，必须有可访问名（`aria-label`）；恢复码等宽、可复制、复制结果有反馈。（源）
- **DS-AU-7** 首次安装与登录同卡同位同尺寸：不新增独立页面、不换布局；探测失败是可见提示而非静默降级（现状 403/404 才无提示）。（源）
- **DS-AU-8** 认证页禁止出现：侧栏、页头 `PageHeader`、面包屑、`SectionCard` 网格；允许 `v2-badge` 品牌徽章与 `info-note-bar` 说明条。（源）
- **DS-AU-9** 登录页装饰背景 = 静态网格（48px 间距、主色 7%）+ 网格交点上错峰呼吸的小方块（6px、直角、主色派生、6 秒一轮：亮起 2 秒、熄灭 2 秒、只动透明度；亮起与熄灭等长，2026-12-26 用户裁定）；**不得有横扫或移动的光带**（2026-12-26 用户裁定：蓝色光柱太突兀）。两层都在卡片之下、`aria-hidden`、不拦截点击；网格在卡片周围让开；颜色只由 `--primary` 经 `color-mix` 派生；系统「减弱动态效果」时小点停成静态。守卫：`tests/loginBackground.spec.ts`。（源）

### 27.13 暗色大屏域（DS-TS，10 条｜A 令牌 + C 自绘例外）

域边界：仅 `views/security/ThreatScreen.vue` 与其 `utils/threat*` 辅助。**令牌声明唯一处**
`styles/threat-screen-tokens.css`（`--ts-*`），JS 侧镜像 `utils/threatTokens.ts`，两侧逐值对表
（`tests/dsColor.spec.ts` 已有）。

- **DS-TS-1** `--ts-*` 只允许大屏域消费；浅色页面出现 `--ts-` 即红（域隔离）。（源）
- **DS-TS-2** 大屏内**零**色值字面量：CSS 走 `--ts-*`，透明度用 `color-mix(in srgb, var(--ts-x) N%, transparent)`；Canvas/Three 走 `threatTokens`。Three 的 `THREE.Color(r,g,b)` **浮点三元组**同属色值字面量（`tests/dsColor.spec.ts` 守卫同扫——hex/rgb/hsl 正则对它是盲区，令牌取色 `new THREE.Color(threatTokens.x)` 放行）。（源，既有+扩）
- **DS-TS-3** KPI 尺寸单源：数值 **32/700**、`tabular-nums`、行高 1；标签 **11**、字距 0.04em；KPI 单元纵向 gap 3、横距 26，分隔线为 1px 渐变竖线（不是边框）。（源）
- **DS-TS-4** 时间窗 dock 的按钮只 `button` + `aria-pressed`（选中=反白底 `--ts-accent`）；尺寸 11px/mono、padding 7×9；禁改成 `el-radio-button`（暗色域内 EP 主题不可控）。（源）
- **DS-TS-5** severity 过滤 chip 同族：`button` + `aria-pressed`，`role="group"` 外框带 aria-label；计数与文案同源（`severityScale`）。（源）
- **DS-TS-6** LIVE / PAUSED / STALE 三态共用同一位：`live-chip` 文案随态；暂停按钮 `aria-pressed` 且 aria-label 随态变化（pauseBtn/resumeBtn 既有键）。（源）
- **DS-TS-7** 事件流条目：单行省略 + `title`，新条目进场 0.5s 位移淡入；`prefers-reduced-motion` 下取消全部装饰动画（含扫描线/vignette）。（源）
- **DS-TS-8** 自绘图形（地图/球/环形/趋势）必须有：容器 `role="img"` + `aria-label`（或等价可读描述）、无数据态文案、失败态可见（引擎/流量/采集三类失败各自可达）。（源）
- **DS-TS-9** toast/提示容器 `aria-live="polite"`；错误栈可关闭且不遮挡退出/复位入口。（源）
- **DS-TS-10** 大屏不引入图表库替代自绘（§4 例外，见 27.26-1）：自绘图形的尺寸/色/无障碍由本条约束，不用 ECharts 重写。（源）

### 27.14 日志查看器（DS-LG，12 条｜**A 档**）

五个入口：规则访问日志（Rules）、应用日志（BasicSettings）、Caddy 四类日志（CaddyGlobalSettings）、
证书任务日志（CertJobs）、任务日志（TaskMonitor）。**单源**（main.css）：

| 契约 | 取值 |
|---|---|
| `.log-viewer` | 高 `--log-h`(55vh)、min `--log-h-min`(320)、max `--log-h-max`(700)、padding 12、底 `--surface-code`、字 `--text-code`、边 `1px --surface-code-soft`、等宽 13/1.7、`white-space: pre-wrap`、直角 |
| `.log-viewer pre` | `margin:0; font:inherit; word-break:break-all` |
| `.log-toolbar` | 两端对齐、gap 12、下距 12（自动刷新开关在左、刷新在右） |
| `.log-meta` | 截断/告警提示行：12px、`--warning`、行高 1.6、下距 6 |

- **DS-LG-1** 容器类名唯一 `.log-viewer`（旧 `.rule-log-viewer` / `.log-container` / `.tm-log-container` 已退役，0 处）。（源）
- **DS-LG-2** 工具条唯一 `.log-toolbar`；组件内禁写 flex/间距。（源）
- **DS-LG-3** 工具条必须位于页签**之外**（规则日志：开关/刷新在两个 tab 之上，切到统计仍可见可操作）。（源，viewsCore 既有钉）
- **DS-LG-4** 自动刷新开关语义：开=轮询 + 贴底跟随；关=停表、内容与滚动位置保留（上翻不被拉回）。5s 间隔为现值。（源）
- **DS-LG-5** 失败可见：工具条内错误文本 + 刷新即重试（禁静默空面板）。（源）
- **DS-LG-6** 空态用 `EmptyState`（image 60）而不是空 `<pre>`。（源）
- **DS-LG-7** 内容渲染：ANSI/日志只能经 `utils/ansi` 的 `ansiToHtml`（禁页面自写转义/正则）；纯文本日志用插值 `{{ }}` 而非 `v-html`。（源）
- **DS-LG-8** 截断提示只用 `.log-meta` 一行，文案键 `logStorage.truncatedNotice`（后端不得把提示写进内容）。（源，跨栈钉既有）
- **DS-LG-9** footer 型工具条（证书任务：存储条 + 自动刷新 + 关闭/刷新在 `#footer`）为**允许的第二种位置**，理由见 27.26-10；同弹框内不得同时出现 header 工具条与 footer 工具条。（源）
- **DS-LG-10** 日志内容上限由后端 tail 决定（行数/字节截断），前端**不引入虚拟滚动**：理由见 27.26-13（会破坏浏览器查找与文本复制）。（源）
- **DS-LG-11** 日志弹框工具条遵守工具行系统（§27.38 DS-TL-1…6：两槽、左上下文右动作簇、单源）；
  规则正文已上提为跨家族条款，本条只做索引。（源）
- **DS-LG-12** 规则库更新详情弹框（CRS / IP2Region / 威胁情报 / 爬虫地址 / Lazy 威胁库）的日志面板与任务日志弹框
  同形（2026-12-02 用户裁定）：「更新日志」标题下挂两槽工具行（左「自动刷新」开关、右复制/暂停，接到
  同一开关）；弹框打开期间**持续轮询**（任务进行中 2s、空闲 5s；关闭弹框 / 后台标签页停表），终态不再
  停表；终态联动刷新按运行指纹去重（同一运行只触发一次）。单源 `useLibUpdateDialog`，守卫
  `tests/libUpdateDialogToolbar.spec.ts`、`libUpdateSession.spec.ts`。
  **分区序列同形**（2026-12-19 用户再次裁定后钉住）：来源表（有来源的库）→ 定时更新排程 → 更新日志 →
  页脚（关闭 / 立即更新，运行中不显示立即更新）；排程编辑器与更新日志之间不得再插入其他分区（任务
  状态 / 版本 / 最近更新归规则库表格的列——多出的一块会把日志区挤出可视高度）。端点形态不同的库经
  `endpoints` / `normalizeStatus` 接入同一会话范式，不自带轮询。守卫
  `tests/libUpdateDialogParity.spec.ts`。（源）

### 27.15 流程时间线（DS-FL，8 条）

实现 `components/RuleFlowDialog.vue`（规则「查看完整处理流程」）。语义：**纵向节点 = 处理阶段，连线 = 流量路径**。

- **DS-FL-1** 节点结构固定：轨道（dot + line）+ 卡片（标题 + chip + 副标题）；卡片是 `button`（可聚焦、可回车），带 `aria-expanded`。（源）
- **DS-FL-2** 连线恒为主线：流量恒从接入到上游，**连线无灰态**；阶段启用与否只由卡片灰态（`is-off`）表达。（源）
- **DS-FL-3** 灰态 = `--surface-stripe` 底 + `--text-muted` 文案 + 去阴影；禁 `opacity` 全局压暗（文字对比度不足）。（源）
- **DS-FL-4** 展开唯一：同一时刻只一个 `activeNode`；面板 = `.dialog-panel` + `DialogSectionHeader` + KV/表格（表格高只 240/360/480）。（源）
- **DS-FL-5** 错峰进场 90ms×index；`prefers-reduced-motion` 下取消进场与连线流动动画。（源）
- **DS-FL-6** 协议徽标：HTTP = `StatusTag tone=primary`，TCP = `StatusTag tone=info` + `.proto-tcp-tag`（青），与事件日志同源。（源）
- **DS-FL-7** 键盘可达：卡片 Enter/Space 展开（原生 button 语义），面板内首个可聚焦元素不为陷阱；关闭靠弹框 ESC/关闭按钮。（源）
- **DS-FL-8** 部分加载失败必须可见并可重试（如证书信息/阶段明细失败行 + 重试按钮），禁把失败渲染成「无数据」。（源）

### 27.16 内嵌行编辑器（DS-RE，7 条｜B 档 + 嵌套例外）

实现 `components/rules/PathRulesEditor.vue`（规则向导「自定义路径」步）。

- **DS-RE-1** 容器例外：弹框内**分组编辑器**允许 1 层 `el-card`（每行一组），禁止再嵌套第二层；例外理由见 27.26-9。（源）
- **DS-RE-2** 行结构：序号 + 匹配类型 + 路径 + 行操作（上移/下移/删除），操作按钮 `size=small` 且**必带** `aria-label`；顺序不变（从上到下即匹配顺序）。（源）
- **DS-RE-3** 排序操作：首行禁上移、末行禁下移（`disabled` 而非隐藏），移动即时生效，不重排焦点。（源）
- **DS-RE-4** 字段一行三列内保持同高（28/small 24 由 dsForm 契约），行内控件宽只 160/320/满宽。（源）
- **DS-RE-5** 行级校验内联：`path-field-error` 紧贴字段下方，`is-error` 边框只来自全局 `inputErrorFrame` 契约。（源）
- **DS-RE-6** 嵌套上游表：`size=small`，列头 `aria-hidden`（表头仅视觉对齐），删除按钮 `link type=danger` + aria-label；上游行数上限 `MAX_UPSTREAM_ROWS`，超限给 warning 文本（不是静默截断）。（源）
- **DS-RE-7** 弹框内「新增行」按钮固定在列表**末尾**（不在顶部），新增后滚动到新行；只读场景整块 `disabled`，不隐藏行（用户需看到已配置内容）。（源）

### 27.17 导入 / 导出 / 还原（DS-IM，8 条｜B 档）

实现 `views/settings/BasicSettings.vue`（配置导入/导出/自动备份/备份历史还原）、规则集 IP 名单 CSV 导入、TLS 证书上传。

- **DS-IM-1** 文件选择 = 显式按钮 + 隐藏 `<input type=file>`（`display:none`），选中后显示文件名；禁裸 input 暴露浏览器默认外观。（源）
- **DS-IM-2** 格式/大小上限用 `FormNote` 说明（现状 128MB 由后端拒绝并给出原因，前端不重复写第二份上限文案）。（源）
- **DS-IM-3** 分类勾选 = `button.section-chip` + `aria-pressed`（选中态不只靠颜色）；不可选分类用 `is-disabled` 视觉，但**仍可点击**（取消坏行分类后自动重校验恢复，禁用属性会锁死这条路）。（源）
- **DS-IM-4** 预览先行：必须展示校验结果（版本/摘要/冲突/告警）后 confirm 才可用；`invalid` 时确认恒禁用。（源）
- **DS-IM-5** 确认禁用条件 = 无有效校验 ∨ 0 分类 ∨ 只读 ∨ 非主节点（函数级守卫，不只靠按钮态）。（源）
- **DS-IM-6** 告警/冲突清单用列表项逐条（`ul > li`），不仅给计数；覆盖范围必须一句话写清「全部/所选」。（源）
- **DS-IM-7** 结果面板：成功/失败/警告三类可见；失败保留可重试入口，不清空已选文件。（源）
- **DS-IM-8** 导出命名含时间戳（`YYYYMMDD-HHmmss`，后端生成），前端不自行拼名；导出按钮按所选分类数显示数量（现有 `confirmExportN`）。（源）

### 27.18 筛选工具栏（DS-FT，8 条｜**A 档**）

单源（main.css）：`.filter-bar`（筛选行，左起、可换行、gap 8、下距 16）、`.table-toolbar`（卡片动作行，右对齐）、
`.filter-actions`（筛选/重置按钮组，gap 8、左距 8；EP 的 12px 按钮 margin 归零）。
宽档令牌：`--filter-w`(160) / `--filter-date-w`(260) / `--filter-datetime-w`(280)（值以 main.css 令牌为准）。

- **DS-FT-1** 类名只两个语义槽：**筛选行**用 `.filter-bar`，**卡片动作行**用 `.table-toolbar`；两类的 flex/gap/margin 只在 main.css 声明（组件 0 处）。（源）
- **DS-FT-2** 控件宽只 `var(--filter-w)`（=160）；禁 86/90/100/120/130/150/240 等历史内联档。（源）
- **DS-FT-3** 日期区间：`date` = `--filter-date-w`(260)，`datetime`（秒级）= `--filter-datetime-w`(280)，经页面前缀全局类消费（两页同名块会互相覆盖，见 27.26-12）；**宽度数值以 main.css 令牌为准，本文括号值仅为登记时快照**。（源）
- **DS-FT-4** 顺序固定：时间 → 枚举 → 文本关键字 → `筛选/重置`；按钮组恒在最后且只一个 primary。（源）
- **DS-FT-5** 文本输入 Enter 提交（`@keyup.enter="applyFilters"`），与点「筛选」同路径。（源）
- **DS-FT-6** 重置 = 清空全部条件 + **页码复位 1** + 立即重取；筛选 = 页码复位 1 + 重取。（源）
- **DS-FT-7** 允许换行（`flex-wrap: wrap`），窄视口下按钮组随行下移；禁 `nowrap + overflow-x:auto` 把按钮滚出视野（原事件日志写法）。（源）
- **DS-FT-8** 筛选栏内不得出现第二套按钮尺寸/间距；提示行（如「检索降级」）用 `el-text` 附在按钮组后，不占独立行。（源）

### 27.19 实时 / 轮询（DS-LV，7 条｜B 档）

- **DS-LV-1** 轮询间隔只**八档**：**1s**（大屏时钟/攻击光流/逐请求流）、**1.5s**（大屏流量）、**3s**（大屏事件 feed）、**5s**（日志 tail）、**10s**（任务监控主轮询、大屏采集租约心跳）、**15s**（集群节点）、**30s**（大屏回填/指标）、**60s**（配置漂移看门狗）；新增间隔必须先在条款登记（大屏实时流与任务监控的 1s/1.5s/3s/10s 是按用户调定的实现补登记，不是新开例外）。（源）
- **DS-LV-2** 一律经 `createVisibilityIntervals` / `usePollingTask` / `useLogTailPolling`：隐藏页签停表、恢复可见立即补一轮（禁手写 `setInterval` + `document.hidden` 跳过）。（源）
- **DS-LV-3** 「暂停」只停定时器：已加载数据、筛选、滚动位置全部保留；「继续」立即拉一轮再恢复节奏。（源）
- **DS-LV-4** 陈旧披露：数据可能过期时给可见提示（图表 `.chart-stale-hint`、大屏 STALE、审计总数 `total_stale`），禁止无提示地展示旧值。（源）
- **DS-LV-5** 轮询失败：保留上次数据 + 可见错误条 + 重试入口；禁止把失败当空态。（源）
- **DS-LV-6** 弹框关闭即停表（含 SPA 切页未触发 `@close` 的情形），组件卸载必须清理。（源）
- **DS-LV-7** 自动刷新与筛选共存：筛选条件变化立即重取，但不得重置用户的暂停选择（暂停是用户意图，高于自动刷新）。（源）

### 27.20 输入族扩展（DS-IN-11…16）

- **DS-IN-11** 级联选择（`el-cascader`）：宽只 320 或 100%（向导内满宽），禁内联 px；懒加载面板 `min-width: 260`，两行叶子允许 `height:auto`；必须有可搜索或明确的层级提示。（源）
- **DS-IN-12** 自动完成（`el-autocomplete`）：宽 320 或满宽；建议面板与触发器同宽（或 ≥260）；键盘 ↑/↓/Enter/Esc 可用；无结果必须是「空面板」而非静默无反馈。（源）
- **DS-IN-13** 日期/时间选择：宽 `--filter-date-w`(260)（单选日期/时间同档）；日期时间区间用 `--filter-datetime-w`(280)（值以 main.css 令牌为准）。（源）
- **DS-IN-14** 时间选择（`el-time-picker`）与日期同档位、同高 28，面板格式 `HH:mm`，不引入秒级（除日志筛选的 datetime-range）。（源）
- **DS-IN-15** 工具栏搜索框宽 = `--form-control-w-mid`(320)；历史 300/280 已清零。（源）
- **DS-IN-16** 多选标签换行节奏（`el-select multiple` / `el-cascader multiple`，default 尺寸，2026-12-02 用户裁定）：多选框内标签 **20 高 / 18 行高**（DS-TG 22 的唯一例外）、壳内边距上下 4、标签行列间距 4——单行壳高 28 = 4 + 20 + 4 与单选同高；多行时贴边与行距同为 4（原 22 标签 + 2px 内边距贴边、EP 默认行距 6 过大；间距只能取令牌尺，22 标签下 28 壳高无留白余量）。`small` 维持原样（壳 24 无余量）；`collapse-tags` 单行形态不受影响。（源）

### 27.21 向导步骤（DS-WD-13…15｜B 档）

- **DS-WD-13** 步骤可点击跳转的前提 = 目标步 ≤ 当前最大已到达步（`maxVisited`），禁止跳到未到达的后续步；点击只切步不提交。（源）
- **DS-WD-14** 未完成步骤标识：步骤标题保持 13px，完成/进行中/未访问三态只由 EP `el-steps` 的 status 表达；禁自绘勾选/数字替换。（源）
- **DS-WD-15** 退出向导必须确认（未保存修改时），确认 = 丢弃本次全部输入；保存成功后才允许无提示关闭。（源）

### 27.22 详情 KV（DS-NT-10…12）

- **DS-NT-10** 自定义 KV 网格（`.flow-kv-grid`）标签列定宽 `--kv-label-w`(112)，值列左对齐同一基线；标签长文案整词换行（`keep-all`），禁随标签长短左右漂移。（源）
- **DS-NT-11** KV 行距：网格 gap 8×24，行高 1.8，字号 13；值超长省略并给 `title`（禁止换行撑高整行）。（源）
- **DS-NT-12** 若改用 `el-descriptions`，label 列 `white-space: nowrap`（全局既有），与 KV 网格二选一，**同一弹框内不得两种并用**。（源）

### 27.23 表格排序（DS-TB-15…17｜**A 档**）

- **DS-TB-15** 可排序列只允许**时间**或**数值**列（禁文本/状态列排序）；显式写 `:sort-orders`（`['descending','ascending']`，单降序列用 `['descending']`）。（源）
- **DS-TB-16** 单列排序、客户端排序（当前页/当前结果集）；禁 `default-sort`（首屏顺序必须等于后端返回），禁 `sortable="custom"`（不改后端参数）。（源）
- **DS-TB-17** 现状三处为白名单：事件日志「命中次数」(desc)、审计日志「时间」、任务监控「执行时间」；新增即需条款登记。（源）

### 27.24 自绘 chip（DS-TG-9…13）

- **DS-TG-9** 语义状态类 chip 一律用 `StatusTag`（高 22、small、plain、5 语义色）；`tm-cq-domain-chip`（证书队列域名）已收敛。（源 + dsTag）
- **DS-TG-10** 计数/切片类 chip（`tm-cq-chip`、`tm-count`、`tm-cq-more`、`tl-chip`）保留轻量文本形态：12–12.5px、无底无边、不参与 StatusTag；不得用作状态表达。（源）
- **DS-TG-11** 可切换过滤 chip（severity、导入分类）必须是 `button` + `aria-pressed`，选中态同时有底色与文字色变化（不只靠颜色）。（源）
- **DS-TG-12** 自绘 chip 类集合锁定（27.26-3 白名单）：新增 chip 类必须同时登记尺寸/语义与理由，否则守卫红。（源）
- **DS-TG-13** **摘要类 chip**（把结构化对象压成一行短语的 chip：条件摘要、绑定摘要、引用摘要）
  统一结构 `对象 › 操作`：对象灰字（`--text-secondary`）、分隔符「›」、操作/值用标签主色
  （`--el-color-primary`），形状与尺寸仍归 StatusTag；**单行不折行**（nowrap + 省略号）；完整内容进
  悬停气泡；chip 内不出现可变明细（头名、匹配内容），多条只显示首条 + `+N`。首个实例：自定义规则
  条件列 `cond-chip`（2026-12-01 用户裁定）。守卫 `tests/customRuleCondChip.spec.ts`。（源）
- **DS-TG-14 外部库更新后的失效选择标记**（2026-12-24 用户裁定「库更新后已配置的策略仍正常生效，失效必须可见」）。
  策略所选的规则组 / 排除的规则 / 地域条目，在对应库（CRS / 地址库）更新后可能已不存在——该部分保护
  静默失效。列表页在**名称列**名称之后渲染 `StatusTag`（`tone="warning"`）「规则已失效」并带说明；
  条件 = 后端下发的失效布尔（`crs_stale_selections`），前端不自行比对库内容（判定单源在后端，与渲染
  侧「失效条目跳过」同一口径）。不得新增状态词进状态列、不得用文字链或裸文字替代；同一语义在编辑
  弹框里沿用既有 ghost 标签（`ghostRule` / `ghostGroup`），措辞同属「当前库已无此规则」。首个实例：
  安全策略列表。守卫 `tests/staleLibrarySelection.spec.ts`。（源）

### 27.25 应用外壳与认证页的尺寸/状态速查（DS-SH/AU 数值表）

| 面 | 值 |
|---|---|
| 侧栏展开/折叠 | 220 / 64 |
| 菜单项高 / 纵向 margin / 横向 margin | 44 / 4 / 8 |
| 菜单图标 / 右距 | 18 / 12 |
| 外壳头部内边距 | 16 |
| 侧栏浮层 / 遮罩 z-index | 1901 / 1900（< 2000） |
| 窄屏断点 | 768 |
| 登录卡宽 / 留白 | 400 / 32（上下） |
| 登录大控件（按钮）高 | 42（其余 large 走 EP 40） |
| 语言切换位 / 图标区 | 右上 16 / 卡外 |
| MFA QR | 220×220（canvas） |

### 27.26 白名单（不能统一的形态与理由；守卫锁集合）

> 规则：进入本表 = 已裁定不做统一。**新增成员**必须在此登记，否则 `tests/dsPatterns.spec.ts` 直接红
> （集合本身被断言）。表中每条都要能回答「为什么不能套通用件」。

| # | 白名单项 | 理由 |
|---|---|---|
| 1 | 大屏自绘 SVG/Canvas（地图/球/环形/趋势） | 暗色 HUD 视觉与 Three.js 场景无法用 ECharts 表达；§4「图表只经 chartBase」在此域让位（DS-TS-10） |
| 2 | `.v2-badge` 品牌徽章 | 品牌渐变标（10px 反白），语义是产品标识不是状态；登录页与侧栏共用，收敛到 StatusTag 会丢渐变与字号档 |
| 3 | `.tl-chip` / `.tl-chip--timing` 流程 chip | 单标签内需「主值 + caption + 计时变体」三段排版，`el-tag` 单 slot 无法承载（DS-FL-1） |
| 4 | `.tm-cq-chip` / `.tm-count` / `.tm-cq-more` 计数 chip | 计数切片（数字比文字重要，`b` 加粗），标签形会引入边框与内边距、抢占横幅一行空间（DS-TG-10） |
| 5 | `.section-chip` 导入/导出分类 chip | 可切换过滤器（多选），需 `aria-pressed` 与禁用态；`el-check-tag` 的视觉与直角体系不符，自绘 button 更可控（DS-IM-3） |
| 6 | 大屏 severity / 时间窗 chip | 暗色域专用（`--ts-*`），浅色 `el-tag` 在暗背景对比度不足；由 DS-TS-4/5 约束 |
| 7 | `.tm-dot` / `.status-dot` 状态点 | 6px 圆点标记（有/无 + 色相），不是文本标签；做成 tag 会让状态列变宽、行高变动 |
| 8 | 原生 `<button>` 27 处 / 10 文件 | 既有 DS-BT-9 白名单（大屏、分页箭头、语言切换、折叠头、OIDC、自绘触发器/卡片/chip），本批未新增 |
| 9 | 弹框内 1 层嵌套 `el-card`（PathRulesEditor） | 分组编辑器每组一张卡承载组内多行与行级错误；平铺 div 会丢失分组边界且无法承载 `el-card` 的分段视觉（DS-RE-1） |
| 10 | 日志 footer 型工具条（证书任务） | 该弹框的读取/刷新/关闭与存储条同属「弹框动作」，放 footer 才与其它弹框的动作位一致；放 header 会与 `DialogHeader` 副标题争位（DS-LG-9） |
| 11 | 任务监控卡头筛选（分类下拉 + kind 分段控件） | 属卡头 actions 而非表格筛选行；kind 是分段控件（DS-WD-4）不是下拉，形态本就不同（DS-FT-1 只覆盖表格筛选行） |
| 12 | 日期区间类名按页前缀（`audit-` / `events-`） | 两页同名非 scoped 全局块会互相覆盖、渲染取决于导航顺序（viewsCore 钉测）；宽度已由 DS-FT-3 令牌统一 |
| 13 | 日志不引入虚拟滚动 | 日志由后端 tail 截断（行数/字节上限），DOM 行数有界；虚拟滚动会破坏浏览器查找（Ctrl+F）与整段复制，收益为负（DS-LG-10） |
| 14 | **待批**：日志「复制 / 暂停 / 继续 / 已复制」4 条词条 | 属新增界面文案，需主审统一批准后才能加按钮；本批只登记，不落 UI（文案零变化约束） |
| 15 | 页面级只读说明位（S-13） | 现状只有「删除 disabled + 表单 disabled」，无顶部说明条；新增说明位需要新词条与位置裁定，登记为已知欠账（不新造入口） |
| 16 | 表格批量选择 | 现状 0 处（`type="selection"` 无）；矩阵标注「不得臆造」，保持 0 |
| 17 | 分页 jumper | 已由 TablePager 单源提供（layout 含 jumper），不属白名单；旧「11 个分页无 jumper」已在 B2 收口 |

### 27.27 新增守卫与验收数字（本批）

新增 `tests/dsPatterns.spec.ts`（G/S 并入的机械钉，含每组 R-1 变异自检）：

| 测试 | 覆盖条款 | 断言口径 |
|---|---|---|
| filter/log 单源 | DS-FT-1/2/3/7、DS-LG-1/2 | main.css 唯一声明；5 个日志消费方用 `.log-viewer`；旧别名 0；控件宽 = `--filter-w` |
| 筛选行为 | DS-FT-4/5/6 | 工具栏内输入均 Enter 提交；`applyFilters`/`resetFilters` 页码复位 1 |
| 日志行为 | DS-LG-3/4/8 | 工具条在 tabs 之前；`.log-meta` 单源；截断键一致 |
| 排序 | DS-TB-15/16/17 | sortable 恰 3 处且各有 `:sort-orders`；`default-sort`=0；`sortable="custom"`=0 |
| KV | DS-NT-10/11/12 | `.flow-kv-label` 用 `--kv-label-w`；grid gap 走令牌 |
| chip | DS-TG-9/10/12 | 域名 chip 是 StatusTag；chip 类集合 = 白名单 |
| 外壳/认证 | DS-SH-1/2/4/5、DS-AU-1/2/3/5/6 | 220/64、44、aria-expanded/controls、1900/1901、卡 400、large 白名单、错误单通道、QR 220 |
| 大屏 | DS-TS-3/4/5/6/7 | KPI 32/11、`aria-pressed`、reduced-motion、域令牌隔离 |

验收数字（落地前 → 落地后）：

| 项 | 前 | 后 |
|---|---|---|
| `.filter-bar` / `.table-toolbar` / `.filter-actions` 组件内声明 | 1 + 4 + 2 处（5 文件） | **0**（main.css 单源） |
| 筛选控件内联 px 宽（160 字面量） | 12 处 | **0**（语义槽 `.filter-select/.filter-input/.filter-uri`，§27.28） |
| 工具栏搜索框宽 | 300 / 280 | **320**（`--form-control-w-mid`） |
| 日期区间宽 | 360/320 各写死 | **令牌**（`--filter-date-w` / `--filter-datetime-w`） |
| 日志面板样式块 | 5 文件各自一套（55vh/60vh/520、12/13px、两套字体） | **0**（`.log-viewer` 单源） |
| 日志容器类名 | `.log-viewer` + 3 个别名 | **1**（`.log-viewer`） |
| 截断提示类 | `tm-log-truncated` / `log-truncated` | **`.log-meta` 单源** |
| 可排序列 | 1（事件命中次数） | **3**（+ 审计时间、任务执行时间） |
| KV 标签列宽 | 72px | **112**（`--kv-label-w`） |
| 自绘「域名 chip」 | `span` + 5 条样式 | **StatusTag**（1 处收敛） |
| 新条款 | 0 | **92 条**（14 族） |
| 全量测试 | 2288 | **2288 通过**（新增 dsPatterns 后条数随之增加） |

---

## 27.28 实测 12 组问题的标准补条（2026-11-26）

> 来源：用户在真实环境逐项指出的 12 组问题（规则表列宽/对齐、弹框说明贴边、表单行偏上、
> 多列无标签、筛选行孤儿、自动封禁说明归属、备份表空白、DNS 配置说明折行、接入卡等高、
> API 接入页头/对比度）。本节把「改成什么样算对」写成可判定条款，并给出实现与守卫；
> **不改任何文案、不减任何功能**。前 27 节的条款继续有效，冲突处以本节为准。

### 27.28.1 覆盖矩阵（问题 → 条款 → 实现 → 守卫）

| # | 实测问题 | 条款 | 实现 | 守卫 |
|---|---|---|---|---|
| 1 | 规则表列宽/对齐混乱、更新者省略号、状态开关挤操作列、上游类型过宽、右侧空白 | **DS-TB-18…21** | 表头/单元格同对齐（删 `header-align`）；短列按预算设宽（更新者 88/120、健康 80/96、状态 80/130、上游类型 88/112、操作 184/260）；操作列右对齐；内容列 `min-width` 吸剩余宽 | `tests/dsTable.spec.ts`（单对齐源 + 操作列右对齐）、`tests/dsLayout12.spec.ts`（预算表/事件表总宽）、`npm run check:layout`（裁切/对齐/滚动/空白） |
| 2 | 弹框顶部说明贴左边框 | **DS-DG-2** | `.el-dialog` 用 `:has(label[style*=…])` 取标签宽 → `--dlg-label-w`；正文/步骤/表单直属说明块 `margin-left` 对齐字段列 | `tests/dsLayout12.spec.ts` + `check:layout`（说明左缘 = 字段列） |
| 3 | 开关/输入相对标签偏上 | **DS-FM-1/4** | `.el-form-item__content{align-items:center;min-height:28}`；删除 `align-items:baseline`；textarea/代码/表格例外顶对齐 | `dsLayout12`（单源）+ `check:layout`（标签/控件中心差 ≤0.5px，6 个弹框） |
| 4 | 高级选项输入整体偏上 | **DS-FM-1/4** | 同上（全站单源，向导不再自写对齐） | 同上（高级选项/代理超时弹框实测） |
| 5 | 两列字段第二列无标签 | **DS-FM-5** | 两列网格无标签控件必须 `-full` 跨列或带 `#label`；代理超时字段恒 `:label` | `dsLayout12`（AST 扫描 + 判别自测） |
| 6 | 拦截页预览小标题贴 header、底部贴弹框底 | **DS-DG-3/4** | 正文 `padding: 16 24 16`；页脚上 8（正文→页脚 24）；无页脚弹框底部 ≥16 | `dialogFormRhythm`/`securityViewsProjection`（留白单源）+ `check:layout`（top/bottom gap） |
| 7 | 事件日志筛选行把 URI 挤到第二行 | **DS-FT-9/10/11** | 语义槽 `.filter-range/.filter-select/.filter-input/.filter-uri` + flex-grow 填满；按钮组右吸附 | `dsPatterns`（槽位/令牌）+ `check:layout`（末行填充/孤儿行） |
| 8 | 自动封禁说明挤窄列、顶部说明归属不明、确认/可疑两列无逻辑 | **DS-DG-5** | 口径两组等宽两列；共享口径说明降为字段级块；两列网格字段说明改块级 | `dsLayout12` + `dialogFormRhythm`（字段级块不占分区名额）+ `check:layout` |
| 9 | 备份与还原表格右侧大片空白 | **DS-TB-20** | 内容列 `width:230` → `min-width:230` 吸剩余宽；操作列右对齐 | `dsLayout12` + `check:layout`（固定列合计后的 gutter ≤20） |
| 10 | DNS 配置说明挤换行、贴 head、开关未对齐 | **DS-DG-3/5 + DS-FM-1** | 正文上留白 16；提供商说明降为字段级块（独占控件列宽）；开关中线对齐 | `check:layout`（DNS 弹框 top gap/说明换行/开关中心） |
| 11 | 接入方式两卡一高一低 | **DS-C-6** | `.keys-mcp-block` 加 `equal-height-row`（el-col 拉伸 + 卡 100%） | `dsLayout12` + `check:layout`（同排卡片高度差 ≤0.5px） |
| 12 | API 接入页头/间距不一致、整体对比度偏低 | **DS-P-8 + DS-COL-4** | Settings 的 apikeys 分支不再包 `.page`（消除双层容器的 gap/max-width）；`--text-secondary #4b5563`、`--text-muted #6b7280`（AA） | `dsLayout12`（页头单源/对比度）+ `check:layout`（页头几何与文字对比度） |

### 27.28.2 表格列宽与对齐（DS-TB-18…21）

- **DS-TB-18** 表头与单元格**同对齐**：全站禁 `header-align` 属性（单对齐源 = 列的 `align`）。
  数值列 = `class-name="is-num"` + `align="right"`（表头与数值同右缘）。表头文字不得被裁切：
  列宽必须 ≥ 表头内容宽（CDP：`th .cell` 的 `scrollWidth ≤ clientWidth + 1`）。
- **DS-TB-19** 操作列：`fixed="right"`（表宽超出容器时钉住）+ `align="right"`；`.row-actions`
  右缘与单元格内容右缘差 ≤1px；列宽预算 = 按钮总宽 + 4×8 gap + 2×16 单元格内边距（规则表 zh 184 /
  en 260）。操作列不参与压缩（定宽，不给 `min-width`）。
- **DS-TB-20** 列宽策略：
  1. **内容驱动列**（名称/域名/描述/内容）用 `min-width`，是表格吸剩余宽度的唯一渠道；
  2. **短列**（更新者/健康/状态/TLS/上游类型/时间）用 `width` 且 ≥ 内容预算（见 27.28.3），
     一旦压到出现省略号即违例；
  3. 表格必须铺满容器：无固定列时不得出现横向滚动；**最小列宽合计超出容器时允许横向滚动，
     但必须无固定列**（固定列会盖住被裁的列——状态开关压操作列的直接成因），且最后一列右侧
     gutter ≤20（Element 滚动条槽宽）；禁止「固定列合计 < 容器且无内容列吸收」的右侧大片空白；
  4. 允许的省略只有**已声明**形态：`show-overflow-tooltip`（`.cell.el-tooltip`）或列内自带
     `el-tooltip` 触发器；未声明的截断（尤其表头）一律违例。
- **DS-TB-21** 列宽分配法（系统规则；规则表为首个实例，2026-12-01 用户裁定）：
  1. 列分三类：**内容列**（`min-width`，吸剩余宽度的唯一渠道）、**短列**（定 `width`）、**自适应列**
     （按内容计算，如时间列）。
  2. 短列宽度 = **内容预算**，按**当前语言**分别取 `max(表头宽, 单元格最长内容宽) + 2×16`
     （模板写 `isEn ? a : b`），语言间独立给值；判据：表头单行、徽标/标签不裁切、不压邻列。
  3. **等额让出**：短列加宽必须从内容列 `min-width` 等额让出，使**静态列宽合计保持为语言无关
     常量**（规则表 1188）；任何单侧改动由守卫拦。
  4. **窄档断点按语言推导**：视口 < 静态合计 + 自适应列宽 + 容器外固定宽（326）时切窄档；窄档
    仍须零横滚且所有列可见（fixed 操作列不得盖住邻列；横滚按真实滚动容器量——DS-TB-26 / DS-TB-27）。
  5. 像素表只是当前实例（溯源用），不是规范本身；改值按步骤 2–3 走。

  实例（规则表，2026-12-01；守卫 `tests/rulesTableLayout.spec.ts`。2026-12-07 起规则表扩为三档 × 两语言，像素表与
  断点单源在 `utils/rulesTableLayout.ts`，见 §27.41 DS-TB-26；下表是宽档一档）：

| 列语义（规则表） | zh | en | 依据 |
|---|---:|---:|---|
| 域名（min-width） | 220 | 140 | 内容列，吸剩余宽度；长域名省略号 + 悬停全文（已声明 show-overflow-tooltip） |
| 策略 | 84 | 100 | en「Round robin」不截断 |
| 更新者 | 68 | 92 | en 标签 Updated by 不折行；用户名溢出走 show-overflow-tooltip |
| TLS | 76 | 88 | 临期徽标「即将过期」/「Expiring」单行（§27.34.3） |
| 健康 | 76 | 96 | StatusTag（正常/降级/未发布）：en「Degraded」86px 内容不得压到更新者列 |
| 状态（开关） | 72 | 72 | 开关 40 + tooltip 包裹盒 + 2×16 |
| 上游类型 | 76 | 116 | StatusTag（静态/动态 DNS）+ 表头不折行 |
| 操作 | 200 | 252 | 5 按钮 + 4×8 gap + 2×16 |

原表数值（更新者 88/120、健康 80/96、状态 80/130、上游类型 88/112、操作 184/260）已被零横滚批
（commit 5af54c6c）取代，仅作溯源。

事件表（zh 定宽）：时间 176 / 动作 85 / 规则 120 / 阶段 120 / 触发类型 110 / 策略 130 /
客户端 IP 196 / 方法 80 / URI 120 / 评分 70 / 操作 84，合计 **1291 ≤ 1298**（无横向滚动）；
长文本列声明 `show-overflow-tooltip`。备份表：列宽按语言取预算、静态合计恒为 884，内容列 `min-width`
吸收剩余宽度（现行数值见 DS-IM-11）。

### 27.28.3 弹框留白与说明归属（DS-DG-2…6）

- **DS-DG-2** 正文里的说明条（`.info-note-bar`）与说明块（`.form-note-block`）左缘 = **字段内容列**
  左缘；左标签表单的缩进 = 标签宽（112/144，读 `--dlg-label-w`），无表单时为正文内缘
  （分区级说明的现行口径见 §27.33 DS-DESC-2）。说明不得贴弹框左边框。
- **DS-DG-3** 三段留白：标题区 20/24/16，正文上下 **16**，页脚上 8、下 16（正文→页脚 24）。
  无页脚弹框的正文底部同样 ≥16（预览/日志类弹框不再贴底）。
- **DS-DG-4** 正文首个元素（小标题/说明/表格）距标题区 ≥16；步骤容器不得再加纵向 padding（禁止 24 双倍）。
- **DS-DG-5** 说明归属：顶部说明每个弹框只保留**一段**；分区说明按分区标题挂一条块；两列网格里
  每个宽控件（下拉/数字占满列宽）的说明是**字段级说明块**（`FormNote block`），不得挤成控件右侧窄柱；
  共享说明挂在所属分组标题/两组之下，不悬空；能按字段拆的说明一律归字段（字段级块，左缘 = 控件列）
  ——两组各为左标签字段时，选项口径说明各归本字段，不跨列共享（§27.40 DS-IN-17）。
- **DS-DG-6** 同区块间距统一：字段行距 12、分区间距 24、分区标题上距 20、说明块上下 8（全部走
  `--form-*` / `--dlg-*` 令牌，组件内 0 处纵向字面量）。两条口径共用单源：`.dlg-form` 与 `.page-form`。

### 27.28.4 表单行中线（DS-FM-1…5）

- **DS-FM-1** 一行内 label、输入/选择/数字框、开关、复选/单选、行内说明**全部中线对齐**：
  单源 `.el-form-item__content { align-items:center; min-height:var(--control-h) }`；
  禁止 `align-items:baseline`（历史偏移：28px 控件 −2px、20px 开关 −6px、24px 按钮 −4px）。
- **DS-FM-2** 行内说明空间不足时整条换到下一行并占满控件列（`flex-wrap: wrap` + `min-width:3em`），
  不再 `nowrap` 把控件压窄、把说明挤成 1–3 字/行的窄柱。
- **DS-FM-3** 多行字段（`textarea` / 代码编辑器 / 内嵌表格）标签顶对齐，控件首行与标签首行同基线；
  这是中线规则的唯一例外。
- **DS-FM-4** 实测判据：带标签的字段行，标签中心与首个控件中心差 ≤0.5px（CDP，6 个弹框）。
- **DS-FM-5** 多列字段必有标签：两列网格里无 `label`/`#label` 的 `el-form-item` 必须整行跨列
  （`-full` 类）；不得出现裸第二列控件。代理超时字段组件（`ProxyTimeoutFields`）恒渲染 `:label`。

### 27.28.5 筛选行栅格（DS-FT-9…11）

- **DS-FT-9** 控件按语义槽取宽（令牌单源）：`.filter-range`（datetime 360 / date 320）、
  `.filter-time`（160）、`.filter-select`（200）、`.filter-input`（240）、`.filter-uri`（满宽剩余，
  基准 240）。页面禁再写内联 `width`。
- **DS-FT-10** 非 URI 槽一律定宽（`flex:0 0 槽宽`：下拉 200 / 文本 240 / 日期区间 360，`box-sizing:border-box`），
  禁止随行拉伸（旧 `flex-grow` 让 200 被拉到 211.5、换行后 240 被拉到 325）；只有 URI 槽吸收本行剩余宽度
  （`flex:1 1 240px`，最小 240）；按钮组 `margin-left:auto` 右吸附，末行不得留尾随空白。
- **DS-FT-11** 行数容量：同一筛选行内控件数 ≥2 才换行；URI 必须在首行或与其它控件同行，
  不得被挤成独立一行、宽度不得 <200。

### 27.28.6 同排卡片等高（DS-C-6）

同排两张及以上卡片必须等高：`el-row` 挂 `.equal-height-row`（`align-items:stretch`），
每个 `el-col` 拉伸、卡 `height:100%`。高度差 >0.5px = 违例（CDP）。

### 27.28.7 页头单源与嵌套页（DS-P-8）

- 一级页页头唯一形态 `PageHeader`（§27.11 DS-P-2 继续有效）；分页分支直接渲染自带 `.page` 根的
  整页组件时，**不得再包一层 `.page`**（双层 gap/max-width 使页头与其它一级页间距不一致）。
- 判据：每个一级页 `.page` 根数量 = 1；标题 18 / 描述 13 / 页头→首区块 20；跨页标题与描述左缘一致。

### 27.28.8 文字对比度（DS-COL-4…6）

- **DS-COL-4** 文字令牌对全部浅色面达 WCAG AA：
  `--text-primary #111827`、`--text-regular #374151`、`--text-secondary #4b5563`（白底 7.5:1）、
  `--text-muted #6b7280`（白底 4.8:1）；正文与次要文字 ≥4.5:1。
- **DS-COL-5** 禁用态（EP 禁用文字映射 `--text-muted`）≥3:1。
- **DS-COL-6** 令牌值 CSS ↔ `src/designTokens.ts` 两端同值；图表/占位色随令牌变化，不得回写旧浅灰。
- **DS-COL-7** 样式里无回退值的 `var(--token)` 引用的令牌必须已在样式源声明（`main.css :root` 或任一 `<style>`）。未声明的令牌不会回落到组件库默认：声明本身仍赢层叠、按 `unset` 计算（实例：规则表固定列引用从未定义的 `--surface`，横向滚动时隔行与表头透明透底）。带回退值的 `var(--x, var(--y))` 不受此限。（源）

### 27.28.9 守卫与验收

- 静态：`tests/dsLayout12.spec.ts`（新增；每族含 R-1 判别自测）+ `dsTable`（单对齐源/操作列）
  + `dsPatterns`（筛选槽位）+ `dialogFormRhythm`/`securityViewsProjection`（留白单源）。
- 几何：`npm run check:layout -- --base … --user … --password …`（真实 Chromium；缺数据记 skipped）。
- 门禁：`npm test` 全绿；`npm run build` exit 0；`npm run check:row-align` 中英各 11 页绿。


## 27.29 说明两档作用域 / FormRow / 弹框溢出（2026-11-26 用户实测 13 项）

### 27.29.1 说明块两档作用域（DS-NS-1…6）

说明块（`<FormNote block>`）由**位置 + 主语**决定作用域，不再「一律按标签宽缩进」：

| 档 | 适用 | 位置 | 左缘 | 宽度 |
|---|---|---|---|---|
| `scope="section"`（默认） | 描述整个分区/分组、多句/含枚举/整段规则 | 分区标题下、字段组前/后 | 分区标题左缘（正文内边距 24） | 内容区全宽，文字最大行宽 70ch（盒宽不缩） |
| `scope="field"` | 只解释某个字段取值 | 该字段 `el-form-item__content` 内 | 控件列左缘 | 控件列宽 |

- 归属判定：主语是「本分区 / 整组规则」→ section；主语是单个字段取值 → field。禁止把 section 块塞进
  `el-form-item__content`（AST 断言）；禁止按 `--dlg-label-w` 给正文说明整体左缩进（既右移又横向溢出）。
- 行内/下置（`FormNote` 默认 / `hintLayout="below"`）：**单句说明行内优先**——控件右侧放得下
  （单行）就同行；放不下、或占满字段列的控件（多值 / 多行）、或多句整段 → 下置 4px、左缘=控件左缘、
  12/1.35。禁止把控件和说明包进非 flex 容器（FormNote 会一律判为下置，§27.35）。

### 27.29.2 FormRow（DS-FR-1）

自绘行（label + 控件 + 单位/说明，非 `el-form-item`）唯一形态：`components/common/FormRow.vue`。
组件保证：标签 112/144 文字左对齐且盒 32 高、文字 flex 居中；首行 32px 行高带内居中（20px 开关 /
24px 按钮 / 28px 紧凑控件 / 32px 默认控件同中线）；单位文本（#unit）与控件中线对齐；说明位置由
`width` 档决定。设置页/弹框内出现「非 FormRow/el-form-item 的开关行」= CDP 违例（居中者除外，
历史裁定的紧凑行内开关 `.autoban-dryrun-inline` 在豁免表）。

### 27.29.3 弹框禁横向溢出（DS-DG-7）

`.el-dialog__body { overflow-x:hidden }` + 直接子级 `max-width:100%`；内部表格/代码区自带滚动。
CDP 判据：每个弹框 `body.scrollWidth ≤ clientWidth+1`，并逐个列出右缘越界的元素。

### 27.29.4 卡片说明铺满（DS-C-7）

卡片内容区宽 100%；分区级说明块 `width ≥ 卡片内容 90%` 且不横向溢出；短说明（≤60 字）在 ≥480px
容器内不得折成 >2 行（行宽足够时不折行；折行须因容器真的窄）。

- **DS-C-8 卡片内说明位恒占一行**（2026-12-03 用户裁定）：通知通道卡片内的状态提示位（会话失效 /
  绑定未完成）恒占一行高——有无提示的卡片等高（同排与跨排一致）；空态不画底色与边框；提示文案
  保持单行（中文 ≤22 字、英文 ≤40 字符——1568 视口三列、侧栏展开下的行宽），文本左、操作右；两种提示同时成立时绑定未完成优先。
  守卫：`tests/channelCardUniform.spec.ts`。

### 27.29.5 守卫

- 静态：`tests/dsFormScope.spec.ts`（作用域显式 + 位置一致、无 dlg-label-w 缩进、body overflow-x、
  筛选定宽、70ch、FormRow 32 带、标签 32 带）。
- 几何：`npm run check:layout` 新增 DG 说明作用域/溢出（API 密钥、注册从节点、OIDC、策略向导阶段3/拦截页）、
  FM 设置页开关中线 + 自绘行 + 卡片说明、FT 槽位定宽、TB 全页面操作列。

## 27.30 实测 12 项纠正（2026-11-26 第二轮；撤过度设计 + 结构统一）

> 来源：用户对上一轮交付的 12 张实测截图。多数为「过度设计/取舍错误」的否定：实时状态标签
> 全部撤掉、表格一律左对齐（无例外）、高级选项回到单列、说明行内优先、弹框结构统一。
> **不改文案、不减功能**；需要新词条的仅登记提案（本节无新增词条，标题取既有词条拼接）。
> 前 27.28 / 27.29 继续有效；冲突处以本节为准（例如 27.28 的「操作列右对齐」被本节废止）。

### 27.30.1 覆盖矩阵（问题 → 条款 → 实现 → 守卫）

| # | 实测问题 | 条款 | 实现 | 守卫 |
|---|---|---|---|---|
| 1/11 | 规则表/任务/日志工具条的「实时/已暂停」标签影响已有文案布局 | **COR-1** | 删除 `LiveBadge` 组件与 6 处实例、`liveTone`；词条保留 | `dsCorrections12`（全仓 0 + 词条保留） |
| 2 | 表头/内容对齐混乱；操作列右对齐挤压 | **COR-2** | 全仓移除列上 `align`；`is-num` 只留 tabular-nums；操作列 `.row-actions` 左缘起排 | `dsTable`（禁任何 align）+ `designGuard`（通知/密钥面禁 right）+ `check:layout` |
| 12 | 任务详情底表日期被截断而右侧有空间 | **COR-2b（DS-TB-22）** | 时间列全站 `class-name="is-time"` + 宽度预算 ≥160（完整时间戳；任务历史 176）；CSS nowrap；`show-overflow-tooltip` 禁用于时间列 | `dsTable`（DS-TB-22）+ `check:layout` TB-22 |
| 3 | 高级选项大标题过多、说明折行过早、双列浪费 | **COR-3** | 单列；DNS 服务器+动态上游、压缩+上游兼容各合并为一个分区（标题为两条既有词条拼接）；行距 12 / 分区 24；说明列 min-width 240 | `dsCorrections12` COR-3 |
| 4 | 「NTLM 接管」贴输入框、像 addon | **COR-4** | 标记改为控件右侧注释：gap 8 / 12px / muted / 无边框底色；说明测宽跳过它 | `dsCorrections12` COR-4 |
| 5 | 关联规则弹框：描述与协议标签未对齐、落点紧贴、分页器无效 | **COR-5** | 行首协议徽标 + 复选框；条目缩进 16、描述同一左缘；chips/落点间距 8；删除分页器（清单内部滚动） | `dsCorrections12` COR-5 + `securityPoliciesWiring` |
| 6 | CC 步骤豁免路径缺 label、动作/模式结构不统一 | **COR-6** | 三个控制行改为标准「label + 控件」；不再用分区标题命名控件 | `dsCorrections12` COR-6 |
| 7 | 区域控制：开关与描述距离过大、区域无分界 | **COR-7** | IPv6 说明并入开关行（FormNote）；ACL 与区域控制之间加 `.settings-region-divider` | `dsCorrections12` COR-7 |
| 8 | 内容防护步骤大量文案无逻辑、右侧空白 | **COR-8** | 分 5 区（生效范围 / 检测模式 / 阈值与规则组 / 响应检查 / 自定义规则与排除），每区一条整宽说明块 | `dsCorrections12` COR-8 |
| 9 | 自动封禁弹框缺统一对话框头 | **COR-9** | 现状已具备（图标块+标题+描述）；本轮加守卫钉住，防回归 | `dsCorrections12` COR-9 |
| 10 | 运行日志配置说明下置占行，右侧有空间 | **COR-10** | 说明改行内右置（`FormNote` 默认形态） | `dsCorrections12` COR-10 |

### 27.30.2 条款

- **COR-1** 自动刷新状态由刷新开关本身表达，**不得**在列表/工具条/日志工具条渲染「实时/已暂停」
  徽标（含圆点动画）。词条 `views.live.stateLive/statePaused` 保留以备将来复用，但无渲染点。
- **COR-2** 表头与单元格**一律左对齐，无例外**（数值、操作列同样左对齐）。列上禁止
  `align` / `header-align`；`is-num` 只承载 `tabular-nums`。长文本省略**只允许**名称/域名类列
  （带 `show-overflow-tooltip` 或 `title`）。
- **COR-2b（DS-TB-22）** 时间/日期列：`class-name="is-time"`、宽度 ≥160（完整 `YYYY-MM-DD HH:mm:ss`；
  14px 任务行 176）、CSS `white-space:nowrap`、禁 `show-overflow-tooltip`。时钟列（`prop="time"`）
  预算 96。表格铺满策略照旧：差额从域名/更新者/操作列让出（规则表预算见 27.28.3 修订）。
- **COR-3** 高级选项单列：`display:block`；行距 12、分区间距 24；分区合并只允许用**既有词条拼接**
  （本轮：`dnsServers · dynamicUpstreams`、`compressionTitle · upstreamCompatTitle`），不新增文案。
  说明列 `min-width:240px`，其余空间足够时不折行（FormNote 实测决定行内/下置）。
- **COR-4** 「接管」类标记 = 控件右侧注释（不是输入框后缀）：`margin-left:8px`、12px、`--text-muted`、
  无边框/底色/内边距。容器已有 flex gap 时不得叠加 margin。
- **COR-5** 关联规则选择器：行首为协议徽标（定宽），复选框只包名称/地址；条目缩进 16，描述与徽标
  同一左缘（`margin-left:0`）；chips 与「本策略排第 x 位」间距 8；**无分页器**，候选全量渲染并由
  列表容器内部滚动。
- **COR-6** CC 步骤每个控件行必须有 label；`防护模式/触发后动作/豁免路径` 用行标签，不再用分区标题
  重复命名；说明块仍按区整宽。
- **COR-7** 区域控制：启用开关的说明与开关同行（FormNote 行内，空间不足才下置）；地址级控制与
  区域控制之间用 `.settings-region-divider` 单源分隔线。
- **COR-8** 内容防护步骤固定五区顺序：生效范围 → 检测模式 → 阈值与规则组 → 响应检查 →
  自定义规则与排除；每区至多一条整宽说明块（多句归并，不逐字段散挂）。
- **COR-9** 自动封禁配置弹框必须使用 `DialogHeader`（图标块 + 标题 + 描述）；禁止 `:title=` 裸标题。
- **COR-10** 运行日志「查看日志」行的配置说明行内右置；多句/整段规则说明才允许下置块。

### 27.30.3 守卫与验收

- 静态：`tests/dsCorrections12.spec.ts`（COR-1…COR-10 各带判别自测）、`tests/dsTable.spec.ts`
  （禁 align / DS-TB-22 宽度与省略声明）、`tests/designGuard.spec.ts`、`securityPoliciesWiring.spec.ts`。
- 几何：`npm run check:layout` 新增 TB-22（五个页面的 `.is-time` 单元格零截断）；既有 TB/FM/DG 全部继续跑。
- 门禁：`npm run build` exit 0（含 typecheck + 覆盖率 + vite）；`check:layout` / `check:row-align` zh/en 绿。

## 27.31 实测 16 项（2026-11-26 第三轮；按内容自适应 + 全站零圆角）

> 来源：用户第三轮实测 16 项。主题=「按内容自适应」没做到（时间列/说明宽度/弹框宽度留白）、
> 结构不统一（分隔线、说明归属、对话框头竖条、StatusTag），以及**取消全部圆角白名单**。
> **不改文案、不减功能**；删除的只有重复句（「NTLM 模式锁定」）。前 27.28–27.30 继续有效，
> 冲突处以本节为准（COR-4 的「纯文本接管注释」被本节取代）。

### 27.31.1 条款

- **DS-TB-23 内容自适应列宽（规则表时间列）**：定长文本列（时间/日期）宽度 =
  `max(表头, 样本自然宽) + 单元格左右内边距`（`utils/autoColumnWidth.ts`，canvas 量测），
  以 `:width` 固定，**不得用 `min-width` 随表格剩余宽继续增长**；剩余宽度全部交给内容列
  （域名 `min-width` 宽 200 / 窄 120、规则名 120 / 80）。判据：`列宽-(文本宽+内边距) ≤24`；
  域名列吃掉剩余宽的 **≥60%**。
- **DS-DG-8 分区分隔线单源**：弹框/步骤内的功能区域之间用 `.dlg-region-divider`
  （1px `--border`、`margin: 20px 0`），字段与其说明之间**禁止**横线。
  向导步骤内不再使用分隔线（2026-12-20 用户裁定，§27.55 DS-DG-19 取代本条在步骤内的适用）。
- **DS-NS-7 说明左缘归属（复核）**：字段级说明=控件左缘；分区级说明块=分区标题左缘；
  步骤顶说明要么成为步骤/字段说明（DS-NS-1/2），**不得**孤立悬挂在标题与表单之间。
  ~~`FormNote block wide` 取消 70ch 上限（用满剩余宽，min 240）~~ → **§27.32 取代**：
  所有说明块一律用满内容宽（`wide` prop 已删除，70ch 规则已删）；CC 标题/说明按
  §27.32 与正文同左缘（单选组直接挂在分区标题下，不经标签列）。
- **DS-TG-13 接管标记用 StatusTag**：NTLM 接管等「被接管」标记 = `StatusTag`（22 高、
  tone=info），放在控件右缘 `margin-left: 8px`；同一字段只保留一处解释（重复的
  「NTLM 模式锁定」句删除）；被接管字段说明行内右置、不换行。
- **DS-TB-24 筛选行单行预算**：`.filter-bar { flex-wrap: nowrap }`；日期区间 **280**（`--filter-datetime-w`，定宽）、
  下拉 **140** / 文本 160（可压到 96）、URI/关键词 `flex:1`（min 120）、动作组右吸附；
  **只有视口 <1440（内容宽不足）才允许换行**，换行后末行不得是单个孤儿控件
  （≤1439 时文本槽基准 250：200 会让第三个输入挤进首行、末行只剩 1 个输入，实测审计
  日志孤儿）；行数统计按垂直中线聚类（多选控件 58px 高，按 top 分组会把单行误判两行）；
  筛选行外不放筛选说明（`.filter-hint-bar` 已于 2026-12-03 随操作日志「历史明细按原文检索」
  提示删除——用户裁定该提示无意义且占整行）。1568 视口：事件日志
  与操作日志筛选行数=1，控件总宽 ≤ 内容宽。
- **DS-RAD-1 全站零圆角（无白名单）**：`src/**/*.{vue,ts,css}` 中任何非 0
  `border-radius`（含 `50%`、`9999px`、`--el-border-radius-*`）= 违例；EP 皮肤层
  （进度条轨道/填充、开关旋钮、单选内点、复选、骨架、头像、加载圈）统一
  `border-radius: 0 !important`；滚动条 thumb 直角。语义变更：**所有圆点改小方块**
  （状态点/图例点 8×8、`border-radius:0`），头像方形，加载圈改方形描边（保留动画）。
- **DS-CH-13 图表直角**：ECharts 图例 `legend.icon='rect'`（三处基线全量）；
  `series.itemStyle.borderRadius:0`；禁 `roundCap`/`barBorderRadius`/`legend.icon='roundRect'`。
- **DS-SC-1 KPI 三层层级**：数值 20/600 + `tabular-nums`；单位 13/600 随数值同行；
  指标名 12/400 灰字（§27.37.3：原 13/500 深色与 20px 数字视觉同大，用户裁定「喧宾夺主」）；辅助说明 12 muted。唯一实现 `components/common/StatCard.vue`
  （row / split / plain 三种布局 + value-extra/label/default 插槽），
  仪表盘 7 卡 + 系统资源 4 行、接入统计 6 卡、任务监控 4 KPI、通知中心概览 4 卡 **必须**消费，页面禁自写
  `.stat-value/.stat-label/.stat-scope/.tm-kpi-num`。
- **DS-SC-6 KPI 卡唯一形态**（2026-12-02 用户裁定）：独立 KPI 卡一律「40px 语义色图标块 + 数值 + 指标名」
  左对齐（接入统计 / 通知中心 / 任务监控同形）；**居中形态退役**——其数值行两端对齐让数值贴左、
  指标名居中，错位难看。KPI 内块（`--surface-head` 灰底、无阴影）必须包在外层 `SectionCard`
  （白底 + `--shadow-card` + 标题/图标）里，不得裸放在页头下，也不再套 `el-card` 外壳。
  守卫 `statCard.spec.ts` DS-SC-6。
- **DS-DG-9 弹框内容驱动尺寸**：只展示型弹框（任务详情等）用 `width="fit-content"`
  + `max-width: min(94vw, 960px)`（宽度按内容收缩），高 **80vh**、正文内部滚动。
  **§27.32 DS-DG-10 修订**：任务详情上限 **900**、运行历史视口 **484**（10 行 ×44 +
  表头 44）、行高 **44**；弹框类落在 `.el-dialog` 本体上时必须用 `:global(...)` 命中
  （scoped 只给根元素加 data-v，旧写法 `.x .el-dialog` 一条都没命中）。
- ~~**DS-DH-1 对话框头竖条**~~ → **§27.32 DS-DH-2 取代（废止）**：弹框头**不得**有竖条；
  彩色竖条只属于正文分区标题（`DialogSectionHeader.dsh-mark` 3×16）。无标识的裸标题
  仍禁止（用 `DialogHeader` 图标块 + 标题）。
- **DS-KE-1 创建/功能配置弹框**：与全站同一表单形态——左标签 112、与控件同行（§27.34，
  2026-11-30 用户裁定，撤回 11-26 的「标签在上」）；密钥名称 320、权限两列小卡 480（说明
  整宽）、过期时间 320、IP 白名单满宽。
  **§27.32 DS-KE-2 修订**：权限卡内每行 = 「label + 开关」同行（justify-between，
  `min-height:32`），不得 label 上置把开关挤到下一行；卡宽按内容（≤480，弹框 520 时
  用满内容列）；创建与功能配置两个弹框同一形态。

### 27.31.2 实现与守卫映射

| 条款 | 实现 | 守卫 |
|---|---|---|
| DS-TB-23 | `utils/autoColumnWidth.ts` + Rules 时间列 `:width`，域名最小宽随档位（单源 `utils/rulesTableLayout.ts`） | `dsTable`（TB-22 允许内容自适应绑定）、`rulesTableLayout`（弹性列最小宽之比 ≥ 8:5）、`check:layout` TB-23（基准取自单源；剩余宽 <24 不判） |
| DS-DG-8 | `.dlg-region-divider`（main.css 单源）；向导步骤内不使用（§27.55 DS-DG-19） | `check:layout` DG（弹框几何）+ `tests/wizardNoDividers.spec.ts` |
| DS-NS-7 | `FormNote wide`（取消 70ch）；CC 标题/说明对齐控件列；拦截响应说明入字段 | `dsFormScope`（作用域/70ch/筛选定宽）、`ccRateWording`（block wide）、`check:layout` DG-2 |
| DS-TG-13 | `TakeoverBadge` → `StatusTag`（margin-left 8）；`ProxyTimeoutFields` 行内说明 | `dsCorrections12` COR-4（含 R-1 变异） |
| DS-TB-24 | main.css 令牌 `--filter-*-w/-min`；页面槽位 | `dsPatterns`/`dsFormScope`、`check:layout` FT-12（1568 单行 / 1280 无孤儿） |
| DS-RAD-1 / DS-CH-13 | main.css 皮肤归零块 + 组件非 0 圆角清零 + `chartBase` rect/0 | `zeroRadius.spec.ts`（静态零容忍 + R-1）、`check:layout` RAD-0（computed 抽样） |
| DS-SC-1 | `StatCard.vue` + 三类页面迁移 | `statCard.spec.ts`（层级 + 禁自写 + R-1）、`check:layout` SC-1 |
| DS-DG-9 | TaskMonitor `width="fit-content"` + 80vh + 历史 600 | `viewsWiringGuards`、`dialogFormScale`（fit-content 合法）、`dsTable`（600 档） |
| DS-DH-1 | `DialogHeader` `.dh-mark` | 静态（dh-mark 存在 + 无 `:title=` 裸标题，COR-9） |
| DS-KE-1 | Keys 创建/功能配置弹框左标签 112 + 定宽 | `dsFormShape`（DS-KE-2）/`check:layout` DG 几何 |
| DS-TB-26 | `utils/rulesTableLayout.ts`（三档 × 两语言预算与断点）+ Rules.vue `colW` / 根节点 `data-tier` | `rulesTableLayout`（绑定 / 合计 / 断点 / 不变量 / 宽档钉值）、`dsLayout12` DS-TB-20、`check:layout` TB-21 / TB-23 / TB-26 |
| DS-TB-27 | `check-layout-standards.mjs` 的 `scroller(tb)`（真实滚动容器） | 同一检查器 TB-21 / TB 规则表 / TB-24 / TB 全页面表格（修前规则表 1280 视口 18 / 38px 横滚量不出来） |


## 27.32 实测 10 项 + 表单形态唯一口径（2026-11-26 第四轮）

> 来源：用户对 27.31 交付的 10 条实测纠偏。其中「竖条加错位置」「说明行内优先」两条
> 本轮曾把表单形态定成「弹框标签在上 / 页面标签在左」两种，并计划把其余弹框逐批迁到
> 标签在上（**已被 §27.34 取代**：全站只有标签在左一种）。
> **不改文案、不减功能**；唯一删除的是重复提示（CC 步骤右上「将应用于 N 条已关联规则」，
> 关联规则步骤已有同一信息）。

### 27.32.1 表单形态唯一口径（决定性规则）

| 场景 | 标签位置 | 列 | 说明位置 |
|---|---|---|---|
| 全站表单：弹框（`.dlg-form`）与页面卡片（`.page-form`） | **在左**：112/144、文字左对齐、与控件同行（§27.34 / §27.35，2026-11-30 用户裁定；本节初稿的「弹框标签在上」已撤回） | 主单列；成对短字段可两列（列宽等分） | 行内**只允许单行**；否则下置整宽块 |

- **行内只允许单行**：说明放得下（不折行、不截断）才与控件同行右置（8px、12 muted）；
  放不下就是**下置整宽块**——控件下方 4px、左缘=控件左缘、12/1.35、`gap 4`。
  行内不折行、不省略号截断（旧「行内优先、可折 2 行」口径废止）。
- **多句/整段**说明一律走 `FormNote block`（分区级 scope=section / 字段级 scope=field），
  块宽=内容区全宽（70ch 可读宽上限废止——它让长说明提前折行、观感像被截断）。
- **全站只有这一种形态**（§27.34）：2026-11-26 曾把策略向导（10 个 el-form + 提取名单弹框）
  与创建/功能配置密钥弹框改成「标签在上」，2026-11-30 按用户裁定全部改回标签在左。

### 27.32.2 十条纠偏（问题 → 条款 → 实现）

| # | 实测问题 | 条款 | 实现 |
|---|---|---|---|
| 1 | 彩色竖条加到了弹框头 | **DS-DH-2** 竖条只属于正文分区标题 | `DialogHeader` 删除 `.dh-mark`；`DialogSectionHeader` 的 `.dsh-mark` 3×16 |
| 2 | 任务详情弹框过宽、表格大片留白、历史行太少 | **DS-DG-10** 内容驱动 900/80vh/10 行×44 | `.tm-detail-dialog` 用 `:global` 命中本体（旧选择器 `X .el-dialog` 一条没命中）；列宽按内容；`--row-h: 44`、视口 484 |
| 3 | 系统资源文字与进度条贴在一起 | **DS-SC-5** 数值行→进度条 8；进度条→下一项 ≥12 | `StatCard.is-split :deep(.el-progress) margin-top:8px`；栅格 gap 24 |
| 4 | 策略搜索独占一行、还能按分类搜 | **DS-FT-13** 搜索贴 tab 行右侧、只按名称 | `.policy-tabs-row`（tab + 280 定宽输入）；删除独立工具行与分类筛选 |
| 5 | 阶段 1 描述偏左、提前折行、无结构 | **DS-NS-8** 说明块左缘=分区标题、宽满；长文拆短句列表 | 说明块回归整宽；`utils/sentenceList.ts` 按既有句末标点拆 `<li>`（不加词条） |
| 6 | 说明行内折行被当成截断 | **DS-NS-9** 行内只允许单行 | `FormNote` 探针断行数 >1 即下置（`hint-layout` 强制仅用于语义确定处） |
| 7 | CC：提示过多、间距不匀、分区标题缺失、控件右移 | **DS-CC-1** 防护模式/触发后动作 = 彩条分区标题；控件不右移 | 删投影条；两个 `DialogSectionHeader`；单选组左缘=标题左缘（`aria-label` 承担可访问名）；分隔线 24；单选组形态见 DS-CC-4 |
| 8 | 关联规则 TCP 说明与标题/徽标错缘、nowrap 溢出 | **DS-CC-2** 与协议徽标同左缘、可折行、12 warning | `.tcp-warn-note { margin-left:13px; overflow-wrap:anywhere }` |
| 9 | 其它弹框说明仍有行内折行 | **DS-NS-9 巡检** | FormNote 单行判定全局生效；`check:layout` NOTE 判据同步为「>1 行即下置」 |
| 10 | 创建密钥弹框三套表单样式混用、开关换行、卡片右侧留白 | **DS-KE-2** 权限卡内 label+开关同行；两个弹框同一形态 | 权限卡改 `.perm-row`（label 左、switch 右）；弹框 520 宽；标签位置按 §27.34 为左标签 112（初稿的「标签在上」已撤回） |

### 27.32.3 守卫与验收

| 条款 | 守卫 |
|---|---|
| DS-DH-2 | `tests/dsFormShape.spec.ts`：`DialogHeader` 无 `dh-mark`；`DialogSectionHeader` 有 `dsh-mark` 且 3×16（含 R-1 变异：把竖条加回弹框头必须判红） |
| DS-FORM-1（形态口径） | `dsFormShape.spec.ts`：全站任何 `el-form` 不得 `label-position="top"`、`main.css` 不得保留 label-top 规则（R-1：改回标签在上必须判红）；`FormNote` 下置条件必须是 `lines > 1`（R-1：改回 `>2` 判红） |
| DS-SENT-1 | `dsFormShape.spec.ts`：`splitSentences` 判别自测（中文句号/分号/英文句点；标点保留；空输入） + 阶段 1 说明块消费它 |
| DS-DG-10 | `viewsWiringGuards.spec.ts`（`:global(.tm-detail-dialog)` + 80vh + 484 + 44）与 `check:layout` DG（弹框几何） |
| DS-SC-5 | `statCard.spec.ts`（progress margin-top 8）+ `check:layout` SC-2（实测 8/24） |
| DS-FT-13 | `check:layout` FT-13（搜索框与 tab 同一行、右缘对齐） |
| DS-CC-1/2 | `dsFormShape.spec.ts`（投影条不在 CC 步、两个分区标题、`aria-label`）+ `check:layout` CC（单选组左缘=标题左缘、TCP 说明不重叠）；DS-CC-3/4 见 §27.52 `ccStepLayout.spec.ts` |

验收：`npm run build` exit 0；`check:layout` / `check:row-align` zh + en 全绿；
CDP 前后数值见交付报告。

### 27.32.4 待办（已闭环）

- ~~其余弹框（规则编辑、通知渠道、拦截页、自动封禁、集群节点、OIDC 等）迁移到「弹框 =
  label 在上」~~ → **撤销**（§27.34，2026-11-30 用户裁定）：全站表单统一为标签在左；存量
  标签在上的 17 个表单已全部改回。

### 27.32.5 页头副标题同左缘（DS-P-9，追加裁定）

- 副标题左缘 = **标题文字左缘**。带图标时两者同在 `.ds-page-copy` 内（图标 20 + gap 8
  之后），不得再给 `.ds-page-desc` 叠加 `margin-left`；无图标时两者都贴内容左缘。
- 根因：`PageHeader` 曾有 `.has-icon .ds-page-desc { margin-left: 24px }`——在 copy 容器
  已经右移一次之后再推一次，实测全站副标题比标题右移 **24px**（用户看到「多一个左缩进」）。
- 守卫：`dsFormShape.spec.ts` DS-P-9（静态：desc 与 title 同一 copy、desc 无 margin-left；
  R-1：加回 24px 缩进判红）+ `check:layout` P 页头检查（11 个页面逐页断言
  `|descLeft - titleLeft| ≤ 1`，并断言标题在图标右侧）。

### 27.32.6 设置分页单 `.page` 根（DS-P-8 复核，2026-11-26）

- 设置分页的子页面（任务监控等）不得再自带 `.page` 根：`Settings.vue` 已提供唯一的
  `.page`（`v-else` 分支），子页再包一层会叠两份 padding/max-width。
- 实测发现：`TaskMonitor.vue` 根节点曾是 `.page`（可见 `.page` 根 = 2），已改为
  `.page-stack`；守卫 `check:layout` P 页头检查按**可见** `.page` 计数（=1），
  并逐页断言标题/副标题左缘 ≤1px。

## 27.33 全弹框说明布局（63 弹框审计 + 统一标准；2026-11-26）

> 来源：用户要求「审计全部弹框的说明（description）布局，统一标准后再改」。此前口径改过
> 三次（一律下置 → 行内优先可折 2 行 → 单行否则下置），且每次只修被点名的几个弹框。
> 本节是 §27.32.1「行内只允许单行」的**细化与取代**：给出三形态与唯一选择顺序、左缘归属、
> 行数上限、禁截断、禁重叠、label 必填、同弹框表单形态唯一，并以全量审计与几何判据
> D-1…D-6 钉住。**不改文案、不减功能**；27.28–27.32 继续有效，冲突处以本节为准。
> ~~§27.32.4 的「其余弹框迁 label-top」仍是独立的待办~~ → 已由 §27.34 撤销：全站表单统一标签在左。

### 27.33.1 三形态与唯一选择顺序（DS-DESC-1）

| 形态 | 何时用 | 位置 / 宽度 | 行数 |
|---|---|---|---|
| 行内（`FormNote` 默认） | 单个字段的一句短说明，控件右侧放得下 | 与控件同行（同行中线），右置 **8px**；宽 = 剩余宽 | **1 行**，禁折行 |
| 下置（`FormNote` 实测自动 / `FormRow width=full`） | 行内放不下，或控件满宽 | 控件正下方 **4px**；左缘=控件左缘；宽=控件列（≥240） | ≤3 行 |
| 字段级块（`FormNote block scope="field"`） | 单个字段的多句说明 | 控件列内；左缘=控件左缘；宽=控件列（≥90%） | ≤6 行 |
| 分区级块（`FormNote block` 默认 / `info-note-bar`） | 整个分区/分组、跨字段规则、多句/含枚举 | 分区标题下或字段组前后；左缘=分区标题左缘（无标题=面板/正文内缘）；宽=容器全宽（≥90%） | 不限，禁截断 |

- **选择顺序（唯一，禁止按弹框自选）**：能单行行内 → 行内；单字段且放不下 → 下置；
  单字段多句 → 字段级块；跨字段/整段 → 分区级块。
- 块级父容器（非 flex）里的说明没有「控件右侧剩余宽」可言：`FormNote` 实测后直接下置整宽
  （`.form-hint-below` 为 `display:block`），不得留成窄 inline span。
- 间距单源：行内 8px 由说明自身 margin 提供；**容器已有 flex/grid gap 时说明 margin 归零**
  （`> .form-hint-inline { margin-left: 0 }`），否则实测 16/20px；下置形态同理
  （`> .form-hint-below { margin-top: 0 }`，由容器 gap 提供 4–8px）。
- 下置说明的直接父容器必须可换行：`:has(> .form-hint-below) { flex-wrap: wrap }`。
  nowrap 的 flex 行里 `basis:100%` 会被挤在控件右侧（实测间距 -16px、左缘右移 48px）。

### 27.33.2 左缘归属（DS-DESC-2）

说明的左缘只有三种合法归属：**控件右缘 + 8**（行内）、**控件左缘**（下置/字段级块）、
**分区标题或面板内缘**（分区级块）。两条禁止：分区级块不得放进 `el-form-item` 字段壳
（会被按标签宽缩进并右溢）；行内说明不得与控件分离（旁无控件 = 挂在正文左缘）。

### 27.33.3 度量判据（D-1…D-6，可机器断言）

| 代码 | 判据 | 阈值 |
|---|---|---|
| D-1 | 形态与选择 | 行内=1 行且紧邻控件；下置紧贴首行（间距从首行 32px 行高带底量起 1–10px；小控件在带内居中，控件自身矩形底边不作基准）、宽 ≥ min(240, 控件列 90%)；分区级块 ≥容器 90%、不在字段壳（显式 `form-item-note-bar` 除外）；字段级块 ≥控件列 90% |
| D-2 | 左缘归属 | 行内距控件 5–11px（令牌 8）；下置/字段块 ±1px；分区级块 ±1.5px；局部说明=容器内缘 ±1.5px（DS-CC-2 的 13px 徽标缩进除外）；分区标题说明=标题文字列（标题左缘 + 11） |
| D-3 | 行数上限 | 行内 1 / 下置 ≤3 / 字段级块 ≤6 |
| D-4 | 禁截断 | 说明自身被裁（`overflow` 非 visible 且 scroll>client+2，或 nowrap 溢出）；禁 ellipsis / line-clamp / max-height（静态 DD-6） |
| D-5 | 禁重叠 | 说明与可见控件/其它说明矩形不得相交（只比正文可视区内的部分，屏外/滚动区外不计） |
| D-6 | label 必填 + 形态唯一 | 弹框内每个 `el-form-item` 有可见标签；一个弹框只用一种标签形态（在上 / 在左） |
| D-8 | 正文禁横向溢出 | 说明右缘 ≤ 正文内容右缘 +1（承接 DS-DG-7） |

### 27.33.4 说明单源与弹框头（DS-DESC-3）

- 新说明只允许 `FormNote`（行内/下置/两档块）、`info-note-bar`、`DialogSectionHeader`
  的 `description`、`el-alert`（状态横幅）。存量 ad-hoc 说明类按「文件:类名」冻结
  （守卫内 `ADHOC_BASELINE`，只减不增）。
- 63 个 `el-dialog` 一律使用 `DialogHeader`（图标块 + 标题 18/600 + 副标题 13 muted），
  **禁 `:title=` 裸标题**；标题前的彩色竖条只属于正文分区标题（`.dsh-mark` 3×16）。
  带工具条的数据台弹框把刷新/更新时间/重试并入正文首行工具条，不另造弹框头。

### 27.33.5 守卫与验收

- 静态：`tests/dsDialogDescriptions.spec.ts`（DD-1…DD-6，各带 R-1 判别自测）。
- 几何：`npm run check:layout` 的 **D-1…D-6、D-8** 组（18 组弹框 recipe，覆盖规则向导
  /策略向导逐步、自定义规则、IP 名单、拦截页编辑与预览、自动封禁、通知渠道、消息模板、
  OIDC、备份与还原、DNS/CA 提供商、MCP 文档等；未采到的入口记 skipped 并列名）。
- 门禁：`npm test` 全绿；`npm run build` exit 0；既有 TB/FM/DG/FT/RAD/SC/NOTE 组继续绿。

### 27.33.6 审计基线与修复（前后对比）

- 覆盖：**63 个 `el-dialog`**（62 顶层 + `ProfileDialog` 内嵌 MFA 确认框；
  其中 14 个确认/只读弹框无说明）；**286 条说明**（FormNote 134 = 行内 94 / 块 40、
  `info-note-bar` 84、`el-alert` 15、分区标题 `description` 8、`el-text` 13、
  存量 ad-hoc 32）。
- 动态：57 个弹框状态（18 页，含两条向导逐步）采样 147 条已渲染说明；入口不可达的
  （无事件数据的事件详情、未开启 MCP 的创建密钥等）记 skipped。
- 修复前违规 **73**（D-2 左缘 41 / D-9 宽度 12 / D-1 形态 14 / D-5 重叠 5 / D-4 截断 1），
  修复后 **0**。
- 修复清单（不改文案）：5 处「分区级提示条包在 `el-form-item` 字段壳」（策略向导 信任/
  WAF/ACL/拦截页）移出为整宽条；MCP 证书提示与 UA 预设说明改字段级块；拦截页汇总行
  标为显式 in-field；消息模板 4 条无控件行内说明改分区级块；导入重复条目与实时挑战
  弹框补 `DialogHeader`；6 处「容器 gap + 说明 margin」双计归零；块级父容器说明改下置
  整宽；`.info-note-bar` 补 `box-sizing:border-box`（右溢 20px 的直接成因）。

### 27.33.7 收口（第四轮反馈，2026-11-26）

- **判定脚本**：`skipped` / `uncovered` 与违例分离——缺数据只记账、末尾单独列名，退出码只由
  真违例决定（`--only` 子集运行不再因「未采到」而红）。
- **行内说明实测折行即下置**：测量改在 `nextTick` 内同步执行（不再 defer 到 rAF——后台标签页/
  无头驱动会节流 rAF，说明停留在首帧判定）；说明自身宽度变化也触发复查；容器已有 gap 时
  行内 `margin-left`、下置 `margin-top` 归零；下置说明的直接父容器强制 `flex-wrap: wrap`；
  带下置说明的字段行，标签与首行控件同 32 带（开关中线偏 10px 的成因）。
  行内可用宽度 = 控件右缘→正文右缘 − 8px − **同行尾部兄弟**（如「范围说明」链接）宽度；
  自带整行的兄弟（`form-note-block` / `form-hint-below` / basis 100%）不计入——
  漏减会让说明被误判折行（下置却不该下置）。
- **筛选行预算**：日期区间 280、下拉 140、文本 160（≤1439 文本 250，避免第三个输入挤进首行
  造成末行孤儿）；行数统计按垂直中线聚类（多选控件 58px 高，按 top 会误判两行）。
  实测 1568 事件日志=1 行（预算 1201.9 / 内容 1265.9），1280=2 行且末行 2 个筛选控件。
- **策略卡片说明禁截断**：卡片高度按内容自适应（`min-height:64`）、说明可折 2 行，不再
  `nowrap + ellipsis`（英文三条策略说明被截断的直接成因）。

## 27.34 表单形态唯一 + 策略向导三处纠偏（2026-11-30 用户裁定）

> 来源：用户实测安全策略弹框与创建 API 密钥弹框后指出：① 启用/禁用开关的标签落在控件
> 下方，和其它弹框风格不一致；② 密钥名称、过期时间的标签也和输入框不同行，而很多页面/
> 卡片/弹框的表单在同一行——「标准和规范到底是什么」；③「此策略对已关联的规则生效 ·
> 将应用于 N 条已关联规则」每个策略都出现，占弹框高度且多余；④ 规则列表 TLS 列
> 「临期 10 天」把表头挤成两行。

### 27.34.1 表单形态唯一：标签在左、与控件同行（取代 §27.32.1）

- **全站只有一种表单形态**：标签在控件**左侧同一行**（112/144，文字左对齐，§27.35），
  弹框（`.dlg-form`）与页面卡片（`.page-form`）相同。**不存在「标签在控件上方」的形态**：
  任何 `el-form` 不得写 `label-position="top"`，`main.css` 不保留对应规则。
- 由来：§27.32.1（2026-11-26）把弹框定成「标签在上」、页面定成「标签在左」，并计划把其余
  弹框逐批迁到「标签在上」——这是按场景区分出的两种形态，用户实测后裁定不成立，本节取代；
  §27.32.4 的迁移待办撤销。存量 17 个标签在上的表单（策略向导 11、密钥 3、集群节点配置 1、
  自动封禁 1、消息模板渲染模式 1）已全部改回。
- 英文标签过长：先按 §26-14 折行到 2 行 → 升 144 档 → 仍超则继续折行；**不改标签上置**。
- 窄屏 <560 的堆叠是响应式行为（§26-14），不是第二种形态。
- **分区标题即字段名时**（标题下只有一个主决策控件）：控件直接挂在分区标题下、左缘与
  标题同缘、以 `aria-label` 承担可访问名称，不再套一行同名 label（§27.32 CC 步骤口径；
  本轮同样应用到 WAF 检测模式）。
- 守卫：`tests/dsFormShape.spec.ts` DS-FORM-1（扫描全部 SFC：任一 `el-form` 改回标签在上
  即红；`main.css` 出现 label-top 规则即红）、DS-KE-2（密钥弹框左标签 112）。

### 27.34.2 策略向导：撤销「将应用于 N 条已关联规则」投影条

- 任何策略都靠关联规则生效；逐步骤重复「此策略对已关联的规则生效 · 将应用于 N 条」没有
  信息量，还占弹框高度。信任名单 / WAF / 访问控制 / 拦截页四个步骤的投影条全部撤销；WAF
  步骤只剩这一句的「生效范围」分区一并撤销（分区变为 模式 → 阈值/规则组 → 响应检查 →
  自定义/排除）。关联规则及其数量只在「关联规则」步骤呈现（§27.32 已撤销 CC 步骤同类提示）。
- **商业规则包分区（专业版，2026-12-15）**：第五个分区，位于规则组之后、响应检查之前。每包一行
  开关（启用 = 出现在策略的规则包选择里）+ 行内说明（版本 · 规则数）；启用的包追加「规则范围 /
  仅检测 / 排除规则」三行——规则范围沿用 CRS 规则组的级联交互（同一份级联 props、parent 折叠、
  可搜索、折叠标签；契约与级联值的换算单源在 `utils/rulePackSelection`），排除行为行内编辑
  （规则号下拉 480 + 路径前缀 320 + 来源 IP 160 + 删除图标按钮）。未获专业版授权时分区只渲染
  一条字段级说明。选择不进策略通用载荷：策略保存成功后经 `PUT /security/policies/:id/rule-packs`
  整体替换，失败时对话框保持打开。守卫：`tests/rulePackSection.spec.ts`（分区位置、交互同源、
  保存顺序、换算不变量）+ `tests/dsCorrections12.spec.ts` COR-8（分区数与顺序）。
- 词条 `*.projection`（stage0 / waf / acl / bp / human）、`bind.appliesTo`、`bind.relatedCount`
  随之删除。
- 守卫：`tests/dsCorrections12.spec.ts`（任何步骤出现投影条或计数词条即红；COR-8 五个分区）。

### 27.34.3 规则列表 TLS 徽标

- 临期态只显示固定短标签「即将过期」/「Expiring」（2026-12-01 用户裁定：en 由 Expiring soon 缩短，
  列宽 zh 76 / en 88；2026-11-30 首版为 106），不再带剩余天数（带天数会把表头挤成两行）。
  剩余天数与确切过期时间在悬停气泡（证书信息）里。窄列徽标同理：列内放状态词，数值放悬停。


## 27.35 表单栅格：标签左对齐 + 字段宽度按内容定档 + 说明行内优先（2026-11-30 用户裁定）

> 来源：用户在 1920×1080 下实测三处——① 策略向导：标签右对齐让短标签前面空出一截，标题和
> 说明占满整行而表单整体偏右，「布局不协调」；② 集群管理「主节点同步设置」：开关后明明有
> 足够宽度，说明仍换到下一行、帮助图标再掉到第三行；③ 创建 API 密钥：IP 白名单输入框比
> 密钥名称、过期时间长 40px，「有标准也不应该出现」。用户的裁定：**根据内容和样式给合理的
> 布局，并建立统一的设计规范；设计分辨率统一 1920×1080。**（同日中间版曾把 ③ 推广成
> 「输入类控件一律撑满字段列」，用户明确否定「我并没有要求你撑满」，已撤回。）

### 27.35.1 规则

1. **标签文字左对齐 + 标签列按内容自适应**（DS-IN-12 / dialogFormRhythm R4）：`el-form` 写
   `label-position="left" label-width="auto"`，标签左缘 = 分区标题 / 说明块的左缘（弹框正文
   内缘 32，卡片 32），标签列宽 = 本表单最长标签 + 12。`main.css` 的标签规则（含 EP auto 模式的
   `.el-form-item__label-wrap` 包裹层）与 `FormRow` 的 `.fr-label` 都是 `justify-content: flex-start` /
   `text-align: left`；固定 112/144 与右对齐口径（§26-6 初稿 / §26-14 / §27.32.1）废止。
   一步 / 一个弹框只放一个 `el-form`（分区标题、说明块、字段行同在表单内）。
2. **字段宽度按内容四档**（DS-IN-2 / DS-IN-12）：

   | 档 | 宽度 | 内容 | 例 |
   |---|---|---|---|
   | 短 | `--form-control-w-short` 160 | 数字、端口、时长、时间、是/否/等级类短枚举下拉 | 监听端口、日志级别、异常阈值、返回状态码、用户角色 |
   | 中 | `--form-control-w-mid` 320 | 名称、邮箱、IP、日期时间、选项中等长度的单选下拉 | 密钥名称、过期时间、CA 提供方、时区 |
   | 长 | `--form-control-w-long` 480 | URL、域名、路径、长标识 | 健康检查域名、DNS 服务器 |
   | 满字段列 | `width: 100%` | 多值（多选 / 标签输入 / 级联多选）、多行文本、结构化编辑器 | 允许 IP、引用名单、CRS 规则组、区域选择、IP 白名单列表 |

   - 模板用令牌内联声明档位（`style="width: var(--form-control-w-mid)"`），满列写 `width: 100%`；
     不写 120 / 240 / 360 这类档外宽度。
   - **同一表单里同类内容同档**；数字输入一律短档。
   - **页面卡片**：字段列可能很宽，单行文本类控件封顶长档 480（`max-width`），右侧余量留给
     行内说明；多行文本 / 结构化编辑器不受此限。
3. **弹框宽度 = 留白 64 + 自适应标签列 + 字段列**，字段列由表单里最宽的一档决定：
   - 只含短 / 中档字段与多行列表的表单 → **480**：多行文本与单行输入同宽、左右两边都对齐
     （520 的字段列落在中档 320 与满列之间，正是「IP 白名单比密钥名称长 40px」的根因；
     带左标签列的弹框不取 520，DS-IN-11）。
   - 含长档字段 → 640；含多选 / 级联多选 / 表格 → 760 / 960。520 只用于无左标签列的内容
     （MFA 向导、确认框）。
   - **带边框的内容块**（权限卡、表格容器）作为字段的控件时占满该字段列（`max-width` = 该档），
     右缘 = 同列输入框右缘；作为分区内容块时占满内容宽。
4. **说明行内优先**：单句说明在控件右侧放得下（单行）就同行，放不下才下置；多句 / 整段仍走
   说明块。控件与说明必须直接挂在 `el-form-item__content`（flex 容器）下——包进行内容器会被
   FormNote 判成「无行内余量」一律下置。帮助图标紧跟控件、说明在其后（FormNote 以「前一个
   非说明兄弟」为控件测余量）。

### 27.35.2 落地

- `main.css`：标签左对齐；令牌 `--form-control-w-short 160 / mid 320 / long 480`；页面卡片单行
  字段封顶长档。**没有**「输入类控件一律撑满」的规则（守卫 DS-IN-12 负向钉）。
- 创建 / 功能配置密钥弹框 640（480 时权限两卡比例不协调，2026-11-30 用户裁定加宽）：密钥名称 /
  过期时间 / IP 白名单同为长档 480（同一表单同类同档，三行两边对齐），权限两卡是「权限」字段的
  控件、占满字段列 480。提取为名单 / 存为名单 / DNS 验证三个弹框 520 → 480。策略向导：异常阈值、
  返回状态码改短档；用户角色改短档；规则向导健康检查域名、DNS 服务器改长档；WAF 步骤 4 个表单、
  访问控制步骤 2 个表单各合并为一步一个表单（控件列起点一致）。
- 集群管理：同步开关的说明与帮助图标直接挂内容区（去掉行内 `span` 包裹）；节点模式、同步间隔、
  SMTP 测试说明由强制下置改行内优先；Caddy 卡数字框 120 → 160。
- 守卫：`tests/dsForm.spec.ts` DS-IN-2（字段宽度只允许四档或等值令牌；`el-form` 只允许
  `label-position="left" label-width="auto"`）、DS-IN-11（带左标签列的弹框不取 520）、DS-IN-12
  （标签左对齐 + 三档令牌齐全 + 页面封顶 + 禁「一律撑满」，含 R-1 变异）；
  `tests/dialogFormRhythm.spec.ts` R4（auto 必须与 left 同写）；`tests/dialogFormScale.spec.ts`
  U1（宽度白名单 480|520|640|760|960|1200）；`tests/dsFormShape.spec.ts` DS-KE-2（密钥弹框 640、
  三字段同为长档、权限卡为「权限」字段的控件）。
- 验收基线：1920×1080；集群管理 / 基础设置 / 策略向导 / 创建密钥 / 规则向导实拍，标签左缘 =
  标题左缘、密钥弹框四者右缘对齐、开关行说明同行。


## 27.36 说明三形态 + 配置项标签 ≤ 6 字 + 文本不用直角引号（2026-11-30 用户裁定）

> 来源：用户在 1920×1080 下实测策略向导——访问控制 / 区域控制两步「标题和说明占满整行」、
> 拦截页步骤一排带底纹的提示条；自动封禁弹框标签「确认攻击打底比例」把标签列撑宽、两列控件
> 被挤窄；下拉选项「不使用拦截页（兜底显示…403）」31 字放不下。用户的裁定：**说明下沉到
> 字段级（FormNote 行内紧贴控件；单选说明右置）；这些提示框禁用，直接使用纯文本；配置项
> 字符不应该超过 6 个汉字；文本中不应该出现「」，直接使用“”。** 并要求按此检查所有弹框、卡片。

### 27.36.1 说明三形态（全站唯一口径，取代 §27.32 的「分区级整宽说明条」写法）

| 形态 | 用在哪 | 写法 | 长相 |
|---|---|---|---|
| 说明 | 解释一个字段 / 一个分区是什么、怎么取值 | `FormNote`（行内右置或下置）或 `FormNote block` | 12px 灰字纯文本，无底纹无图标 |
| 提醒 | 条件触发的风险（当前配置会出问题） | `FormNote tone="warning"` / `tone="error"`（行内或块） | 12px 橙 / 红字纯文本 |
| 状态条 | 异步结果 / 运行态：加载失败、降级、补采未完成、结果摘要 | `el-alert` 风格带图标 + 底纹，只在页面 / 卡片顶部 | 带底纹提示条 |

1. **说明挂在它解释的字段上**：字段级说明放在该 `el-form-item` 内容区（行内放得下就同行，
   放不下自动下置为控件列宽的块 `scope="field"`）；单选组的说明右置。**分区标题后不再挂说明块**
   （用户实测：标题下的整段说明读起来像“压在配置项上面”）。确实覆盖整个分区、不属于任何字段的
   口径（如 CC 触发条件分区的“四项任一命中”）每个分区最多一条（dialogFormRhythm R2），**放在该分区
   字段之后**、整宽、与标题同左缘。
   - 间距（1920×1080 实测，全站同口径）：分区标题 → 首个控件 8（控件在 32 行内居中再加半行距 4）；
     控件 → 其下置说明 4；说明 → 下一字段 12（行距）；分区之间分隔线 24 上下（向导步骤内已由
     §27.55 DS-DG-19 取代：不画分隔线，靠分区标题上间距分界）。弹框不得再写
     `.dsh-head + .form-note-block { margin-top: 0 }` 这类把说明贴到标题上的覆写。
   - 「标题即字段名」的单选组（CC 防护模式 / 触发后动作、WAF 模式）：单选组左缘与标题同缘，
     说明落在单选组下方；CC 的两组套无标签 `el-form-item`（内容从行首起、自带行距），可见名称由分区
     标题承担（dsDialogDescriptions DD-3 / dsCorrections12 COR-6 放行）。
2. **同一分区多条条件提醒共用一个说明块**：逐行按条件出现，提醒行用块内行内 `FormNote
   tone="warning"` 只贡献颜色（`.form-note-block .form-hint-inline` 无左边距）。互斥分支
   （`v-else-if` / `template v-else-if`）里的说明块不重复占名额。
3. **带底纹的 `info-note-bar` 只保留给状态条**（页面 / 卡片顶部的加载失败、降级、补采提示等）；
   弹框与表单里的解释、条件提醒一律纯文本。新增说明禁止再写 `info-note-bar`。
4. `FormNote block` 支持 `tone`（整块着色）；`tone` 只经组件，不在调用点写裸类名。

### 27.36.2 配置项标签 ≤ 6 个汉字（守卫 `tests/formLabelLength.spec.ts`）

- `el-form-item` / `FormRow` 的 `label` 经 `t()` 解析成中文后，汉字数 ≤ 6；英文不限（按词折行）。
- 超出的处理顺序：① 缩短标签（「确认攻击打底比例」→「打底比例」、「登录按钮显示名」→
  「按钮显示名」）；② 解释挪到字段说明；③ 确需例外在守卫的允许清单登记路径与理由（目前为空）。
- 下拉选项名同理：选项名只说结果（「不使用拦截页」），兜底 / 边界语义放字段说明。表格列头
  不在本条范围（「累犯升级档（全局）」是列头，带全局口径为既有裁定）。

### 27.36.3 文本不用直角引号（守卫 `tests/i18nCornerQuotes.spec.ts`）

- 界面文本一律不用「」，引用用中文双引号“”（英文词条用英文引号）。扫描面：`src/locales/zh`
  词条树 + 接口消息中文母本 `src/i18n/apiMessages.ts`（由后端目录生成——改后端目录的中文字面量
  后运行 `npm run gen:api-messages`）。代码注释不在扫描面。
- 后端：Go 源码解释型字符串字面量里的「」已同步改为“”（AST 改写，注释与 SQL 原始字符串未动）。

### 27.36.4 落地

- 策略向导访问控制 / 区域控制两步：分区标题下的整宽说明块撤销——控制模式说明右置到单选组；
  引用名单口径 + 条数合计挂在引用名单字段；区域解析口径、加载失败重试、爬虫验证规则与
  「空选=全豁免」警示（只在开启豁免且未勾选时出现）挂到各自字段。信任 / WAF 两步的跨策略冲突
  提醒改为所属字段（引用名单 / 规则组 / 排除项）的字段级提醒。
- 策略向导信任 / 内容防护 / CC 三步同此（用户复核后补齐）：信任 IP 语义、引用口径 + 条数合计、
  保留检测记录说明（行内）各挂各的字段；WAF 四态语义落在模式单选组下方，计分口径挂异常阈值、
  CRS 留空语义挂规则组、排除口径挂排除项（空态自带引导时不重复）、自定义规则入口挂自定义规则；
  CC 的窗口计数口径 + 取值参考挂请求速率阈值，「或关系」口径作为分区说明块放在字段之后，
  动作三档的说明落在动作单选组下方。
- 拦截页步骤：challenge / queue / reject 提示、未配页 / 管理链接提示、归属汇总、阶段 2
  「无状态码项」说明全部纯文本；归属汇总去图标，逐行按语义着色。
- 全站弹框 / 卡片：静态解释与条件提醒共 40 余处 `info-note-bar` → `FormNote`（策略、规则、
  密钥、通知、基础设置、OIDC、拦截页预览、MFA 向导、个人资料、流程弹框、触发详情、绑定编辑器）；
  页面 / 卡片顶部的状态条保留。
- 自动封禁弹框 760 → 960（两列各 436：标签列 ≤ 90 + 控件 346）；预设卡选中态只换边框色
  （去掉 1px 内描边，三卡视觉同尺寸）；计数方式选项缩短为「简单计数 / 智能计数」，各自的口径
  按当前模式显示在字段说明。
- 多选 / 级联多选标签垂直居中：EP 的标签块按 32px 壳设计，壳改 28 后标签块比壳高 4px →
  壳内边距 / 标签块内边距改 2（标签块正好 28）。
- 规则集页：三个 tab 的搜索框 / 新建按钮并入 tab 行右侧（DS-FT-13 同款：`.rules-tabs-row` +
  `.rules-tab-tools`，工具列 40 高按中线对齐，按钮 small）；tab 内容按 `activeTab` 用 `v-show`
  分块渲染在下一行，页面不再有独占一行的 `.table-toolbar`（tab 头到表格 56 → 31）。
- 日期 / 时间选择器外层钉 28（EP 给 `.el-date-editor.el-input` 钉 32）：规则库四个弹框的
  「定时更新」行里星期多选与时间框上下缘完全一致（此前时间框整体高 2px），保存按钮 small 居中。
- 守卫：`tests/formLabelLength.spec.ts`（标签 ≤ 6 字，含 R-1 判别）、`tests/i18nCornerQuotes.spec.ts`
  （词条与接口消息母本无「」，含 R-1 判别）、`tests/dsFormShape.spec.ts` DS-ACL-1（阶段 1 说明挂在
  字段上：单选说明紧贴单选组、引用口径在引用名单字段内、分区标题下无整宽块）、
  `tests/dialogFormRhythm.spec.ts` R2（互斥分支只算一个名额，含判别自测）。
- 验收基线：1920×1080；策略向导全部步骤、自动封禁弹框、区域选择标签、规则集页三个 tab、
  规则库弹框定时更新行实拍。


## 27.37 表格列宽与必备列 + 向导文案直白化（2026-11-30 用户裁定）

> 来源：用户实测——免费证书的 CA / DNS 提供商表缺更新时间与更新者；签发任务表「重试次数」表头
> 出现省略号；规则库列表「上次更新 / 下次更新」时间折行；自定义规则表在当前内容下仍出水平
> 滚动条，条件列塞着长正则、条件关系带括注；信任策略步骤的说明读不懂（“AI 味过重”）；拦截页
> 步骤的「已关联 N 条规则：…」与关联规则步骤重复。用户的裁定：**列宽不换行是表格标准；更新者
> 列是表格必备列；列宽按内容分配，当前内容下不应出水平滚动条；说明文案要通俗直观。**

### 27.37.1 表格标准（守卫 `tests/dsTable.spec.ts` DS-TB-22 / 各表布局用例）

1. **列内容不换行**：时间 / 日期列 `class-name="is-time"`、完整时间戳预算 176（仅时间 HH:mm:ss
   96，带排序图标 180 / 190），**固定 `width`，全站禁 `min-width`**——弹性会把剩余宽度灌给时间列
   而挤掉名称 / 描述列（2026-11-30 第二批用户实测：拦截页表更新时间列吃掉描述列、任务监控表
   执行时间 / 下次执行吃掉任务名列；全站 23 个弹性时间列一次改定宽，守卫 DS-TB-22 判红）；
   数字 / 枚举列按内容预算固定宽度；长文本列（名称、URL、描述）才允许 `show-overflow-tooltip`
   省略 + 悬浮全文。表头文字宽度 = 字数 × 13 + 单元格内边距 32，4 字表头不得窄于 96
   （「重试次数」80 → 「重试…」）。认列口径按列名末段：
   `colTime / colUpdated / colLastUpdate / colNextUpdate / updateTime / …` 或 `prop` 为时间字段
   （`created_at / updated_at / …`）。
2. **列宽按内容分配**：各列固定宽之和 ≤ 容器（1920 视口卡片内容宽约 1434），只有名称 / 标题列
   吃剩余宽度并允许折行；当前内容下不得出现水平滚动条。
3. **有更新时间的表必须有「更新者」列**（宽度 140 + `show-overflow-tooltip`）：后端返回
   `updated_by` + `updated_by_username` / `updated_by_display_name`（列表批量解析，`userNamesByIDs`）；
   预置 / 历史行（`updated_by=0`）显示「系统」。写路径把会话用户写入 `updated_by`（CA 提供商
   `UpdateCAProviderRequest.UpdatedBy`、DNS 配置创建 / 更新），无会话身份（机器通道）保持原值；
   新列登记进集群同步列清单（`cluster_version.go` snapshotColumns + `cluster_snapshot.go` /
   `cluster_apply.go` 的 ACME 区段），`TestClusterVersionTriggers_syncedColumnsMatchSchema` 钉住。
4. **自定义规则表条件列**：只放「目标 + 匹配方式」摘要（如「User-Agent 正则匹配」「请求头
   Content-Encoding 包含」），具体匹配内容进 tooltip 逐条列出；多条件显示第一条 + 条数（+N）。
   条件关系列只写「同时满足 / 任一满足」，不带括注。词条与规则编辑器的目标 / 操作符下拉同源
   （`ruleDialog.target* / op*`），读取经 `hasOwn`。
5. **自定义规则条件值控件随目标切换**（**DS-IN-18**）：集合类目标不提供自由文本——
   「请求方法」= 固定选项多选（GET / POST / PUT / DELETE / PATCH / HEAD / OPTIONS，不可手填，
   与后端 `customRuleMethods` 同序）；「来源 IP」= IP 名单多选 + 直接填写多行框，二者取并集。
   两类目标的运算符只有「属于 / 不属于」；切走时清掉 `ip_list_ids`，切入时把运算符落到「属于」。
   保存门与后端同口径：方法至少一项；来源 IP 至少一项且每项是合法 IP / 网段。
   守卫：`tests/customRuleSetConditions.spec.ts`（S1–S4）。
6. **安全策略测试**（**DS-DG-11**，2026-12-09 用户裁定取代规则弹框内的规则测试；同日二次裁定）：入口在安全策略页
   页头（只读节点也可用——模拟请求不改配置），弹框 960 档、配置 + 结果两段。**先选请求方式**（模拟 / 真实）
   再选策略：真实请求只能选该规则已绑定的启用策略，模拟请求可选任意启用策略（未绑定的排在后面并标「未绑定」）；
   规则必选，策略不选=该规则绑定的全部。**参与策略按阶段分组**（阶段 0 信任名单 / 阶段 1 / 阶段 2 CC 防护 /
   阶段 3 内容防护 / 混合，组内保持执行序），选项与已选摘要都用状态标签展示策略大概包含什么（模式、WAF /
   IP 访问控制 / 地域 / CC 防护 / 自定义规则条数），不展开完整配置。字段名统一「请求 IP」（不叫来源 IP）；
   真实请求的请求 IP 必填且拒绝回环 / 本机地址（防误封），字段说明写明拦截计入自动封禁、受信代理不覆盖时该地址
   不生效。示例请求只有手填一种输入——**不接受 curl 命令输入**；curl 只作为真实请求结果的输出供用户复制到自己
   机器上执行。请求头名称=可搜索下拉（内置常见请求头，允许自定义），「添加请求头」按钮与输入框左对齐；请求体用
   CodeEditor（json，240 档）。**模拟请求不编译规则引擎**（2026-12-09 用户裁定）：按策略配置直接
   判定——信任名单、IP 访问控制 / 黑名单、地域、自定义规则与异常分阈值；内置规则集（CRS）、
   CC 防护 / 人机验证、响应检查模拟不了，结果区按阶段点名提示改用真实请求。结果按
   「策略 → 命中行（阶段 / 规则 / 条件）」归属。说明块：配置分区一条、请求 IP 字段一条。规则弹框不再提供测试入口。
   守卫：`tests/securityTest.spec.ts`（P1–P4）。

### 27.37.2 落地

- 免费证书：CA 提供商 / DNS 提供商表新增「更新时间」（176）「更新者」（140）；签发任务表
  颁发者 84 → 184、重试次数 80 → 96、冷却时间 90 → 120（单源 `utils/certJobColumns.ts`）。
- 规则集：规则库表「上次更新 / 下次更新」150 → is-time 176；CRS 规则 / IP 名单 / 自定义规则表
  「更新时间」is-time 176；自定义规则表列宽按内容重分（描述 160、条件关系 104、条件 220、
  引用策略 96、更新者 140），实测无水平滚动。
- 后端：`ca_providers` / `certificate_configs` 增加 `updated_by`（补列登记），CA 提供商更新、DNS
  配置创建 / 更新写入会话用户；列表解析更新者显示名；备份归属核对表登记两表。契约测试
  `TestCAProviderAndDNSConfigRecordUpdater`（R-1：无实现时编译失败）。
- 策略向导：信任步骤三句改直白文案（信任 IP：「名单内的 IP 直接放行，不经过 IP 访问控制、
  CC 防护和 WAF 检测」；保留检测记录关 / 开两态各一句），去掉类型前缀、「直通=零安全事件」术语、
  混合策略降级句与「内联与引用列表合并生效」（后者由引用名单字段说明承担）；拦截页步骤的
  「已关联 N 条规则：…」归属汇总整体撤销（只在关联规则步骤呈现），保留两类本步骤配置提醒
  （所选页面已失效；当前配置不会产生该阶段拦截），死键六个删除（`bp.pageActive / noPageFallback /
  stage2NoPage / listUnavailable / tcpFacet / fallbackFacet`）。
- 验收基线：1920×1080；免费证书三表、规则集四表、策略向导信任 / 拦截页步骤实拍。

### 27.37.3 第二批（2026-11-30 用户裁定）：时间列全站固定宽 + KPI 指标名弱化 + 开关小一号

> 来源：用户截图——API 接入顶部统计卡「数字和描述一样大，喧宾夺主」（与通知中心不一致）；
> 拦截页面表「更新时间列内容和列宽不匹配，占用宝贵宽度，多余的给描述列更合理，这应该是设计
> 原则」；任务监控页「时间占了很多列宽，任务名显示不全」；「页面中所有的卡片、弹框中开关组件
> 应该再小一号，目前尺寸不太协调」。

1. **时间列固定宽是全站原则**（不只规则集）：每张表的时间列只占内容宽，剩余宽度只归
   名称 / 描述 / URL 列（唯一弹性列）。落地：API 接入 / 用户 / 审计日志 / 投递日志 / 通知规则 /
   安全事件 / 安全概览 / 策略 / 拦截页 / 签发任务 / 任务监控 共 23 列 `min-width` → `width`；
   签发任务表两个时间列退出弹性列集合（`certJobsTableLayout` FIXED_COLUMNS）。
2. **KPI 指标名 12/400 灰字**：StatCard `.sc-label` 从 13/500 `--text-secondary` 降为
   12/400 `--text-muted`。汉字占满字高，13px 深色指标名与 20px 数字视觉同大；通知中心概览的
   手写统计卡（12px 灰字）才是用户认可的层级，故把它并入 StatCard 单源（`statCard.spec`
   DS-SC-2 消费面 +1），两页同一实现。数值仍 20/600——数字只占字高约 70%，再小会与指标名持平。
3. **开关高 16**：`main.css` 全局 `el-switch` 高 20 → 16、轨道 32×16、旋钮 12、选中态旋钮
   `left: calc(100% - 13px)`（与 EP small 同比例，轨道略宽）；调用方仍禁 `size`，全站只此一档。
   行内开关 `.row-actions .el-switch` 同步 16。20 与 28 高控件 / 22 标签同列时显得笨重，16 与
   22 标签、52 行高的比例协调。守卫 `dsWidgets.spec` DS-WD-3（钉高 / 轨道 / 旋钮三值，旧 20
   判红）+ `tableRowActions.spec`。
4. **提供商列不直出代码**（免费证书 CA / DNS 两表）：枚举型代码列（`zerossl` / `dnspod`）显示为
   带框标签 + 品牌显示名（`StatusTag tone="primary"`；CA 品牌名单源 `utils/caProviderOptions.ts`
   `caProviderBrand`，DNS 取能力接口 `name`），宽度按标签内容固定 136，不参与弹性分配；
   同类数据列名统一——CA 表「类型」与 DNS 表「提供商」都是提供商，统一叫「提供商」
   （`ca.colProvider`）；名称列 180 定宽，剩余宽度给 Directory URL（唯一弹性列，1920 下不再省略）。
   品牌图标（logo）不落地：仓库无商标素材、需逐家授权，标签 + 正规拼写已解决「全小写不专业」。
5. **通用原则**：表格里的一切枚举 / 代码列都按「带框标签 + 人类可读名」呈现，禁止把存储代码
   （全小写英文标识）直接当单元格文本。
- 验收基线：1920×1080；API 接入统计卡 / 通知中心概览卡、拦截页表、任务监控表、弹框内开关实拍。


## 27.38 工具行系统（DS-TL，6 条｜2026-12-01 用户裁定：系统性描述，不做局部样式）

> 来源：实时挑战弹框工具行「更新于 / 自动刷新 / 立即重试」被 `space-between` 顶到正中（用户：
> 「不应该居中，很难看」）；同类形态在 4 个日志弹框（复制/暂停悬在中段）。裁定：所有工具行维持
> 正文位置、统一两槽；规范写成**跨组件的系统规则**，像素值与类名只是实例。

### 27.38.1 条款

- **DS-TL-1 位置唯一**：工具行只允许三种位置——① 区块/卡片标题动作区（`.table-toolbar`）；
  ② 弹框正文首行（`.log-toolbar` / `.challenge-live-toolbar` / `.conn-toolbar`）；③ 日志 footer
  （DS-LG-9 唯一例外）。头部槽不放控件（DS-DESC DD-1）；同一弹框不得两处都有。
- **DS-TL-2 两槽结构**：`display:flex; justify-content:flex-end; gap:8; flex-wrap:wrap`，**首子元素
  `margin-right:auto` 为左槽**，其余子元素为右簇。禁用 `space-between` 承载 ≥3 个子元素（中间控件
  会被顶到正中）。
- **DS-TL-3 槽内内容分类**：左槽 = **上下文**（状态计数、自动刷新开关、存储/范围说明）；右簇 =
  **动作**（刷新 / 重试 / 复制 / 暂停）与**视图切换**（页签 / 分段控件），从左到右按「低频动作 →
  高频动作 → 视图切换」排列，视图切换贴右缘。
- **DS-TL-4 分组与分隔**：右簇内不同语义组之间 1px×14 竖分隔线（`aria-hidden="true"`，色
  `--el-border-color`），同组内只靠 gap 8；左槽与右簇之间不加线（由空白区分）。
- **DS-TL-5 换行与溢出**：视口不足时右簇整体换行且仍靠右；左槽不折行不截断；任何控件不得被
  fixed 列或页签盖住。
- **DS-TL-6 单源**：两槽规则只在 `main.css` 声明（`.log-toolbar` 全局；弹框专属工具行在组件内按
  同一形态声明），禁止内联 `margin-right:auto`。

### 27.38.2 实例与守卫

| 实例 | 左槽 | 右簇 | 位置 |
|---|---|---|---|
| 实时挑战监控弹框 `.challenge-live-toolbar` | 等待中计数 | 更新于 · 自动刷新 · 立即重试 │ 进行中/最近结果 | 弹框正文首行 |
| 日志弹框 `.log-toolbar`（Caddy / 应用 / 规则配置） | 自动刷新开关 | 复制 · 暂停 │ 刷新 | 弹框正文首行 |
| 任务监控日志 `.log-toolbar` | 存储条 | 复制 · 暂停 | 弹框正文首行 |
| 连接监控弹框 `.conn-toolbar` | 域名 chip | 自动刷新 · 刷新 · 更新于 | 弹框正文首行（早已同形） |
| 卡片动作区 `.table-toolbar` | 搜索框 | 动作按钮（右对齐） | 区块标题行 |

守卫：`tests/dialogToolbarTwoSlot.spec.ts`（两槽 CSS 形态、分隔线位置、禁内联；含变异自检）、
`tests/dsPatterns.spec.ts`（`.table-toolbar` 右对齐、类名单源）。

## 27.39 验收视口与实拍口径（DS-VW，3 条｜2026-12-01 用户裁定）

> 来源：仪表盘列宽批验收在 1568 视口截图，用户指出「测试的分辨率应该是 1920×1080，截图比例不对」。
> 设计分辨率唯一基线 = 1920×1080（§27.35），验收与截图必须同口径。

- **DS-VW-1 验收视口唯一基线 1920×1080**：所有几何测量（列宽 / 折行 / 省略 / 遮挡）、实拍截图与
  「已部署」核验都在 1920×1080 视口进行；截图比例 16:9。
- **DS-VW-2 回归视口只做零横滚与收列**：1568 / 1280 仅用于 TB-21 零横滚、TB-26 中档判据、FT-12 筛选行单行、
  收列等已登记回归项（`check:layout`），不得替代 1920 的验收截图，也不以其他视口的截图作验收证据。
- **DS-VW-3 中英双态**：列宽按语言分档后，中文态与英文态各在 1920 下截一次并通过 DS-TB-18（表头
  不裁切、不压邻列）；无法切换语言时须在报告中声明该语言未实拍。

## 27.40 字段内分组组名即字段名 + 弹框内表格列宽不折行 + 当前封禁归属地 + 键值详情长值折行（2026-12-04 用户裁定）

> 来源：用户实测自动封禁配置弹框与「封禁与累犯」弹框（1920×1080）——统计口径的
> 「确认攻击 / 可疑行为」两个加粗组名堆在控件列里，和任何一列标签都不在一条线上；累犯前科表
> 「上次封禁 / 最近事件」时间折行。用户的裁定：**「封禁配置的确认攻击和可疑行为是不是应该和
> 左侧标题对齐？这应该是设计规范吧？」「当前状态列还有充足空白，你应该根据列的内容优化列宽，
> 避免折行，避免折行也应该是规范（1920*1080），除非真的放不下才需要有其他方式处理」**；
> 状态列收窄方式经呈报后裁定为**保留内联剩余时长**（列宽 176）。
>
> 二次追加（同日）：用户看改后弹框——跨列共享的口径说明「描述的是哪个配置项？感觉间距，位置，对齐
> 不太合理？需要裁定的按你建议处理」。裁定执行：口径说明按组拆成两条**字段级**说明，各归本字段。

### 27.40.1 条款

- **DS-IN-17 字段内分组：组名即字段名**。一个配置项下有多组带名选项（如统计口径的
  「确认攻击 / 可疑行为」）时，组名就是字段名：每组按全站唯一表单形态排布——`el-form-item`
  左标签 + 与选项同行（§27.34.1），并排还是上下由栅格决定；**禁止在控件列内堆叠组名**
  （手写 `div` 组名 + 其下选项组 = 「标签在上」的变体，DS-FORM-1 的 `label-position` 扫描
  量不到），也不再另设统领标签（「统计哪些行为」已删除）。每组选项的口径说明归本字段：字段级说明块
  （`FormNote block scope="field"`，左缘 = 控件列、控件下 4，DS-DESC-2）。**不跨列共享**——跨两列的说明
  左缘只能落在标签列（与下方各字段说明错缘），且离上一行远、离下一行近，用户实测「看不出描述哪个
  配置项」。拆句不得改语义：原合并句「挑战发放/失败来自人机验证（通过不计）」拆成两句、各带「（通过不计）」；
  总括句（「IP 控制/地域/威胁情报不参与」）放阅读顺序最后一条的末尾。
  守卫：`tests/dsFormShape.spec.ts` DS-FM-6（全站扫描「块级组名紧跟选项组」+ 自动封禁两组结构）、
  `tests/dsLayout12.spec.ts` DS-DG-5（口径说明归各自字段、不跨列）、`tests/panelUiWiring.spec.ts`
  （口径语义关键词：发放 / 失败均来自人机验证、通过不计）。
- **DS-TB-24 列宽按内容分配，1920×1080 下不折行——弹框内表格同标准**。§27.37.1 的表格标准
  不只管页面表格：弹框内的表同样 **列宽 = max(表头宽, 单元格最长内容宽) + 32**（中英取较长者），
  时间列 176 + `is-time`，定宽之和 + 内容列 `min-width` ≤ 表宽（零横滚）。**确实放不下才换
  其他方式**（已声明的省略 + 悬停、收列、无固定列横向滚动，DS-TB-20-3/4）——不得默认折行；
  短列也不得比内容预算宽出 8 以上（「当前状态」列曾 150，内容最宽 140 + 32）。
  实例（累犯前科表，1920 视口弹框 1200 → 表宽 1128；预算表守卫 `tests/recidivismTableLayout.spec.ts`，
  真实渲染几何判据 `check:layout`「TB-24 封禁与累犯弹框两表」：行高 > 53 即折行、body 区零横滚）：

  | 列 | 宽 | 依据（1920×1080 实测） |
  |---|---:|---|
  | IP 地址（min-width） | 220 | 唯一弹性列，吸剩余宽度（1920 下 228） |
  | 当前状态 | 176 | 限时态标签「封禁中 · 23 小时 59 分」140 + 32（用户裁定保留内联剩余时长） |
  | 24h命中 | 84 | 英文表头「24h hits」51.5 + 32 |
  | 累计封禁 | 100 | 英文表头「Total bans」65 + 32 |
  | 上次封禁 / 最近事件 | 176 | 完整时间戳实测 133–138 + 32，`is-time` |
  | 下次封禁 | 104 | 英文「30 minutes」71 + 32 |
  | 操作 | 84 | 英文表头「Actions」48 + 32 |

  时间列认列口径补登记（此前不在名单内、守卫漏检）：`recidivismColLastBan / recidivismColLastEvent /
  banCreatedAt / colLastAttack / colJoinedAt / colLastSeen / time`（备份表）。同批把 4 个 170 宽的漏网
  列改成标准 176 + `is-time`：安全总览 Top IP「最后攻击」、IP 名单弹框「加入时间」（局部 nowrap 类
  `ip-entry-created` 一并删除）、API 会话「最近活动」、备份表「备份时间」（170 − 32 = 138，恰在折行边缘）。
  集群节点表「最后上报时间」（`colLastSeen`，原登记为「最近心跳」待裁定）：2026-12-07 用户裁定「按建议处理」——改为标准时间列
  `class-name="is-time" width="176"`（视口 ≥1580 才出现的列集不变），登记态豁免 `DATE_COL_PENDING` 同步删除，
  守卫回到全量判定（§27.41）。
- **DS-TB-25 当前封禁列表的归属地**（同日追加：「日志表格中的 IP 快捷弹框都有归属地，是不是自动封禁
  中的 IP 快捷弹框以及列表也应该有归属地？（不影响性能的前提下）」）。机制 = 后端按需富化：名单详情
  接口 `GET /security/ip-lists/:id?with_location=1` 才逐条下发 `ip_location`（与累犯表 / 事件日志同源
  `enrichIPLocation`：进程内缓存 + xdb 查表；CIDR 条目取掩码前的地址查），只有封禁控制台传该开关——
  其他名单页载荷与开销不变。单元格与 IP 快捷弹框头部共用同一个 `location` 入参，两处同时显示。
  守卫：`internal/handlers/securityiplists_location_test.go`（默认不富化 / 开关富化 / CIDR 取掩码前地址）、
  `tests/autobanEntrySource.spec.ts`（请求带开关 + 单元格传 `row.ip_location`，跨栈钉）。
- **DS-DG-8 键值详情的长值不得撑破弹框**（同日追加：「请求详情 URI 如果过长，会导致弹框中表格变形，
  内容缺失」）。`el-descriptions` 的值单元格一律 `overflow-wrap: anywhere`（`main.css` 全局规则，覆盖
  全部 6 处 descriptions）：长 URI / 路径 / 令牌在单元格内任意处折行，表格保持容器宽。容器
  `overflow: hidden` 只是兜底，不得当作裁切手段——实测长 URI 把自动布局的表格撑到 2210px（容器 688），
  右列「方法 / 归属地 / 所属策略 / 评分」全部被裁。`break-word` 不算：它不计入最小内容宽，拦不住。
  守卫：`tests/dsLayout12.spec.ts` DS-DG-8。

### 27.40.2 落地

- `SecurityEvents.vue` 自动封禁配置：两组改左标签字段并排两列，口径说明拆成 `scopeHintConfirmed /
  scopeHintSuspicion` 两条字段级说明（原 `scopeHint` 删除，中英）；弹框底部「修改统计范围或时间窗后，
  已有计数会清零重新开始」并入「统计时间窗」字段说明（`dialogFormRhythm` R2；表单补 8 下外边距，保持
  末元素距正文底 ≥16）；删除 `.autoban-scope-group*` 四条组件内样式与 `events.scopeLabel` 词条（中英）。
- `RecidivismTable.vue`：列宽按上表重排（旧：状态 150 / 24h 90 / 累计 100 / 上次封禁 160 / 下次 110 /
  最近事件 160 / 操作 100）。
- 验收基线：1920×1080，中英双态（DS-VW-3）：自动封禁配置弹框、封禁与累犯弹框两个页签。
- `main.css`：`.el-descriptions__content { overflow-wrap: anywhere }`（DS-DG-8，全局）；请求详情弹框以
  559 字符无空格 URI 实测：表格宽 688 = 容器宽（修前 2210），右列值完整。

## 27.41 规则表列宽三档 + 零横滚按真实滚动容器量（2026-12-07 用户裁定「待裁定项按建议处理」）

### 27.41.1 背景（实测，基线 cd1e9a6a）

- 规则表只有宽 / 窄两档。窄档在 1280 视口**实际横向滚动**：中文 18px、英文 38px（列宽合计 972 / 992 > 容器
  954），fixed 操作列盖住「状态」开关列。`check:layout` 的 overflowX 一直量的是 `.el-table__body-wrapper`——
  它自身不滚动（scrollWidth 恒等于 clientWidth），真实滚动容器是其内的 `.el-scrollbar__wrap`，所以恒绿；
  `dsLayout12` 的预算常量也停在旧壳宽（容器 978 / 时间列 140，实际 954 / 144）。
- 窄档里英文「Updated by」表头裁成 3 行、「Upstream type」折 2 行；中文「负载策略」表头裁切；两种语言的
  操作列按钮都折成两行（行高 59）。英文态在 1600 视口（检查器默认窗口）因此判红：row-align（Edit dy=-15.5px）、
  TB 规则表（表头裁切）、TB-23（域名吸收剩余宽 58.3%——基准按 1562 一刀切取了宽档值）。
- 同一根因（壳变宽后预算未跟、检查器假绿）在其他表也存在：DS-TB-27 落地后 `check:layout` 在 1600 视口量出
  事件表横滚 23px、安全策略表 58px、自定义规则表 34px（均有 fixed 操作列）——不在本批范围，**待裁定**。

### 27.41.2 条款

- **DS-TB-26 规则表列宽三档，单源 `utils/rulesTableLayout.ts`**：
  1. **三档按视口与语言推导**（表容器 = 视口 − 326）：宽档 zh ≥1580 / en ≥1660；中档 zh ≥1480 / en ≥1600；
     更窄为紧凑档。档位写到表格根节点 `data-tier`，`check:layout` 据此取基准与判定。
  2. **每档「列宽合计 + 时间列」≤ 该档最小视口的容器宽**（DS-TB-21-4 的落实）；合计由单源算出，
     守卫 `tests/rulesTableLayout.spec.ts`，模板各列只绑 `colW.<列>`（不写列宽字面量与语言 / 档位三元）。
  3. **收列顺序：先收弹性列，再收定宽列**。中档 = 名称 / 域名收到最小宽，操作列、更新者列保持宽档宽——
     操作列单行、表头单行不裁（`check:layout` TB-26）。宽档像素表不变（方案 B）。
  4. **紧凑档是登记在案的取舍**：连中档都放不下时才把定宽列压到内容下限——按钮两行（行高 59）、英文长表头
     在空格处折成两行（「Updated by」「Upstream type」）、「Expiring」徽标裁切；仍须零横滚、所有列可见、
     表头不得裁切。
  5. 弹性列的最小宽之比 = 剩余宽度的分配比：域名:名称 ≥ 8:5（域名分到 ≥61.5%，留出 TB-23「≥60%」的余量）。

  预算表（单源即规范，改值只改单源；短列 = max(表头宽, 单元格最长内容宽) + 单元格内边距 12）：

  | 列 | 宽 zh | 宽 en | 中 zh | 中 en | 紧凑 zh | 紧凑 en |
  |---|---:|---:|---:|---:|---:|---:|
  | 规则名称（min-width） | 96 | 96 | 88 | 84 | 64 | 56 |
  | 域名（min-width） | 220 | 140 | 144 | 136 | 128 | 96 |
  | 协议 | 84 | 84 | 76 | 76 | 76 | 70 |
  | 负载策略 | 84 | 100 | 84 | 92 | 68 | 60 |
  | 端口 | 52 | 52 | 44 | 44 | 44 | 44 |
  | 上游类型 | 76 | 116 | 76 | 108 | 68 | 76 |
  | TLS | 76 | 88 | 76 | 80 | 76 | 64 |
  | 健康 | 76 | 96 | 76 | 96 | 54 | 88 |
  | 更新者 | 68 | 92 | 68 | 92 | 58 | 72 |
  | 状态 | 72 | 72 | 56 | 56 | 44 | 54 |
  | 操作 | 200 | 252 | 200 | 252 | 120 | 120 |
  | 更新时间（内容自适应，实测 144） | 144 | 144 | 144 | 144 | 144 | 144 |
  | **合计** | **1248** | **1332** | **1132** | **1260** | **944** | **944** |
  | 该档最小视口的容器宽 | 1254 | 1334 | 1154 | 1274 | 954 | 954 |

  内容依据（1920 实测自然宽）：表头 13px/600——「负载策略」52、Updated by 73、Upstream type 94；
  徽标——「即将过期」66、Expiring 64、Unhealthy 75、HTTPS 57；操作列单行 zh 182 / en 209。
  紧凑档英文「Expiring」（64 + 12）放不进 64，是第 4 条登记的取舍之一。

- **DS-TB-27 零横滚按真实滚动容器量**：几何检查器的表体横滚一律量
  `.el-table__body-wrapper .el-scrollbar__wrap`（`scrollWidth > clientWidth + 1`），不得量外层 `body-wrapper`。
  TB-23 的「域名吸收剩余宽」在剩余宽 <24px 时不判（紧凑档只剩几像素，取整误差主导比例）。

- **DS-TB-28 任务监控按场景分组 = 分类页签导航**（2026-12-22 用户裁定「任务聚合全部采纳，任务监控页按场景分组
  展示」；2026-12-23 用户指出分组行样式简陋、表格右缘漏出开关 / 按钮，裁定优化）。
  任务表上方是分类页签：`全部` + 各分类，按 `categoryOrder` 单源排序（安全防护 → 证书 → 备份 → 云服务 → 集群 →
  系统 → 通知），未登记分类排在最后；每个页签带计数（该分类在当前类型 / 关键词筛选后的行数，`全部` = 合计），
  筛空的分类页签仍在（计数 0——否则选中的页签会在筛选时凭空消失）；选中页签即只看该分类，分类列保留
  （`全部` 视图下仍需一眼看出归属）。
  **表格 `data` 只含任务行，禁止把分组行 / 标题行塞进表格 `data`**：`span-method` 只能让已有行跨列，被跨列行
  其余列的单元格照样渲染——宽度为 0，但里面的开关、标签、「日志」「详情」按钮会溢出到表格右缘（页面被撑出
  横向滚动条；点中即对一条没有 `id` / `name` 的行执行打开详情 / 日志 → 黑遮罩 + TypeError）。页签只做导航，
  不渲染空的内容区（`.el-tabs__content` 不占高度），页签栏下边距取 `--sp-16`。
  英文界面页签 = 分类英文名 + 数量。守卫：`tests/taskMonitorGrouping.spec.ts`。

- **DS-TB-29 强制安全任务的调度列渲染禁用的开关，不新增状态标签**（2026-12-23 立；2026-12-24 用户裁定修订：
  「任务状态标准没有『必须运行』这个状态，允许系统禁用调度按钮和功能以实现必须运行状态」）。后端对强制
  任务（`mandatory_safety`，当前只有运行态巡检）的关闭请求恒 409。调度列对这类行渲染**保持开启态的禁用
  `el-switch`** + 说明；**不得**渲染 `StatusTag`「必须运行」之类标签，也不得为它新增状态词——任务的状态词表
  仍是执行三态，「强制」只是调度开关不可操作。说明文案只说明调度不可关闭，不点名具体业务。守卫：
  `tests/taskMonitorGrouping.spec.ts`。

- **DS-TB-30 标签列宽按语言取值**（2026-12-24）。任务监控的分类 / 类型 / 调度三列按中文设计宽 92；英文标签
  更宽（1920 实测 `Cloud services` 102px、`Scheduled` 78px、`Always on` 75px），定宽会把标签顶到相邻列的标签上。
  改用与操作日志表相同的口径：`:width="isEn ? <加宽> : <设计宽>"`（分类 128 / 类型 104 / 调度 104）；成功/失败列
  的表头（en「Success/Failure ⓘ」）同理取 156 / 140。守卫：`tests/taskMonitorGrouping.spec.ts`。

同批落定（不新立条款）：英文阶梯标签与值用冒号分隔——`ladderOffense` = `Offense {n}:`（原 `Offense {n}`
与时长连读成「Offense 1 1 hour」；中文「第 {n} 次」后接时长不加标点）。

### 27.41.3 落地

- `utils/rulesTableLayout.ts`（新）：预算表 + `rulesTableTier` / `rulesTableColumnWidths` / `rulesTableTierTotal`。
- `Rules.vue`：11 列的 `:width` / `:min-width` 改绑 `colW.<列>`，`narrowTable` 删除，根节点 `:data-tier="tableTier"`。
- `tests/rulesTableLayout.spec.ts`（新，取代 `rulesTableEnWidthBudget.spec.ts`）；`dsLayout12.spec` DS-TB-20
  瘦身为结构约束；`dsTable.spec` 删除 `DATE_COL_PENDING`。
- `check-layout-standards.mjs`：`scroller()` 真实滚动容器（TB 规则表 / TB-21 / TB-24 / TB 全页面表格四处同源）；
  TB-23 基准取自单源；新增 TB-26。
- `ClusterMasterPanel.vue`：「最后上报时间」（`colLastSeen`）`is-time` + 176；`locales/en/security.ts`：`Offense {n}:`。
- 实测（dev server，中英 × 1920 / 1660 / 1600 / 1580 / 1568 / 1536 / 1480 / 1440 / 1280）：真实滚动容器溢出
  全为 0；中 / 宽档行高 52、操作列单行、表头单行不裁；紧凑档行高 59（按钮 3 + 2），全行无未声明的截断。
  `check:layout` 规则表四组（TB 规则表 / TB-21 / TB-23 / TB-26）中英均通过；`check:row-align` 8 页通过。
- 2026-12-23 修订（DS-TB-28 改页签、新增 DS-TB-29）：`TaskMonitor.vue` 分类页签取代分组行与分类下拉，表格 `data`
  只含任务行；`utils/taskGrouping.ts` 改为 `listTaskCategories`；新增「云服务」分类词条与「必须运行」标签词条。
- 2026-12-24 修订（新增 DS-TB-30）：`TaskMonitor.vue` 分类 / 类型 / 调度三列宽按语言取值（en 加宽），英文标签
  不再溢进相邻列；到期检查四合一后分类词条同步（`expiryCheck`）。

## 27.42 表格空态口径对齐落地（DS-TB-6 措辞修订｜2026-12-07 用户裁定「改规范措辞，不改实现」）

**背景**：DS-TB-6 首句「空态必须 `EmptyState`」出自 63b7aa53（2026-11-26），该提交的清零范围只有 `empty-text=""` 与裸 `<el-empty>`（§27.8 验收表），守卫 `dsTable.spec` DS-TB-5/6 也只管这两种形态加 `#empty` 槽。落地现状是三种合法空态并存：19 张表 `#empty` + `EmptyState`（图文）、7 张表非空 `:empty-text`（纯文本）、22 张表不定制（EP 默认纯文本）。措辞宽于落地与守卫；按措辞收紧会踩坑（改 `Keys.vue` 主表即红 `keysAccessOverview.spec`，只改 7 处又漏 22 张）。

**裁定（用户选项「改规范措辞」）**：DS-TB-6 改为与落地一致——禁裸 `<el-empty>` 与 `empty-text=""`；表格内允许非空 `:empty-text` 的纯文本空态；图文空态用 `EmptyState`；密钥页主表是有意保留的纯文本例外。不改实现，守卫范围不变。

## 27.43 表格无表头操作列对齐与最小宽（DS-TB-8 补强｜2026-12-14）

- **背景**：安全策略「排除规则」表与 IP 名单编辑弹框的条目表删除列均写 `label="" width="60"` 且未包 `.row-actions`——`.ds-table` 单元格水平内边距 `2×16px = 32px`，内容区仅剩 `28px`，中英文「删除 / Delete」均溢出显示 `删除 ...`；且裸小按钮高约 18–20px，与左侧 28px 行内输入框贴顶错位。
- **规则**：无表头单按钮操作列纳入 DS-TB-8 守卫（`tests/dsTable.spec.ts`）：一律包 `<div class="row-actions">`（28px flex 居中）、按钮 `size="small"`、列宽固定 `width >= 80`（删除列取 `84`，内容宽 `52px` 兼容英文 `Delete`）。

## 27.44 图表坐标轴扩展参数强类型与流量单位格式化（DS-CH-14｜2026-12-14）

- **背景**：仪表盘实时流量图与规则历史统计流量图在接入 `chartBase` 时将 `formatter` 误置于 `yExtra` 顶层（ECharts 忽略顶层 `yAxis.formatter`，仅消费 `yAxis.axisLabel.formatter`），导致纵轴退化为纯字节数字；同次迁移还将历史统计两图的 `interval` 误置于 `xAxisExtra` 顶层；同时历史流量图缺失 `tooltipFormatter` 致悬浮提示显示原始字节数。根本诱因是 `chartBase.ts` 的轴扩展参数使用宽松的 `Record<string, unknown>` 绕过了类型检查。
- **规则**：`chartBase.ts` 的数值轴/类目轴扩展参数必须绑定 ECharts 精确轴选项类型（禁止退回 `Record<string, unknown>`），编译期即拒绝非法顶层键；全站图表页 `yExtra`/`xExtra` 禁止顶层 `formatter`、`xAxisExtra` 禁止顶层 `interval`（守卫 `tests/dsChart.spec.ts` DS-CH-14）；流量/字节类图表的纵轴与 Tooltip 必须成对使用站内单源 `formatBytes`（速率图用 `${formatBytes(v)}/s`，累计增量图用 `formatBytes(v)`，缺口 `null` 显示 `-`）。

## 27.45 设置页归属收口、众包同意弹框、试点规则标记（2026-12-15）

> 来源：LazySoft v2 设计（授权状态卡增期限/更新服务，云端内容卡拆走、版本更新收口基础设置、
> 众包开关迁基础设置 › 安全防护、云备份卡进备份域）。三条新条款均带源码级守卫。

### 27.45.1 条款

- **DS-P-10 设置页归属：一个概念一个入口**。设置域内每个概念只有一个渲染入口：
  版本更新 = 基础设置 › 版本与升级卡（`AppUpgradePanel` 全设置域恰一次消费，检查入口见 DS-UP-3）；众包开关 =
  授权弹框 › 隐私与数据共享（§27.47 取代原“基础设置 › 安全防护”位置；
  `PUT /license/crowd-telemetry` 全设置域唯一写点仍在 BasicSettings 宿主）；商业规则包
  与情报库的版本/条数 = 安全 › 策略编辑器（情报库版本行挂在引用 IP 名单选择下方）；
  授权状态、激活、云服务与能力目录只归基础设置 › 授权卡（DS-P-11），不得在版本卡、
  系统维护卡或其它设置页重复渲染。
  守卫：`tests/settingsPages.spec.ts` DS-P-10（跨设置视图扫描升级卡片消费面与
  crowd 写点唯一性）+ `tests/licenseSettings.spec.ts`（版本/授权/维护分卡、能力预览与
  实际权益、云服务唯一入口及节点上限/云端地址禁展示）。
- **DS-DG-12 隐私同意弹框：要点 + 字段明细**（2026-12-20 用户裁定，取代原「正文列点固定六条」）。
  云服务隐私确认与威胁数据共享授权共用 `PrivacyConsentDialog`，按词条域渲染：正文是两列铺排的
  「要点」，每个要点只有小标题（13px / 600）与一两句摘要（13px / 1.7）；字段名与补充说明收进默认
  收起的「字段明细」（链接按钮展开，字段名用等宽标签）。`CloudConsentDialog` / `CrowdConsentDialog`
  只是薄壳，文案仅来自词条 `app.settings.cloudConsent.items.*` / `crowdConsent.items.*`（每项
  title / summary / fields / detail；区域稳定码经 `hasOwn` 词表、未登记原样回退）；实质内容不变时
  文本版本号不变。主按钮（同意并开启）在勾选「我已阅读并同意」前禁用——不勾选不能开启，组件内
  不发请求（confirm 事件交宿主）；view 模式（查看授权文本）不渲染勾选与主按钮；同意确认必带
  `consent_version`，400 `license.crowdConsentRequired` → 弹框重新打开重新确认。关闭走两选一确认框
  （仅关闭 / 关闭并请求删除已上报记录），删除请求按回带计数 toast。界面只用「威胁数据共享」一个
  名称，不出现「众包」。守卫：`tests/crowdConsentDialog.spec.ts`、`tests/cloudConsentDialog.spec.ts`。
- **DS-ST-9 试点规则标记**。商业规则包目录中 `status === 'canary'` 的规则（随包清单下发
  的稳定码，缺省 active）必须以 `StatusTag tone="warning"` 标记「试点 · 仅记录」
  （排除规则下拉选项内联标签，popper 挂 body 的视觉走非 scoped 块 `.rule-pack-rule-option`），
  包级 meta 行同时给试点计数「试点规则 {count} 条（仅记录）」；包 meta 行三参数齐备
  （版本 / 条数 / 更新日期）。情报库版本行（`app.security.policies.common.cloudFeedLine`）
  恰挂在信任名单与 IP 访问控制两处引用名单选择下方，数据源 `GET /license` 的 `ip_feed`。
  守卫：`tests/canaryRuleTag.spec.ts`（zh/en 词条同批、参数化文案与两处版本行计数）。

### 27.45.2 词条与跨栈对表

- 众包/云备份面板审计沿用既有惯例：后端按**原文动作/资源**入库（`更新/授权`、
  `更新/云备份`、`查看/云备份`、`还原/云备份`、`标记/安全事件`），前端词表只补
  新词（`查看`/`标记` 动作与 `云备份` 资源，`tests/auditVocabularyPairs.spec.ts`
  全仓扫描钉住；色调 `查看`/`标记` 显式登记为 warning，`utils/auditActionTone.ts`）。
- 云备份「从云端恢复」的预览与本地备份还原同形（`POST /config/import/validate` 的
  `importValidateResponse`）：版本标签按 `type`、分类计数走 `importSummaryLabel`
  单源、`warnings` 原样列表；无自拟版本兼容字段（`error_node` 结构化节点优先按语言渲染）。
- 任务词条：`task.cloudBackup`（云备份 / Cloud backup）与 `task.ruleStatsReport`
  （规则命中统计 / Rule hit statistics）在 `misc.ts` taskNames 与 `common.ts` taskDesc
  双语同批；后端 `taskDisplayKeys` 覆盖由 Go 守卫钉住。
- 授权状态卡期限类型按后端稳定字段判定（`term_type` 缺省 = annual；`update_service_expired`
  布尔门控内联提示，前端不算过期）。

## 27.46 授权 / 云备份归属与商业内容统一呈现（2026-12-16）

- **DS-P-11 版本与升级合并，授权与系统维护分卡，独立授权页退役**。版本号、版本更新说明与签名升级
  状态/预检合并到唯一 `AppUpgradePanel`，不得再渲染独立版本卡或第二处当前版本；运行模式、配置备份与重启归系统维护卡；独立 `LicenseCard` 是唯一授权入口，
  承载授权状态、在线激活、离线导入、完整专业能力目录、云服务开关与连接状态。独立分页、
  侧栏项、页键、路由分支与 `LicenseCloudSettings` 组件全部删除，不留重定向壳。
  社区版默认只显示精简升级/激活入口，能力目录在授权弹框内常显，统一标为专业版能力，
  不逐项画成禁用配置；专业版使用同一目录并按 `status.feature_catalog.enabled` 显示
  已启用/未包含，不得只列已授权项。不展示节点数量上限、云端地址或签名公钥；云端只展示
  稳定状态码对应的连接状态与最近心跳，社区版不渲染禁用的云服务控件。激活与离线导入动作
  位于独立 `.license-activation-actions`，同步、清除授权与更新入口位于卡片/行动作区，
  不得附着在状态标签或输入框内容区。云服务开关经 `PUT /license/cloud-opt-in {enabled}`
  持久化；所有写函数在函数体复查授权、加载与在途门，不能只靠按钮 disabled。
  守卫：`tests/licenseSettings.spec.ts`、`tests/settingsPages.spec.ts`。
- **DS-DG-13 专业版可选服务引导**。`ProOnboardingDialog` 是激活或集群同步后首次出现有效
  专业版时的统一双语引导；在线/离线激活后主动打开，同步出现专业版时按本地已关闭标记只提示
  一次。弹框提供明确的“暂不设置”与“保存选择”，关闭/暂不设置不写配置；云服务只有用户勾选并
  确认后才调用 cloud-opt-in。威胁数据共享只进入既有 `CrowdConsentDialog`，未勾选同意文本前不得发
  crowd PUT，引导自身绝不直接开启共享，也不把既有显式关闭改回开启。组件只维护选择与事件，
  请求归宿主。守卫：`tests/proOnboarding.spec.ts`。
- **DS-IM-9 备份与还原：本地与云端是同一弹框的两个页签**（2026-12-20 用户裁定，取代「配置备份行
  四个动作 + 独立云备份弹框」）。系统维护卡“配置备份”行动作区依次放导出、导入、备份与还原；
  「备份与还原」弹框 960 档，`el-tabs` 分「本地备份」「云备份」两页签，结构相同：备份计划表单 +
  历史区（标题行给出上次 / 下次备份，表格动作含下载与还原），还原都走 `RestoreFlowDialog`。
  页脚随页签切换：本地 = 立即备份（左）/ 取消 + 保存设置；云端 = 立即备份、恢复密钥（左）/
  关闭 + 保存设置，云端动作经 `CloudBackupPanel` 暴露的方法调用。云端页签首次显示才挂载并读取
  （进页不预拉云备份）；云备份历史可下载为与本地备份同格式的文件
  （`POST /settings/cloud-backup/download`，本节点解密；其他节点上传的需恢复密钥）。保存、
  立即备份、恢复密钥、下载、预览与恢复均在函数体复查专业版、主节点、加载与在途门。
  守卫：`tests/backupUi.spec.ts`。
- **DS-LIB-1 社区库与商业内容同表、策略编辑单入口**。SecurityRules 既有 CRS / IP 地理 /
  威胁情报 / 爬虫库保持原更新与排程交互；商业内容进入同一已安装库表，展示名称、安装版本、
  分类条数、授权状态与同步时间。SecurityPolicies 保留唯一规则包选择与排除写点；商业行的聚合
  形态、更新动作与内容动作由 §27.50 DS-LIB-4 取代。守卫：`tests/commercialLibraries.spec.ts`。

## 27.47 授权云弹框、托管防护编排与全局情报口径（2026-12-17）

- **DS-P-12 版本与授权入口**：版本与升级只有一个合并卡；`LicenseCard`
  在卡片内只给授权摘要与“授权与云端”入口，摘要、在线激活、离线导入、云服务、
  隐私数据共享与能力目录全部进入同一个 `el-dialog`，不得在卡片里再展开第二套内联
  编辑器。弹框采用“左侧授权操作 / 右侧能力目录”双栏，目录常显并按节点安全与云端服务分组；
  不得提供收起/展开目录按钮。`crowd_telemetry` 是隐私设置，不作为能力卖点进入目录；
  每项能力必须同时展示名称、用户收益与真实授权状态。社区版按后端 `feature_catalog.enabled=false`
  显示专业版能力，不伪造可写控件。守卫：`tests/licenseSettings.spec.ts`。
- **DS-LIC-1 能力目录只认真实门**：目录顺序、八项 key、enabled 与 node/cloud scope
  一律来自 `GET /license.status.feature_catalog`；前端不得再用本地特性清单或
  `status.features` 推导第二份目录。`security_audit` 的显示语义是云端安全检查，
  scope=cloud；`cloud_backup` 是 `cloud_mgmt` 下的包含能力，不是第九个授权 key。
  守卫：`tests/defensePresentation.spec.ts` + Go `TestFeatureCatalog_usesRuntimeGatesAndCloudScopes`。
- **DS-PRIV-1 数据共享而非收益宣传**：威胁数据共享在云服务弹框的“隐私与数据共享”区呈现，
  明示外发数据、接收方和撤回；开启仍必须过既有 consent 版本门与 `crowd_telemetry`
  授权门，写点仍只有 BasicSettings 宿主，组件只发事件。守卫：同上及
  `tests/settingsPages.spec.ts`。
- **DS-MD-1 一个任务、逐类版本、逐类 last-known-good**：`rule-pack-update` 是
  规则包与 IP 情报的唯一 taskengine 周期任务，默认不因安装/激活而开启；手动同步与
  云端更新指令复用同一协调工作体。云服务弹框不展示 `managed_defense.policy_version`
  （2026-12-20 用户裁定：它只是本机对已安装内容算出的指纹，没有可读含义），只展示
  rule_packs / ip_feed 各自的稳定版本、错误码和 last-known-good；一类失败不得
  阻断另一类。规则库表与安全总览的 Lazy 威胁库版本取两类内容日期的最大值（形如
  2026.12.14，与威胁情报库同口径，`managedLibraryContentDate`）。保留 pack ID 与
  `GET /edge/rule-packs` 下载契约。守卫：`tests/defensePresentation.spec.ts`、
  `tests/managedLibraryVersion.spec.ts` + Go managed-defense 定向测试。
- **DS-LIB-2 统一“Managed Defense Service / 托管防护服务”命名**：所有面向用户的
  商业 umbrella 文案（能力、库行、任务、策略分区）使用这一对名称；具体包名、规则名、
  pack_id、source ID 和存储引用保持不变。现有规则组/单规则选择、仅检测、逐规则路径/
  来源排除仍在原策略编辑器，目录只显示元数据，绝不展示明文规则。守卫：
  `tests/commercialLibraries.spec.ts`、`tests/rulePackSection.spec.ts`。
- **DS-IPG-1 主节点 IP 情报全局生效**：托管 IP 情报无需策略引用即进入每条 HTTP
  规则的 IP 预检；名单文件继续走既有主从同步。阶段 0 直通/保留检测、当前规则信任与
  allow 全局豁免顺序保持不变，信任不得扩散到其它规则。策略编辑器的信任/ACL 名单
  说明与库行必须展示全局生效和从节点同步口径。守卫：Go
  `TestBuildIPPrecheckDirectives_globalManagedFeedAndPerRuleTrust` +
  `tests/defensePresentation.spec.ts`。

## 27.48 面板壳修订：双栏设置、授权云分框与统一排除编辑（2026-12-18）

- **DS-P-13 设置双栏与版本授权合并卡**。设置基础域是等宽双栏（`minmax(0, 1fr) minmax(0, 1fr)`；2026-12-20 用户裁定，取代 `5fr : 7fr`），禁止退回全宽单列；当前版本、版本（社区版/专业版）标签与升级状态共用 `AppUpgradePanel` 一张卡，两个标签相邻，禁止第三张孤立状态卡。授权卡作为合并卡的内嵌内容，不再嵌套 `SectionCard`。守卫：`tests/panelShellRevision.spec.ts`。
- **DS-P-14 设置双栏按列独立堆叠**。宽屏保留等宽双栏外壳（DS-P-13），左右各是一条独立纵向卡片列：左列依次为基础设置、版本与升级，右列依次为 Caddy 全局设置、系统维护；列内统一使用 `var(--page-gap)`，不得以 2×2 行区让左列较高卡片推迟右列后续卡片。≤1280 既有断点下两条列容器解除布局，以外壳显式区域恢复基础设置、Caddy 全局设置、版本与升级、系统维护的单列顺序，四卡及既有动作全部保留。守卫：`tests/settingsPages.spec.ts` + `tests/settingsViewGuards.spec.ts`。
- **DS-DG-14 授权与云服务分框**。本条取代 DS-P-12 的单弹框形态以及 DS-PRIV-1、DS-MD-1 的展示位置。合并卡只提供“授权管理”“云服务与共享”两个对应入口；授权弹框只含授权状态、激活/清除操作与常显能力目录，云服务连接、托管内容同步、隐私数据共享归独立云弹框。能力目录不得折叠，每项同时展示用户收益与真实授权状态；目录仍只认 DS-LIC-1 的后端真实门。守卫：`tests/panelShellRevision.spec.ts`。
- **DS-LIB-3 商业资源用户名**。`commercial_waf` 的统一样名是“Lazy 规则库 / Lazy rule library”，`commercial_ip` 是“Lazy 地址库 / Lazy address library”；稳定后端 key、pack_id、source ID 与存储引用不变。本条取代 DS-LIB-2 中这两类资源的 umbrella 展示名，不影响任务与同步机制；两者的单一父类与更新入口见 §27.50 DS-LIB-4。
- **DS-EX-1 CRS、托管与自定义规则共用排除编辑器**。三类规则的排除条目都使用同一 `RuleExclusionEditor` 交互：目标规则 + 全部 IP / 指定 IP / IP 名单 / 路径前缀；禁止托管规则另留“路径输入 + 来源 IP 输入”的第二套行形态。自定义规则目标与 CRS 共用既有 `crs_excluded_rules` 契约；不得新增调度或第二份策略写点。守卫：`tests/panelShellRevision.spec.ts`。
- **DS-IM-10 本地、服务器与云端共用还原流**。`LocalBackupRestoreDialog` 与 `CloudRestoreDialog` 复用 `RestoreFlowDialog/useBackupRestoreFlow` 的预览、分类、冲突/警告、最终确认与结构化结果；云端只增加恢复密钥/解密获取。BasicSettings 只负责打开组件与传递服务器备份，不再保留内联导入、云恢复或重复结果状态。本条取代 DS-IM-9 的“同弹框内联预览”形态，不增加第二套内联表单。守卫：`tests/backupUi.spec.ts`、`tests/cloudRestoreFlow.spec.ts`。
- **DS-DG-15 首次激活与独立隐私同意**。只有在线/离线激活应答明确报告首次 Community→Pro，且激活后的 `/license` 快照刷新成功并确认为专业版时，才提供可选后续配置；快照读取失败不得沿用激活前快照弹引导。GET /license 登录、刷新与集群同步不得触发引导，引导自身不得直接写服务开关。云服务与威胁数据共享分别经 `CloudConsentDialog`、`CrowdConsentDialog` 明确同意后开启，请求携带当前 locale 与对应 consent_version；不得自动启用。守卫：`tests/activationPrivacy.spec.ts`、`tests/cloudConsentDialog.spec.ts`、`tests/proOnboarding.spec.ts`。

## 27.49 响应安全头策略（DS-RH-1…10）

- **DS-RH-1 独立策略与唯一配置源**。响应安全头是独立 `response_headers` 策略类型，不是请求阶段 4，也不得回退推断为 stage3/mixed。创建向导固定为“基础信息 → 标准响应头 → 内容安全 → 关联规则 → 配置预览”五步，复用既有步骤条、表单、绑定与退出确认。规则向导、规则配置查看及规则 API 不再提供响应头编辑或运行时写入；不做旧配置自动迁移，也不保留双配置源。守卫：`tests/ruleWizardWiring.spec.ts`、响应策略专项 spec。
- **DS-RH-2 标准安全头只管理三个标准项**。启用开关只控制 MIME 嗅探、引用策略和框架保护；开启时的取值为 `nosniff`、`strict-origin-when-cross-origin`、`SAMEORIGIN`。“不管理”表示保留上游原值，不等于主动删除。HSTS 独立配置并明确 `max-age=0` 的移除语义及子域缓存风险。**选项一律是本地化的可读名称**（如“禁止嗅探 / 禁止嵌入 / 仅同源嵌入 / 跨源仅发源站 / 不发送”），不得以裸技术值（`nosniff`、`DENY`、`SAMEORIGIN`）作为选项文字；技术值只作副行保留供对照，保存的取值不变。每个非“不管理”的选项在控件下方带一句简短说明（随当前选项变化，一次只显示一条）。守卫：响应策略专项 spec。
- **DS-RH-3 单规则唯一绑定与 TLS 门**。每条 HTTP 规则最多绑定一条响应安全头策略，禁用策略同样占位；策略侧批量绑定冲突时列出既有策略并拒绝，规则侧单选可明确替换。TCP 不支持；HSTS 启用时只能绑定 TLS 规则，关闭 TLS 前必须先关闭 HSTS 或解绑。绑定计入每规则策略总数，但不参与请求阶段排序和性能告警。
- **DS-RH-4 最终响应覆盖**。同一策略作用于可归属到规则的最多上游、非 2xx、静态、重定向、Forward Auth/CC 挑战、默认及自定义拦截响应；正常链 deferred，错误链 immediate。响应安全头只设置响应头，不改变状态码、正文或拦截页选择；共享无归因错误页不得跨 host 注入。
- **DS-RH-5 CSP 引导与真实语义**。模式为不管理 / 仅报告 / 强制执行；首次启用默认仅报告，强制执行必须显式选择。模板、引导配置和高级文本共享同一份最终 `response_headers_csp_value` 预览；结构化引导配置只用于再次编辑，渲染只消费最终文本。未知指令不得被引导模式静默丢弃，不提供伪 nonce 能力。仅报告不得移除上游强制 CSP，强制执行不得移除上游 Report-Only；`frame-ancestors` 与 XFO 保持同一引导来源。**未管理时只显示管理模式一行**（开关 + 控件下方的说明块），配置方式、模板、来源与最终策略一概不渲染——关闭后不得残留配置行；管理模式说明必须是说明块，不得用依赖行内实测的行内说明（单选组插入后可用宽度骤减，行内说明不会重测，会与后续行重叠）。**开关不得与单选组 / 分段选择器同排**（2026-12-19 用户裁定）：管理模式行只放开关（+ 说明块），「仅报告 / 强制执行」作为独立的「执行方式」行，位于受管理模式控制的条件块首位——同排时单选组紧贴开关右缘、零间距（1920×1080 实测 `switch.right == radioGroup.left`）。**WebSocket 默认允许**（2026-12-19 用户裁定）：通用与静态模板的默认 `connect-src` 含 `wss:`，界面提供「禁用」勾选而不是「允许」勾选；API 模板不含 `connect-src`。守卫：CSP 专项 spec。
- **DS-RH-6 摘要与处理流程**。安全防护摘要在四个请求阶段之后增加独立“响应安全头 · 单选”分区；处理流程（2026-12-20 用户裁定，取代「响应来源 → 响应安全头 → 客户端」三个节点）的主时间线只画请求路径：接入 → 阶段 0 → 阶段 1 → 阶段 2 → 阶段 3 → 上游；末节点标题是「上游」，其面板说明响应来源（上游 / 静态返回 / 重定向等），并在末尾设「响应阶段」小节展示绑定的响应安全头策略（TCP 不显示该小节）。不设「客户端」节点，不得显示请求耗时、触发或拦截计数。信任直通文案只承诺跳过请求安全阶段。
- **DS-RH-7 测试与事件口径**。策略列表 24h 触发对 `response_headers` 显示“— / 不适用”，不得显示灰色 0。模拟测试显示“将设置 / 不管理”，不得显示请求策略的命中/未命中/通过；真实请求只返回六个受管响应头，不回显任意上游头，也不生成 WAF 事件。
- **DS-RH-8 默认策略与拦截页**。默认策略目录新增“基础响应安全头”（沿用“基础 CC 防护”的命名式）：基线三项、HSTS/CSP 不管理、策略启用但不自动绑定。普通创建不覆盖用户配置或禁用态，重置恢复推荐值。绑定预览明确 `SAMEORIGIN` 的跨域嵌入限制和 `nosniff` 对上游 MIME 错误的影响——两条提示各自只在策略实际管理对应值时显示（与 HSTS 提示同口径），全部不管理时不得照常提示。拦截页仍由产生拦截的请求策略选择，响应安全头仅处理最终响应头。
- **DS-RH-9 术语分离**。新类型显示名为“响应安全头 / Response security headers”，指设置最终响应头；现有“WAF 响应防护 / WAF response protection”指 CRS 响应体检测，两者不得混称。既有默认策略的显示名以库存母本为准（预置名=库存名），区分靠新类型名与描述，不靠给既有默认策略改名。中文配置标签 ≤6 汉字，所有选项和说明 zh/en 成对。
- **DS-RH-10 标准安全头只有一个启用开关**（2026-12-19 用户裁定：取代此前的“基线模式”三选一——配置项名称不合理）。标准安全头步骤顶部是一个“启用”开关，统管全部五项设置：新建策略默认关闭；关闭即清空五项并隐藏全部依赖配置（三项标准头、HSTS 不渲染，内容安全步骤只留一条说明）；打开即写入三项标准头且 HSTS/CSP 保持关闭，并显示各项。不得再出现“基线模式 / 推荐 / 自定义”的选择控件。开关说明落在开关下方，不得挤在开关右侧同一行。打开 HSTS 而有效期为 0 时填入一年建议值（开启状态下 `max-age=0` 的语义是清除浏览器 HSTS 缓存）。列表摘要仍按已保存取值推导：未启用 / 推荐基线 / 自定义只列实际开启的部分。守卫：`tests/responseHeadersPolicy.spec.ts`。

- **DS-RH-11 内容安全步骤的标签列不随配置方式变化**（2026-12-20 用户裁定）。`label-width="auto"` 的标签列取已挂载标签的最大宽度：引导配置整块在「高级文本」下、来源类字段在 API 模板下都保持挂载，只加 `.is-stealth`（绝对定位 + 不可见 + 不响应点击）脱离文档流，不卸载——卸载会让标签列在两种配置方式之间变宽变窄、表单缩进跳动。分区标题后不挂说明块：本步骤的作用范围说明放在「管理模式」开关下方的说明块里（未管理时只有模式说明一句）。守卫：`tests/responseSecurityCSP.spec.ts`。

## 27.50 Lazy 威胁库单类聚合与内容动作（2026-12-18）

- **DS-LIB-4 一个 Lazy 类目、一个任务、一个更新入口**。规则库表只增加一行“Lazy 威胁库 / Lazy threat library”，聚合 `commercial_waf` 与 `commercial_ip`，不得再按规则包或 IP 情报拆行；两个内容子项分别名为“Lazy 规则库 / Lazy rule library”和“Lazy 地址库 / Lazy address library”。主行及更新弹框分别显示 WAF 规则数与 IP 地址数，禁止把两类实体相加为单一“条目数”。二者只读并写回既有 `rule-pack-update` 任务：每个内容来源有独立自动更新开关，但只有一个更新详情动作、一个共享立即更新动作与一个日志区，不得新增第二任务或逐内容更新按钮。后端能力 key、pack ID、source ID 与任务 ID 不变。守卫：`tests/commercialLibraries.spec.ts`。
- **DS-LIB-5 单包状态与双内容摘要**。Lazy 更新弹框沿用威胁情报多源弹框形态，共享展示紧凑包版本、最近更新时间与任务状态；来源表按 Lazy 规则库、Lazy 一级地址、Lazy 二级地址分别展示短名称、数量/大小、版本、独立自动更新和真实状态，错误独立成行，不得放在状态标签下逐字换行。调度形态与其它规则库一致：来源表之后是共享的定时更新编辑器（星期 + 时间，`RuleLibScheduleEditor`），不得用「固定间隔」文字或独立的调度开关行代替；分区顺序、列宽、日志容器高度与威胁情报库弹框逐一相等（机器对比见 `tests/commercialLibraries.spec.ts`）。排程不可读时编辑器整体禁用，不得用默认值冒充库内排程。来源未获授权时状态为「已关闭」，其独立自动更新开关显示有效状态（关）且不可改，不得把保存的偏好显示成开。首次加载、首败、刷新失败、无内容和日志失败/空日志必须分流；没有成功 `/license` 快照时包版本显示未知，只有成功快照才能证明“未安装”。主表版本只显示短日期或短摘要，完整原始版本保留在更新详情和可访问的 title 中，不得撑破列宽。**五个库的更新详情是同一个组件**（2026-12-19 用户裁定：Lazy 威胁库更新详情的样式、间距、对齐须与其它规则库一致）：CRS / IP 地理库 / 威胁情报库 / 爬虫地址库 / Lazy 威胁库全部经 `RuleLibUpdateDialog` 渲染，分区序列、列宽（来源列弹性 + 110 / 130 / 110 / 110）、来源表与排程卡间距、日志区高度、占位（版本空 =「未更新」）与次行单行省略只有这一份；页面不得再自带更新弹框模板（`RuleLibScheduleEditor` 与日志分区只出现在该组件内），各库只把自己的来源状态归一成行形状（`types/ruleLibrary.ts`）。安全总览「防护运行状态」同步列出 Lazy 威胁库，状态键与规则集页同一套。守卫：同上及 `tests/panelUxState.spec.ts`、`tests/libUpdateDialogParity.spec.ts`、`tests/libUpdateDialogToolbar.spec.ts`。
- **DS-LIB-6 内容动作归属**。删除库表“策略使用与排除”和“使用与生效”两个旧入口；更新详情来源表不设“操作”列，不复制排除编辑器或地址配置控件。WAF 排除和地址引用都在各自安全策略中完成，更新弹框只负责更新与状态。守卫：`tests/commercialLibraries.spec.ts`。

## 27.51 Lazy 地址库按策略引用（2026-12-18）

- **DS-IPG-2 只经策略引用和关联规则生效**。Lazy 地址库复用既有“内置威胁名单 → 引用名单”机制，将 `lazysoft-cloud-tier1` / `lazysoft-cloud-tier2` 写入当前策略 `ip_acl_list_refs`，仅允许 deny 模式。**引用名单分组按语义三分**（2026-12-19 用户裁定）：「内置威胁名单」只放威胁类系统名单（恶意 IP 源 + Lazy 地址库两级）；搜索引擎爬虫名单（Google / OpenAI / Bing / 360，`category` = 搜索引擎爬虫）不是威胁，不得混入该分组，自成「搜索引擎爬虫」一组，顺序为 内置威胁名单 → 搜索引擎爬虫 → 自定义名单。爬虫名单仍是系统名单：同样只在黑名单模式可引用，模式切走时与威胁名单引用一并剥离。实际生效范围严格等于该策略绑定的规则；未保存草稿、未关联规则或其他规则的流量不得被全局预检拦截。不得再提供 `lazy_ip_feed_enabled` 全局开关、全局配置 PUT 或全局 managed-feed 注入；两级名单内容、同步状态和热更新仍使用既有 built-in reference 渲染链。守卫：Lazy 地址引用与真实 Coraza 专项测试。
- **DS-IPG-3 只经「引用名单」选择**（2026-12-19 用户裁定，取代此前的“阶段 1 独立 Lazy 地址区”：Lazy 地址库相关配置不出现在安全策略里）。安全策略不设任何 Lazy 地址库专属配置区；两级名单作为内置名单行直接出现在阶段 1「引用名单」的内置分组：有专业授权且本地已有数据（最近一次同步成功）时可选，否则禁用并在选项文字后给出原因（未授权 / 未更新 / 状态未知）；已选引用在名单不可选时仍按名单行显示，不丢标签。选项文字为「Lazy 地址库（一级/二级）」，条数取最近一次同步的真实条数（名单列表接口下发），显示键为 `default_preset.lazyAddressTier1` / `default_preset.lazyAddressTier2`。`configure-ip-feed` 深链仍落到阶段 1 的 IP 访问控制步骤。守卫：`tests/lazyAddressReference.spec.ts`、`internal/handlers/ip_lists_lazy_address_test.go`。

## 27.52 CC 防护步骤：统计口径 / 触发条件两分区与分段控件收窄（DS-CC-3 / DS-CC-4，2026-12-19 用户裁定）

- **DS-CC-3 阈值区两分区**。原「异常阈值」单分区拆为「统计口径」与「触发条件」：
  - 统计口径 = 四项条件共用的参数，本身不是触发条件：统计窗口（秒；从原「次/秒 × 秒窗口」
    合成行移出，该合成行口径作废）、样本下限（4xx 比例与多 UA 的起判请求数）。
  - 触发条件 = 请求速率、4xx 比例、4xx 次数、多 UA 四项，任一命中即执行「触发后动作」；
    「或关系」说明块只属于本分区（每分区一条，dialogFormRhythm R2）。
  - 字段归属固定：共用参数不得混进触发条件，条件不得出现在统计口径（守卫断言）。
- **DS-CC-4 单选组与 WAF 检测模式同形**（2026-12-19 用户裁定；同日早先的「每段 160、不铺满」
  裁定被本条取代）。CC 步骤的防护模式 / 触发后动作 / 验证方式三组都用普通 `el-radio`，不用分段
  按钮（`el-radio-button`），不铺满、不设段宽；分区标题下的两组不套字段壳（`el-form-item`），由
  与阶段 3「WAF 检测模式」相同的 `.mode-choice-row` 行容器承载，左缘 = 分区标题左缘（DS-CC-1 不变），
  可访问名由 `aria-label` 承担；防护模式的说明是单选组下方的说明块（随所选选项变化，见 DS-CC-5），
  触发后动作的说明是该分区唯一的分区级说明块。
- **CC 步骤的行内几何**（2026-12-20 用户裁定，取代「单位放输入框 suffix」）。数值输入框不放单位
  后缀，单位直接写在字段说明的开头、不写「单位：」字样（「秒，按客户端 IP 分别计时」「次/秒，10 秒内
  累计超过 400 次」…，与其它数值项「秒，读请求超时」同形）；说明与控件只有一种关系（行内右 8，
  放不下才下置对齐控件左缘），请求速率的说明与其它触发条件同形、不固定成说明块，控件与说明之间
  不夹独立文本节点。触发后动作的
  子参数标签（验证方式 / 有效期 / 等待时间）不得宽于步骤内公共标签：`label-width="auto"` 的
  标签列随最长标签变化，子参数一出现整列输入框就会横移。
- **DS-CC-5 推荐配置**（2026-12-20 用户裁定）。智能触发下、统计口径之前有独立分区「推荐配置」：
  站点规模（个人站点 / 博客、普通业务站点、高流量 / 重前端、接口服务；取值被手动改过后显示并锁定
  为「自定义」）与节点数（默认取集群在线节点数，可改）。选档位即把统计窗口、样本下限、请求速率、
  4xx 比例、4xx 次数、多 UA 六项填成该档推荐值；集群各节点分别计数，个数 / 速率类按节点数均摊
  （向上取整，样本下限 ≥5、4xx 次数 ≥5、多 UA ≥2），比例类与窗口不变（`utils/ccRecommend.ts`）。
  节点数变化时，仍等于某档推荐值的取值整体跟随，手动改过的不动；已保存的取值在节点数就绪后只
  识别一次，不因识别被改写。新建策略首次进入智能触发且取值仍是表单初值时，按默认档位
  （普通业务站点）填入。防护模式的说明随所选选项变化（关闭 / 始终验证 / 智能触发各一句），作为
  说明块落在单选组下方；按来源 IP 放行的指引归豁免路径分区。触发后动作的动作含义、响应页面去向、
  反复命中的后果合成一段。守卫：`tests/ccStepLayout.spec.ts`、`tests/ccRecommend.spec.ts`。
- **说明写法（本步骤）**。规则说明每行一句、只说本行规则，带样本下限的说明用 `{min}` 实时回显；
  4xx 比例 / 4xx 次数填 0、多 UA 关闭时，
  说明切到“已关闭”并提示如何开启（两条说明为互斥分支）。文案直观简洁，不堆叠“不看…不受…影响”类排除句。
- **命名**。session_anomaly 前后端统一叫“多 UA”（表单字段、阶段摘要、事件原因、总览图例，与封禁
  备注 / 事件 rule_msg 的后端归因词同词；humanStatsReconciliation 跨栈对表）。
- 守卫：`tests/ccStepLayout.spec.ts`（DS-CC-3 分区与字段归属、DS-CC-4 同形单选、子参数标签宽、
  单位写进说明开头、已关闭分支、DS-CC-5 推荐配置分区、命名与后端同词，各带 R-1 判别自检）、
  `tests/dsCorrections12.spec.ts` COR-6（标题 → `.mode-choice-row` → 单选组、CC 步骤无分段按钮、
  字段行都有标签）、`tests/ccRateWording.spec.ts`（速率说明块给出单位与窗口内总次数、统计窗口
  独立字段）、`tests/ccRecommend.spec.ts`（均摊规则与档位识别）、
  `tests/humanStatsReconciliation.spec.ts`（图例词 = 后端归因词）。

## 27.53 设置弹框紧凑反馈与授权区节奏（2026-12-18）

- **DS-C-9 卡头动作间距**。`SectionCard` 卡头动作区统一 `var(--sp-8)` 横纵间距，并取消 Element Plus 相邻按钮默认左外边距；卡头的版本/授权动作与配置备份动作使用同一净间距，不得由调用方再补 margin。动作区在卡头靠右；窄卡放不下换到第二行时同样靠右（`margin-left: auto`），窄屏卡头纵向排列时回到左对齐。守卫：`tests/settingsDialogsRefinement.spec.ts`。
- **DS-DG-16 授权弹框三区与双能力子组**。授权弹框依次为授权状态、激活/更新、能力目录三个语义 `section`，状态区也有 `DialogSectionHeader`；节点安全与接入、云端管理与持续服务两个子组都使用同一 `DialogSectionHeader` 和 `.license-feature-group` 节奏，目录常显不得折叠。目录标题后不挂说明块（用途由弹框副标题承担）；子组上边距写在 `.license-feature-group` 自身，不得只写在相邻兄弟选择器上，否则首个子组会紧贴上方内容。能力描述必须与真实生效方式一致（Lazy 地址库按策略引用，不写全局预检）。页脚危险操作居左、关闭居右；只有关闭按钮时也必须右置。守卫：`tests/settingsDialogsRefinement.spec.ts`、`tests/licenseSettings.spec.ts`。
- **DS-FR-2 字段说明下方整宽**。云服务弹框是标准左标签表单（`el-form label-position="left" label-width="auto"`，DS-LIC-5）；威胁数据共享的说明是 `el-form-item` 内的 `FormNote block scope="field"`，与开关/查看授权动作所在首行分离并铺满控件列；不得把多段说明塞回首行 flex 容器。守卫：`tests/settingsDialogsRefinement.spec.ts`。
- **DS-NT-13 紧凑行内错误与顶部提示的分工**。云备份读取失败使用共享 `InlineErrorState`：本地化摘要 + 真实原因 + 重试，无大面积彩色告警块；重试复用原读取动作——它解释的是「某个卡片此刻读不到」，留在原地才看得懂。**云端同步（「立即同步」）失败同属用户主动触发的操作**（2026-12-19 用户裁定）：请求不静默，由全局拦截器按服务端消息在顶部提示，云管理区不渲染行内错误块，逐类内容状态由同步后的快照刷新呈现。授权弹框右栏不设总标题（「当前专业版权益」不需要，两个能力子组直接开始）；激活区常显「机器指纹」并提供复制（离线授权包据此绑定本机）。云端连接状态 `rejected`（节点授权有效但云端拒绝其凭据）显示「云端拒绝」并在字段下方说明处置办法，不得与「未授权」混用。**用户主动触发的操作失败走顶部动态提示框**（`toast.error`，2026-12-19 用户裁定）：升级预检与启动失败不得在页面卡片中报错（`InlineErrorState`），卡片不再为其渲染重试行；再次点击按钮即重试。**检查升级只由按钮触发、只读官网签名版本目录**（DS-UP-3；浏览器侧的目录读取 `versionCheck.ts` 与进页自动检查已删除）：节点自己取目录并验签，已是最新与检查失败都走顶部动态提示，不在卡片或弹框里报错。升级状态的首次读取失败仍属「读不到」而非「操作失败」，保留 `InlineErrorState`。加载中、离线、未授权、同步停用和空态不是错误；后台升级状态轮询失败保持安静并沿用最后成功状态。**卡头同级操作按钮不得用 primary**：「授权管理」「云服务」「检查升级」都是打开弹框/发起检查的同级动作，全部默认态。隐私确认与后续引导词条只由 `locales/{zh,en}/privacy.ts` 供稿，其它 locale 模块不得保留冲突副本。守卫：同上及 `tests/cloudConsentDialog.spec.ts`。

## 27.54 云服务统一前置门、关闭确认与升级状态行（DS-LIC-4 / DS-DG-17 / DS-C-10 / DS-BT-11 / DS-UP-1，2026-12-19 用户裁定）

- **DS-LIC-4 云服务是云端功能的统一前置门**。云服务开关（`cloud_opt_in`）不只管云端长连接：在线节点（持有云端凭据）关闭云服务后，Lazy 威胁库的同步与引用、云备份、威胁数据共享、规则命中统计上报一律停用且无法开启；界面入口置灰并说明原因（统一词条 `license.cloudServicesOffNote`），接口以稳定键 `license.cloudServicesOff` 拒绝。关闭时云备份、威胁数据共享、两类 Lazy 自动更新三个开关一并收拢（间隔、份数、同意记录与已安装内容保留），重新开启后逐项重开，不静默恢复。离线授权节点没有可用开关，不受此门约束（离线包内容照常生效）。受保护内容进出渲染面时配置立即重下发，失败由授权运行态对齐重试。**应用版本的检查与在线升级不属于这道门**（2026-12-21 用户裁定，见 DS-UP-3）。守卫：`tests/cloudServicesGate.spec.ts`；后端 `internal/services/cloud_services_gate_test.go`、`internal/handlers/cloud_services_gate_test.go`。
- **DS-DG-17 关闭云服务确认弹框**。关闭云服务必须先经 `CloudServiceOffDialog`：弹框副标题说明后果；正文每个受影响项是一行左标签表单（标签 = 功能名，控件列 = 当前状态标签 + 行内 `FormNote` 后果），只列本节点具备的能力；页脚「取消 / 确认关闭」（danger）；分区级说明块只有授权说明一条；弹框只发确认事件，开关的唯一写点在 `BasicSettings`。形态与开启时的隐私确认弹框同一族，不另造弹框样式，不自造说明类（DD-5）。守卫：`tests/cloudServicesGate.spec.ts`。
- **DS-C-10 云服务是系统维护项**。本条取代 DS-DG-14 中「合并卡提供授权管理与云服务两个入口」的入口位置：卡头只留「检查升级」「授权管理」；「系统维护」卡片新增「云服务」一行，第二列依次是开启状态（已开启 / 未开启 / 不可用）与「管理配置」按钮（2026-12-20 用户裁定：按钮紧跟状态、左对齐，与配置备份行的动作区同列；不在行尾右对齐），打开同一个云服务弹框。「重启服务」行同样把按钮放在第二列左对齐。维护卡片不引用授权词条域。守卫：`tests/panelShellRevision.spec.ts`。
- **DS-LIC-5 授权与云服务弹框用标准表单**（2026-12-20 用户裁定）。授权弹框左栏是一个 `el-form label-position="left" label-width="auto"`（授权状态、激活两段共用一列标签，缩进与其它弹框一致）；云服务弹框三段（云服务 / 托管防护服务 / 威胁数据共享）同样是一个标准表单；两处不再用固定 112px 标签列的自绘 `FormRow`。云服务弹框打开即重新读取连接状态，状态为「连接中」时每 5 秒读取一次直到出结果、关闭即停——弹框不得只渲染打开时的那份快照。守卫：`tests/licenseSettings.spec.ts`、`tests/cloudServicesGate.spec.ts`。
- **DS-LIC-7 隐私文本升版后的重新确认**（2026-12-21 用户裁定）。云服务隐私确认文本实质性变更时递增文本版本；确认记录落后的节点云服务按关闭处理（外发暂停；开关记录与云备份、共享等依赖项偏好保留），`GET /license` 以 `consent_text_version` / `consent_stale` 如实投影。系统维护卡「云服务」行显示「待重新确认」（警示色，不是「未开启」）；进入基础设置时自动弹出确认框，引言换成「隐私说明已更新」；确认后云服务自动恢复。开启请求与确认框携带的文本版本一律取自 `/license`，界面不得写死版本号。隐私明细的字段清单与真实心跳载荷逐项对齐（不漏列实际发送的身份字段，不列并不上报的字段）。守卫：`tests/cloudServicesGate.spec.ts`。
- **DS-BT-11 同一操作行的提示框包裹整行一致**。禁用按钮外包 `el-tooltip` 时会多一层带行盒富余高度的容器（约 1px）；同一操作行（class 含 `actions` 的容器、卡头 `#actions` 插槽）不得混排「包裹的按钮」与「未包裹的按钮」——整行都包或都不包；同一按钮的启用/禁用两态也用同一个包裹（禁用时才出现提示）。守卫：`tests/dsControls.spec.ts`。
- **DS-UP-1 升级状态行**。「版本与升级」卡片只有两行：当前版本 + 升级状态；升级状态仅在有事可说时出现（升级任务在途或已有结果），形如「状态标签 · 目标版本 x · 时间」，空闲时不占行；标签后的文字合成一段正文（正文 13px、常规字重，以「·」分隔），不得留未设字号的裸文本（2026-12-26 用户裁定：此前继承了浏览器默认 16px）。卡片不携带任何预置的版本结论——有无可升级的版本只来自用户点击「检查升级」（DS-UP-3），所以卡片不显示更新徽标、升级摘要里不出现「有新版本」。升级完成后进入稳态（2026-12-26 用户裁定）：记录显示完成、且运行版本已是目标版本（版本号相同或更新）时，标签改用「已是最新版本」、文字只留时间，不再停留于「升级完成 · 目标版本 x · 时间」；运行版本低于目标版本（升级没留住）时维持原样。守卫：`tests/appUpgradePanel.spec.ts`。

- **DS-UP-2 在线升级按运行形态分叉**（2026-12-20 用户裁定，2026-12-21 修订）。在线升级只在 compose 形态（有守护容器接手）下可用；单容器（`docker run`）形态只提示、不排队。后端在升级状态里返回语言无关的形态标识 `runtime_shape`（`compose` / `non-compose` / `unknown`，一经发布不得改）与 `auto_upgrade_allowed`，前端只按标识映射：`compose` 形态**不显示**手工更新器命令（守护容器会自动接手，状态行自然推进）；`non-compose` / `unknown` 形态在卡片里以 `FormNote block` 说明当前部署方式不支持自动升级（`unknown` 用「无法判定」措辞），**保留手工命令作为唯一路径**。检查升级本身在任何形态下都可点击（发现新版本与手工路径不依赖守护容器）：形态只决定弹框里给不给「升级到此版本」。三态文案 zh/en 成对（`app.settings.appUpgrade.shape.*`），不得把后端中文或 HTTP 状态当判断条件（I18N.md §0）。守卫：`tests/appUpgradePanel.spec.ts`。

- **DS-UP-3 检查升级统一由按钮触发，官网签名版本目录是唯一来源**（2026-12-21 用户裁定）。
  - 只有一个触发点：「版本与升级」卡头的「检查升级」按钮。进入页面不做任何自动检查，不显示自动产生的更新徽标，不弹出更新说明。
  - 点击后节点自己向官网版本目录取一次（`POST /system/app-upgrade/check`），列出比当前版本新的最新正式版与 beta（各有则各一条，正式版在前），**不区分节点当前所在通道**：beta 可以升到更新的正式版，正式版也可以升到更新的 beta；清单由节点用内置公钥验签，浏览器不传入任何镜像信息。
  - 结果在弹框（`UpgradeOptionsDialog`）里按正式版/测试版分页签展示：版本号、主题、更新说明。可在线升级的页签底部是「升级到此版本」（含签名摘要；弹框宽 800、按内容取宽、签名摘要单行；停机提示不放在发现弹框里，2026-12-26 用户裁定；预检项全部通过时不逐条列出；点击后先经警告确认——标题点名目标版本、正文为停机提示——确认后才交给宿主启动，2026-12-26 用户裁定）；不可在线升级的页签说明原因（清单未通过验签、当前部署方式不支持自动升级），「前往官网查看更新日志」始终是手工路径。
  - 已是最新、检查失败都不在卡片或弹框里报错：走顶部动态提示（稳定键从信封 `data.error_key` 读取；目录取不到是 `upgrade.catalogUnavailable`）。
  - 版本检查与在线升级不以云服务为前置（见 DS-LIC-4），也不看授权更新服务是否到期——到期限制只针对 Lazy 规则库的更新。不再有定时版本检查任务；`auto_update` 不在专业版能力目录里（它不门控任何用户可得的能力）。
  - 守卫：`tests/appUpgradePanel.spec.ts`、`tests/updateCheckUi.spec.ts`、`tests/cloudServicesGate.spec.ts`。

- **DS-UP-4 主节点可替从节点升级应用版本**（2026-12-21 用户裁定）。
  - 入口在集群管理的节点列表：操作列新增「升级版本」（已批准且在线的节点可见，只读态不显示；有行内操作在途时与同列其它操作一起禁用），操作列宽度按语言取内容预算（中文 300 / 英文 320）。新增「应用版本」列（`min-width` 210，位于配置版本与健康之间）显示从节点上报的应用版本；升级在途（排队 / 执行中）或未成功（失败 / 已回滚 / 已取消）时在版本旁给出状态标签（升级中 = warning、升级失败 / 已回滚 = danger、已取消 = info），悬停给出目标版本、阶段（或原因）与时间；空闲与已完成不占标签——版本号本身已说明结果。
  - 点击「升级版本」= 主节点替该节点检查一次（`POST /cluster/nodes/:id/app-upgrade/check`）：只按该节点上报的应用版本与运行形态筛选，主节点自己的版本不参与，不签发预检令牌。结果用**同一个** `UpgradeOptionsDialog` 展示（副标题点名节点：名称 · 访问地址），页签、更新说明、停机提示与「升级到此版本」的形态与节点自身升级完全一致（DS-UP-3）；不为从节点另造第二套弹框、检查或启动逻辑。「升级到此版本」只报通道与版本（`POST /cluster/nodes/:id/app-upgrade`），浏览器不传任何镜像信息；清单由主节点取自官网签名目录并随一次性服务控制票据交给从节点，从节点用内置公钥自行验签、经自己的守护容器升级。
  - 已是最新与检查 / 启动失败都走顶部动态提示（稳定键从信封 `data.error_key` 读取；从节点的拒绝按它的稳定键原样中继，HTTP 状态统一 502），不在节点列表或弹框里报错。该节点已有升级在途时弹框不给「升级到此版本」。启动成功后刷新节点列表；进度来自从节点的例行上报（15 秒轮询），主节点不另起轮询。
  - 守卫：`tests/clusterNodeUpgrade.spec.ts`。

## 27.55 授权弹框等宽、向导去分隔线、关闭云服务状态词与共享授权文案（2026-12-20 用户裁定）

- **DS-DG-18 授权弹框两栏等宽**。`license-dialog-layout` 的两栏为 `minmax(280px, 1fr) minmax(0, 1fr)`（取代 `0.85fr : 1.15fr`），与设置页双栏同口径（DS-P-13）；右栏能力目录的说明与状态标签之间不再留大段空白。守卫：`tests/licenseSettings.spec.ts`。
- **DS-DG-19 策略向导各步骤不画分区分隔线**。本条取代 DS-DG-8 在向导步骤内的适用与 §27.30 COR-7 的「区域之间分隔线」：CC 防护、标准响应头、阶段 1（访问控制 ↔ 区域控制）等所有步骤的分区之间不再放 `.dlg-region-divider` / `.settings-region-divider`，分区靠 `DialogSectionHeader` 与标题上间距（全局 `--form-section-title-gap`）分界；分隔线连上下间距每条约 49px，不再占用弹框高度。`.dlg-region-divider` 仍是弹框分区分隔线的单源，保留给授权弹框等非向导弹框；`.settings-region-divider` 已无消费方，定义删除。「豁免路径」作为「触发后动作」分区的最后一个字段。守卫：`tests/wizardNoDividers.spec.ts`、`tests/dsCorrections12.spec.ts` COR-7。
- **DS-DG-20 关闭云服务确认弹框：状态标签只放状态词**（补充 DS-DG-17）。标签 = 已连接 / 已安装 / 已开启 / 运行中 / 未开启 / 未连接 / 未安装；「将断开、将停止生效、将关闭、将停止」属于后果，写在该行的说明里（固定下置在状态标签之下，`hint-layout="below"`，各行形态一致）并以「关闭后将…」开头；此刻未在用的项说明「当前未开启 / 未连接 / 未安装，不受影响」（`cloudOff.idleEffects.*`），不对没开的功能说关闭后果。中英成对。守卫：`tests/cloudServicesGate.spec.ts`。
- **DS-DG-21 威胁数据共享授权文案口径**（补充 DS-DG-12）。正文六条依次为 你能得到什么 / 只报攻击来源 / 不出本机的内容 / 传输与接收方 / 生效范围 / 随时可关：收益放首位，写法直接、不堆术语、不出现「自愿」「众包」；每条事实以代码为准（上报字段只有来源地址 / 类别 / 规则编号 / 命中次数 / 观测时间；域名、URI、请求头体永不上报；一个来源至少被 3 个节点在 24 小时内都拦到才进入 Lazy 地址库；全程 HTTPS；只报开启之后的拦截；各节点独立确认；不开启不影响本地防护与 Lazy 地址库的使用）。条款事实（字段、接收方、保留、撤回）不变时文本版本号不变；区域码缺失或为空白时按「全球」展示，不得渲染成空括号。守卫：`tests/crowdConsentDialog.spec.ts`。
- **DS-IM-11 本地与云端页签共用同一份计划表单与历史表**（2026-12-20 用户裁定，补强 DS-IM-9 的「结构相同」）。「备份与还原」两个页签都只由两个共享组件拼成：`BackupPlanForm`（启用、频率 日/周/月、备份时间、保留份数（本地上限 30、云端上限 90，经 `keep-max` 由页签传入；说明同步为「1-<上限> 份」）、备份范围；云端只覆写开关行的说明、保留份数的说明与上限；开关行标签两个页签同词「启用」、不得覆写——`label-width="auto"` 的标签列随最长标签变化，覆写会让两个页签的控件列错位）与 `BackupHistoryTable`（列序：备份时间 / 版本号 / 状态 / 内容 / 大小 / 操作；动作同为下载 / 还原 / 删除，只发事件、请求归宿主）。页签不得再内联第二份计划表单或历史表；云端不再有「备份间隔」下拉与独立的份数档位，`PUT /settings/cloud-backup` 与 `PUT /settings/auto-backup` 是同一组字段与同一组校验稳定键，云端任务与自动备份走同一套到点调度（漏跑补跑）。云端历史经节点接口 `DELETE /settings/cloud-backup/:id` 删除（云端没有这份备份时 404，不落审计）。两个页签是同一张表、不为云端单独加列（2026-12-20 用户裁定：云备份任务只在主节点执行，节点列没有信息量；交互与本地一致）：列宽按语言取内容预算，静态合计两语言恒为 884（弹框内容区 886），表格不得横向滚动、操作列整列可见——备份时间 176、版本号 112（`v2.5.0-beta` 一类版本串不得折行）、状态 84、大小 88、操作 = 按钮总宽 + 4×8 间隙 + 2×16 单元格内边距（中文 154 / 英文 212），内容列 `min-width`（中文 270 / 英文 212）吸剩余宽度，悬停明细走列内自带的 `el-tooltip` 触发器（已声明的省略形态，不叠列级 `show-overflow-tooltip`）；短列加宽必须从内容列等额让出（DS-TB-21）。两个页签各绑定自己的设置，互不影响（独立计划）。云端「立即备份」不受计划开关约束（开关只管定时），在任务引擎里异步执行：触发后轮询到任务不在运行（状态接口恒下发 `running`）即落定并刷新历史——成功出新行，失败提示原因（「上次备份」同时带原因），没有执行则提示去任务监控，超时仍在跑则提示仍在进行；轮询只刷新运行态与历史，不回填表单。计划表单在保存中整体冻结：宿主把保存在
  途经 `:saving` 传入 `BackupPlanForm`，冻结全部控件（表单级 `:disabled` 覆盖开关/频率/日期/时间/保留份数；
  分类 chip 与全选/全不选按钮是原生 button / el-button，不随表单级 disabled 级联——逐个 `:disabled` 并在
  `toggleSection` 函数体复查在途门，不能只靠按钮 disabled）；保存的「已保存范围」以提交时快照回填，不得以
  响应后读到的当前值冒充已保存范围。守卫：`tests/backupUi.spec.ts` DS-IM-11、`tests/cloudBackupRun.spec.ts`、`tests/dsLayout12.spec.ts`（列宽预算合计）。

## 27.56 主开关置于表单之外 + 互斥分区的字段隐藏（2026-12-25 用户裁定）

> 来源：OIDC 登录限制改造。用户裁定「未启用 OIDC 就清空填写的表单和配置，只有启用才会保存配置」，
> 并选定交互：关闭开关即清空表单并禁用全部字段，打开后才能填写，保存 = 启用并保存。落地时暴露出两个
> 此前没有条款的通用问题：① 一个「总开关」如果放在它控制的表单**里面**，表单禁用时开关跟着禁用，用户
> 再也打不开；② 「允许全体」与「名单限制」互斥，此前写法是把名单字段禁用但可见，用户面对一排灰掉的
> 输入框不知道为什么不能填。用户的裁定：**主开关在表单之外；互斥的分区整块隐藏，不是禁用。**

- **DS-FORM-2 主开关置于表单之外**。一个控制「整个表单是否可编辑」的开关（启用 / 关闭某项集成、
  某类策略的总开关）必须放在 `el-form` **外面**；`el-form` 的 `:disabled` 写成 `formFrozen || !<开关>`。
  理由：`el-form` 的禁用会级联到内部所有控件——开关在里面就再也打不开（只能靠额外 `:disabled="false"`
  例外，多一处要维护的特例）。只控制**部分字段**的开关不受本条约束，仍按 DS-FORM-1 放在它所控制的
  分区首行。开关的说明走 `FormRow :hint`（§27.36.1）：开启时不出，关闭时一句说明后果
  （如「开启后填写以下配置；关闭开关将清空已填写的配置」）。
- **DS-FORM-3 互斥分区整块隐藏**。两个选项互斥（选 A 则 B 无意义）时，B 的字段整块不渲染
  （`<template v-if>` 包住，不产生多余 DOM），**不得**「禁用但可见」。理由：一排灰掉的输入框不解释
  原因，用户会以为页面坏了；隐藏后「打开 A → B 出现」的因果关系一眼可见。同一分区内的字段由
  `v-for` 按**一份字段常量**生成（字段清单、标签、说明、占位、后端键都从它派生），不得在模板里逐字段
  手写——手写清单与常量会漂移。约束：互斥关系必须在**保存侧**同样校验（后端 400 + 前端本地先拦），
  隐藏只是呈现，不是防线。
- **DS-FORM-4 关闭主开关的保存 = 清空，必须确认并写明后果**。当「未启用」的后端语义是「配置整份
  清空」时：① 关闭开关本身不发请求，表单立即清空并整体禁用；② 保存按钮文案不变（仍是「保存」），
  点击后弹确认，正文写明「已保存的配置将被清空」「本地账号 / 其它入口不受影响」；③ 停用是**局部**
  PUT，只带启用位，不带任何配置键（契约：缺省=不动、[]=清除——多带键等于顺手删半份）；④ 占位
  （saving）先于确认，与删除同形态（`runExclusive` 包住确认 + 请求）。**不得**再提供「暂停」类
  入口：它会静默删光配置，名字却在暗示配置保留。
- **DS-FORM-5 后端返回「稳定键 + 参数」的校验错误，前端不在本地复刻整句**。新增表单的后端校验
  （形态 / 长度 / 条数）按多语言架构裁定返回 `message_key` + `message_params`，英文译文只维护在
  `web/src/locales/apiMessages.en.json`。后端规范化函数返回**类型化错误**（kind + params），由调用处
  映射到键；不得在 Go 里 `strings.Replace` 改写中文整句来派生「拒绝的 …」这类变体（那是加工展示
  文案，且英文界面会漏中文）。前端本地校验与后端同口径（后端同样 400，但保存门常要先打一次外部探测）。
- **落地**：
  - OIDC 设置弹框（`OIDCSettings.vue`）：顶部 `FormRow` + `el-switch`（`form.enabled`，表单之外）；
    `el-form :disabled="formFrozen || !form.enabled"`。第 4 步由「访问白名单（两项）」改为「登录限制」：
    「允许全体」开关 + 关闭后出现的六个名单字段（允许邮箱 / 允许邮箱域 / 允许用户组 / 拒绝邮箱 /
    拒绝邮箱域 / 拒绝用户组），由 `v-for="field in restrictionFields"` 按 `OIDC_RESTRICTION_FIELDS`
    生成。底部「暂停使用」按钮撤销；停用走保存的 `!form.enabled` 分支。配置读取失败 / 关闭开关 /
    删除共用 `resetForm()` 一份清空清单。解析与校验单源 `utils/oidcLoginRestriction.ts`
    （`typeOidcLoginRestriction` → `buildOidcLoginRestriction`，字段 → 后端键映射 `OIDC_RESTRICTION_KEYS`
    受 `satisfies Record<…>` 穷尽性约束）。
  - **左缘对齐**（DS-FORM-2 的补充，1920×1080 实测）：主开关行在卡片之外，必须按步骤卡片的
    向内结构内缩到**卡片内字段**的左缘（边框 + 内边距 + 徽标 + 徽标与正文的间距），而不是与
    卡片外框对齐——实测不内缩时偏差 49px，开关行明显比它管辖的字段靠左。内缩量由卡片消费的
    **同一组尺寸变量**算出（`.oidc-body { --step-border / --step-pad / --step-badge /
    --step-gap / --step-inset }`），改徽标或内边距时开关行自动跟随；不得写死像素值。
    **变量只能挂在本模板的原生节点上**（如 `.oidc-body` 包裹层）：`el-dialog` 的根节点在
    `append-to-body` 传送后不带本组件的 scope 属性，scoped 样式里写 `.oidc-dialog { --x: … }`
    匹配不到任何节点，变量落空后所有消费它的卡片样式一起塌陷。
  - 标签 ≤ 6 汉字（§27.36.2）：允许全体 / 允许邮箱 / 允许邮箱域 / 允许用户组 / 拒绝邮箱 / 拒绝邮箱域 /
    拒绝用户组；启用开关标签「启用 OIDC 登录」中 OIDC 为产品名，不计入汉字。说明与占位各六条，
    中英对等；文案含字面 `@` 时按 vue-i18n 消息语法写成 `{'@'}`（裸写会让整条词条编译失败、界面渲染
    报错）。文本不用直角引号（§27.36.3）。
  - 回调页提示：`OIDC_BACKEND_MESSAGES` 补 `auth.oidcAccountPending`（账号已创建，需管理员启用并
    分配角色后方可登录）、`auth.oidcFirstLoginMasterOnly`（首次登录，请使用主节点，并联系管理员确认
    用户状态），中英各一条，与 `auth.oidcAccountDisabled` 同形态。
- **守卫**：`tests/oidcLoginRestrictionForm.spec.ts`（DS-FORM-2 / 3 / 4 / 5：开关在表单之外、整表单禁用、
  暂停入口不存在、载荷七键恒在、停用只带启用位、名单字段 v-for 单源、字段 ↔ 后端 json tag 跨栈钉、
  标签 ≤ 6 字）；`tests/formFreeze.spec.ts`（`el-form` 禁用表达式）；`tests/settingsConfirmationGuards.spec.ts`
  （停用分支占位先于确认、启用路径不复用停用确认）；`tests/viewsWiringGuards.spec.ts`（GET 失败经
  `resetForm` 清空、函数级只读 / 在途守卫）；`tests/viewStateContracts.spec.ts`（启用路径在途门顺序）；
  `tests/formLabelLength.spec.ts`、`tests/i18nCornerQuotes.spec.ts`、`tests/apiMessagesParity.spec.ts`
  （标签长度 / 引号 / 键集合对等）。
- **验收基线**：1920×1080；OIDC 设置弹框四个状态——未配置（开关关、字段禁用清空）、开关开（字段
  可编辑、允许全体默认开）、允许全体关（六个名单字段出现）、已启用配置（开关开 + 顶部已启用状态条）；
  中英双语；标签列 144px 与第 3 步凭证区同宽，开关行与字段行左缘对齐。

## 27.57 堆叠折线面积只给底层序列描边（DS-CH-15｜2026-12-25）

- **背景**：任务监控「近 24 小时执行」是堆叠折线面积图（成功在下、失败在上）。堆叠模式下上层序列的线画在
  「下层 + 本层」的高度上，本层全零时与下层曲线逐点重合，后绘制者覆盖先绘制者——零失败的实例上，成功曲线
  整条被失败的红色线盖住，读起来像一直有失败（2026-12-25 隔离实例实测；ECharts 服务端渲染取证：零失败时
  红线与绿线的路径数据逐字相同）。全站另两处堆叠图（通知中心、安全总览）是堆叠柱，零高柱不绘制，不受影响。
- **规则**：`lineSeries` 带 `stack` 的序列里，每张图只有第一个（底层）保留基线描边；其余上层序列一律
  `lineStyle: { width: 0 }`，只以面积表达取值（全零时不出现任何笔画）。堆叠柱（`barSeries` + `stack`）不受
  本条约束。语义色不变：成功 / 失败仍取 `chartPalette` 的绿 / 红。
- **守卫**：`tests/dsChart.spec.ts` DS-CH-15（按 `axisChartBase` 调用切段逐图判定，含判别自检）。
- **验收基线**：1920×1080；24 小时零失败时曲线只有绿色描边、无任何红色笔画；某小时有失败时该处为红色面积带，
  成功曲线仍为绿色描边。

## 27.58 文字样式按元素类别（DS-TX｜2026-12-26 用户裁定）

来源：用户指出「设计规范标准应该不止是按某个弹框或区域实现，应该是表单，弹框，正文，标题等样式」。此前令牌表有 9 档字号、各家族条款各定各的，但没有一层按**元素类别**定默认样式，也没规定默认落在哪——卡片正文、弹框正文、表单值列都没有默认字号，没写字号的文字回落到浏览器默认 16px；87 个界面文件里 54 个手写字号（397 处裸像素），还出现令牌表上没有的取值。

### 27.58.1 类别表（字号 / 字重 / 行高 / 颜色 / 默认生效处）

| 类别 | 字号 | 字重 | 行高 | 颜色 | 默认生效处 |
|---|---|---|---|---|---|
| 页面标题、弹框标题 | `--fs-page`（18） | 600 | `--lh-snug` | `--text-primary` | `PageHeader` `.ds-page-title`、`DialogHeader` `.dh-title` |
| 卡片标题、分区小标题 | `--fs-base`（14） | 600 | `--lh-snug` | `--text-primary` | `SectionCard` `.ds-card-title`、`DialogSectionHeader` h3 |
| 正文：页面、卡片、弹框、表单值 | `--fs-body`（13） | 400 | `--lh-base`（1.5） | `--text-regular` | `body`（全局默认，含传送到 body 下的弹框与浮层）、`FormRow` 值列 |
| 表单标签 | `--fs-body`（13） | 400 | `--lh-tight` | `--text-regular` | `FormRow` 标签列 |
| 说明、辅助、角标 | `--fs-note`（12） | 400 | `--lh-relaxed` | `--text-secondary` / `--text-muted` | 说明块（FormNote）、提示条、`el-tag` |
| 副标题（页头、弹框） | `--fs-body`（13） | 400 | `--lh-base` | `--text-secondary` / `--text-muted` | `PageHeader` `.ds-page-desc`、`DialogHeader` `.dh-sub` |
| 段落标题（正文内小节） | `--fs-heading`（16） | 600 | — | `--text-primary` | Markdown 预览 h1 / h2 |
| 数据数值 | `--fs-stat`（20） | 600 | 1.2 | `--text-primary` | `StatCard` `.sc-value` |
| 醒目大号数字（配对码） | `--fs-hero`（28） | 700 | — | — | 飞书配对码 `ChannelCards` `.fs-pair-code`（2026-12-26 用户裁定保留现值、补档） |
| 徽标、角标 | `--fs-micro` / `--fs-caption`（10–11） | — | — | — | 品牌徽章、分区标题的计数 |
| 表格 | `--fs-body`（13） | 600 表头 / 400 单元格 | — | — | `:is(.ds-table, .el-table) th` / `td.el-table__cell` ＊ |
| 按钮（默认尺寸） | `--fs-base`（14） | 500 | — | — | 组件库默认（`.el-button`） ＊ |
| 按钮（小号）、文字按钮、单选按钮组 | `--fs-note`（12） | 500 | — | — | `.el-button--small`、`.el-button.is-link`、`.el-radio-button__inner` ＊ |
| 页签、开关与单选的标签文字 | `--fs-base`（14） | 500 | — | — | `.el-tabs__item`、`.el-switch__label`、`.el-radio__label` ＊ |
| 描述列表 | `--fs-base`（14） | 700 标签 / 400 内容 | — | — | `.el-descriptions__label` / `.el-descriptions__content` ＊ |
| 侧栏菜单项 | `--fs-base`（14） | 400 | — | — | `.el-menu-item` ＊ |
| 空态说明 | `--fs-base`（14） | 400 | — | — | `.el-empty__description` ＊ |
| 抽屉标题 | `--fs-heading`（16） | — | — | — | `.el-drawer__title` |

「—」= 该项不作规定（沿用组件库默认或继承）。带 ＊ 的行是立规时在 1920×1080 下逐类实测的现行取值，字号都落在令牌档位上；对应规则目前仍写裸像素，随批次收敛为令牌时复核。

弹框标题以 18 为准（用户裁定；令牌注释同步为「页头标题、弹框标题」）。

实测记录（2026-12-26，1920×1080，八个页面逐个文字节点比对改动前后）：把正文默认落到 `body` 之后，页面静止状态下**没有任何可见文字**的字号发生变化，也没有文字依赖 `body` 默认值——现有文字都由组件或组件库的规则定了字号。`body` 规则的作用是兜底：此后任何没写字号的文字按 13 显示，而不是浏览器默认 16。已知不一致：集群设置页的表单标签是 14 / 400（`.el-form-item__label`），表单行组件的标签是 13 / 400——在「设置页」批次收敛。

### 27.58.2 条款

- **DS-TX-1 默认在容器上生效**：`body` 取正文字号与行高令牌；卡片、弹框、表单值列里的普通文字**不写字号**，没写字号的文字不得回落到浏览器默认 16px。
- **DS-TX-2 偏离才写、只用令牌**：与类别默认不同的文字才在组件里声明字号，且只能用 `--fs-*` 令牌；禁止裸像素字号（含与令牌等值的 12px / 13px / 14px）。令牌表上没有的取值（12.5 / 15 / 17 / 21 / 22px 等）不得新增，存量逐项裁定。威胁大屏用它自己的 `--ts-fs-*` 展示字号令牌。唯一例外：发往邮件客户端的预置邮件模板（内联样式的 HTML）保持像素值——邮件客户端不解析样式变量；在守卫基线里登记为长期豁免。
- **DS-TX-3 存量按棘轮收敛**：以每个文件的裸像素字号数量为基线，只减不增，新文件零容忍；每批收敛前先给清单（用户裁定），收敛后把基线调低。
- **守卫**：`tests/dsTypography.spec.ts`（DS-TX-1/2 钉各生效处取令牌；DS-TX-3 棘轮 + 判别自检）。

### 27.58.3 基线（2026-12-26 立规）

立规时全仓 397 处裸像素字号、54 个文件。批次 1（全局样式 20 处 + 公共组件 44 处，等值换成令牌；分区标签 12.5 → 说明档 12；图标 14 与 18 保留现值、补为图标档位）完成后，界面文件基线降为 341 处、38 个文件，全局样式归零。批次 2（设置页 57 处：46 处等值换成令牌，九处 12.5 → 说明档 12，还原结果弹框的两个 15px 图标 → 图标档 14）完成后基线为 284 处、24 个文件。批次 3（通知中心 26 处换成令牌；配对码 28 与下拉箭头图标 12 保留现值、补档；预置邮件模板内联样式 6 处长期豁免）完成后基线为 258 处、22 个文件。批次 4（安全类页面 119 处：110 处等值；三处 15 按语义归档——弹框标题 16、元信息名与事件计数 14；22 与 21 归统计数值档 20；两处 12.5 归说明档 12。威胁大屏 49 处见下）完成后基线为 90 处、12 个文件。最后一批（其余页面 84 处：71 处等值；侧栏子菜单图标 17 → 16；登录页标题 22 → 展示档 24，登录按钮与单点登录标题 15 → 14，单点登录副标题与操作人邮箱 11.5 → 11，分隔线文字 12.5 → 12）完成后，界面文件的裸像素字号只剩预置邮件模板的 6 处豁免，全局样式归零。立规时 397 处 / 54 个文件 → 终态 6 处 / 1 个文件。

威胁大屏（`ThreatScreen`）是独立的展示尺度：单列一组展示字号令牌，不并入面板的字号档位（2026-12-26 用户裁定）。已落地为 `threat-screen-tokens.css` 的 `--ts-fs-*` 七档——标注 11、说明 12、正文 13、标题 16、数值 20、展示 24、KPI 32；立规时的 11 种取值按「合并临近档」裁定归并（10 → 11、14 → 13、15 → 16、紧凑版 KPI 28 → 24）。
