<template>
  <div class="page">
    <PageHeader :title="t('app.security.policies.page.title')" :desc="t('app.security.policies.page.desc')">
      <template #icon><el-icon><Lock /></el-icon></template>
      <template #actions>
        <div class="header-actions">
          <!-- 策略测试：模拟请求不改配置，只读节点也可用；真实请求由后端按主节点要求拒绝 -->
          <el-button size="default" plain :disabled="loading" @click="securityTestVisible = true">
            <el-icon><Aim /></el-icon>
            <span>{{ t('app.security.policies.page.testBtn') }}</span>
          </el-button>
          <template v-if="!isReadOnly">
            <el-button size="default" :disabled="loading" @click="openDefaultsDialog">
              <el-icon><MagicStick /></el-icon>
              <span>{{ t('app.security.policies.defaults.btn') }}</span>
            </el-button>
            <el-button size="default" type="primary" :disabled="loading" @click="openDialog()">
              <el-icon><Plus /></el-icon>
              <span>{{ t('app.security.policies.page.create') }}</span>
            </el-button>
          </template>
          </div>
      </template>
    </PageHeader>

    <!-- 主数据失败与「确实没有策略」必须可区分——保留旧表 + 重试入口
         （同族页 SecurityRules/SecurityBlockPages 同款 error-banner 范式） -->
    <el-alert v-if="policiesLoadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('app.security.policies.list.loadFailedBanner') }}</span>
          <el-button size="default" link type="danger" :loading="loading" @click="fetchData">{{ t('app.security.policies.common.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <!-- 辅助端点部分失败：计数/冲突告警会降级，必须可见点名（同族页 error-banner 范式） -->
    <el-alert v-if="auxLoadFailures.length > 0" type="warning" :closable="false" show-icon class="polling-error-alert">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('app.security.policies.list.auxFailBanner', { items: auxLoadFailures.join(t('app.security.policies.common.sep')) }) }}</span>
          <el-button size="default" link type="warning" :loading="loading" @click="fetchData">{{ t('app.security.policies.common.reload') }}</el-button>
        </div>
      </template>
    </el-alert>

    <el-card class="ds-card">
      <!-- 策略搜索与类型 tab 同排（DESIGN_SPEC §27.32，2026-11-26 用户裁定）：
           检索框贴 tab 行右侧、只按策略名过滤，不再单独占一整行工具条；
           分类筛选下拉已删除（tab 本身就是分类）。 -->
      <div class="policy-tabs-row">
        <el-tabs v-model="activeTypeTab" class="policy-type-tabs">
          <el-tab-pane v-for="tab in policyTypeTabs" :key="tab.type" :label="t('app.security.policies.list.tabLabel', { label: tab.label, count: tab.count })" :name="tab.type" />
        </el-tabs>
        <el-input v-model="policySearch" class="policy-search" :placeholder="t('app.security.policies.list.searchPlaceholder')" clearable :prefix-icon="Search" />
      </div>
      <el-table class="ds-table" :data="pagedPolicies" v-loading="loading" stripe>
        <template #empty>
          <EmptyState v-if="!policiesLoadError" :description="t('app.security.policies.list.empty')" :image-size="60" />
          <span v-else class="text-secondary">{{ t('app.security.policies.list.loadFailedHint') }}</span>
        </template>
        <el-table-column prop="name" :label="t('app.security.policies.table.name')" min-width="200">
          <template #default="{ row }">
            <div class="policy-name-cell">
              <AccessibleLink type="primary" @click="openDialog(row as PolicySummary)">{{ presetName(row as PolicySummary) }}</AccessibleLink>
              <!-- DS-TG-14 外部库更新后的失效选择标记：所选规则组 / 排除的规则在当前 CRS
                   中已不存在（后端 crs_stale_selections，判定与渲染侧「失效条目跳过」同源）。
                   这部分保护已静默失效，列表必须可见。 -->
              <el-tooltip v-if="row.crs_stale_selections" :content="t('app.security.policies.table.staleSelectionTip')" placement="top" :offset="8" :show-after="200" :show-arrow="false">
                <StatusTag tone="warning" disable-transitions class="policy-stale-tag">{{ t('app.security.policies.table.staleSelectionTag') }}</StatusTag>
              </el-tooltip>
            </div>
          </template>
        </el-table-column>
        <el-table-column class-name="is-num" :label="t('app.security.policies.table.relatedRules')" width="112">
          <template #default="{ row }">
            <!-- 关联规则 drill-down 必须键盘可达：hover-only tooltip 里的 div 既开不了
                 也点不到，而 role="button" 的 span 没有任何激活行为=假按钮。改用
                 el-dropdown（click 触发 + 菜单内 roving focus + Esc 关闭）：reference 是
                 真按钮，Enter/Space 打开后焦点进入菜单，可逐条跳到规则。 -->
            <el-dropdown
              v-if="policyBoundRules(row.id).length > 0"
              trigger="click"
              placement="bottom-start"
              popper-class="policy-rules-popper"
              :popper-options="popperViewportSafe"
              @command="openRuleInNewTab"
>
              <button type="button" class="policy-rule-count" :aria-label="t('app.security.policies.table.relatedRulesAria', { n: row.rule_count })">{{ row.rule_count }}</button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item v-for="rule in policyBoundRules(row.id)" :key="rule.caddy_id" :command="rule.caddy_id">
                    {{ rule.name }} ({{ rule.caddy_id }})
                  </el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
              <template v-else>{{ row.rule_count }}</template>
          </template>
        </el-table-column>
        <!-- 内容摘要列（按类型一行摘要） -->
        <el-table-column :label="t('app.security.policies.table.summary')" min-width="324">
          <template #default="{ row }">
            <div class="policy-summary-cell">
              <span class="policy-summary-text" :title="policySummaryLine(row as PolicySummary)">{{ policySummaryLine(row as PolicySummary) }}</span>
            </div>
          </template>
        </el-table-column>
        <!-- 24h 触发列（trigger_24h 后端字段）：近 24h 归因该策略的 blocked+logged 事件数，
             每条策略恒显示（0=灰色 info 标签，与 >0 danger 标签同构）；列宽 92=表头四字+cell padding 单行容纳；
             历史（用户反馈）92→108（大数字标签留白不足），差额从内容摘要 min-width 340→324 划出。
             disable-transitions：el-tag 内置 <Transition name="el-zoom-in-center" appear>，切阶段 tab 时
             行重建会重播缩放淡入，居中缩放令标签左缘从中心外起步再回位（视觉上「数字先右偏再归位」）。 -->
        <el-table-column class-name="is-num" :label="t('app.security.policies.table.trigger24h')" width="108">
          <template #default="{ row }">
            <span v-if="policyTypeOf(row as PolicySummary) === 'response_headers'" class="text-secondary" :title="t('app.security.policies.responseHeaders.triggerNotApplicable')">—</span>
            <StatusTag v-else-if="(row.trigger_24h ?? 0) > 0" disable-transitions tone="danger" class="policy-trigger-tag">{{ row.trigger_24h }}</StatusTag>
            <StatusTag v-else disable-transitions tone="info" class="policy-trigger-tag">0</StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.security.policies.table.status')" width="72">
          <template #default="{ row }">
            <el-tooltip :show-after="200" :disabled="!isReadOnly" :content="readOnlyMessage">
              <div>
                <el-switch
                  v-model="row.enabled"
                  class="policy-toggle-switch"
                  :loading="policyTogglingId === row.id"
                  :disabled="isReadOnly || policyTogglingId !== null"
                  :aria-label="t('app.security.policies.action.toggleAria', { name: presetName(row as PolicySummary) })"
                  @change="togglePolicy(row as PolicySummary)"
                />
              </div>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.security.policies.table.updatedAt')" class-name="is-time" width="176">
          <template #default="{ row }">{{ formatDate(row.updated_at) || '-' }}</template>
        </el-table-column>
        <el-table-column :label="t('app.security.policies.table.updatedBy')" width="110">
          <template #default="{ row }">{{ getUpdaterName(row.updated_by) }}</template>
        </el-table-column>
        <el-table-column v-if="!isReadOnly" :label="t('app.security.policies.table.actions')" min-width="230" fixed="right">
          <template #default="{ row }">
            <div class="row-actions">
            <el-button size="small" link type="primary" @click="openDialog(row as PolicySummary)">{{ policyTypeOf(row as PolicySummary) === 'mixed' ? t('app.security.policies.action.view') : t('app.security.policies.action.edit') }}</el-button>
            <el-button v-if="policyTypeOf(row as PolicySummary) !== 'mixed'" size="small" link type="primary" :disabled="securityBindingsLoading || securityBindingsFailed || bindRulesOpening" :title="securityBindingsLoading ? t('app.security.policies.bind.loadingTitle') : securityBindingsFailed ? t('app.security.policies.bind.failedTitle') : ''" @click="openBindRulesDialog(row as PolicySummary)">{{ t('app.security.policies.action.bindRules') }}</el-button>
            <el-button v-if="policyTypeOf(row as PolicySummary) === 'mixed'" size="small" link type="warning" @click="openMigrateDialog(row as PolicySummary)">{{ t('app.security.policies.action.migrate') }}</el-button>
            <el-button size="small" link type="danger" @click="handleDelete(row as PolicySummary)">{{ t('app.security.policies.common.delete') }}</el-button>
            </div>
          </template>
        </el-table-column>

      </el-table>
      <!-- 与其他表格页同款分页器（2026-09-25 用户裁定）：右对齐 + 16px 上距 -->
      <div>
        <TablePager
          v-model:current-page="policyPage"
          v-model:page-size="policyPageSize"
          :total="filteredPolicies.length"
          @size-change="policyPage = 1"
        />
      </div>
    </el-card>
    <!-- 混合策略更新迁移预演：确认前展示将创建的子策略/重映射范围/上限风险
         （两个分区标题 + 面板列表 → §26-1 分栏表单 760 档；顶边全局 6vh） -->
    <el-dialog v-model="migrateVisible" class="dlg-form" width="min(760px, 94vw)" :close-on-click-modal="false" :close-on-press-escape="!migrateSaving" :show-close="!migrateSaving">
      <template #header>
        <DialogHeader :icon="WarningFilled" :title="t('app.security.policies.migrate.title')"
          :subtitle="t('app.security.policies.migrate.subtitle', { name: migratePolicy ? presetName(migratePolicy) : '' })" />
      </template>
      <div v-if="migratePolicy" class="migrate-preview">
        <div class="migrate-preview-section">
          <DialogSectionHeader :title="t('app.security.policies.migrate.willCreate', { n: migrateChildTypes.length })" tone="warning" />
          <div class="dialog-panel">
            <div class="migrate-preview-tags">
              <!-- 四阶段恒出（2026-09-21 用户裁定：与查看弹框/流程弹框同口径）——
                   空阶段灰态标注「未启用 · 不生成」，不再整段缺席 -->
              <StatusTag v-for="type in (['stage0', 'stage1', 'stage2', 'stage3', 'response_headers'] as const)" :key="type" :tone="migrateChildTone(migrateChildTypes.includes(type))">
                {{ migrateChildTypes.includes(type) ? t('app.security.policies.migrate.childWithType', { name: presetName(migratePolicy), type: POLICY_TYPE_SHORT_LABELS[type] }) : t('app.security.policies.migrate.childDisabled', { type: POLICY_TYPE_SHORT_LABELS[type] }) }}
              </StatusTag>
            </div>
          </div>
        </div>
        <div class="migrate-preview-section">
          <DialogSectionHeader :title="t('app.security.policies.migrate.remapTitle')" :description="t('app.security.policies.migrate.remapDesc')" tone="warning" />
          <div class="dialog-panel">
              <template v-if="migrateBoundRules.length > 0">
              <div v-for="rule in migrateBoundRules" :key="rule.caddy_id" class="migrate-preview-rule">
                <span class="migrate-preview-rule-name">{{ rule.name }}</span>
                <span class="migrate-preview-rule-meta">{{ rule.domain || '-' }}:{{ rule.listen_port }}</span>
                <StatusTag v-if="migrateStage2SkipRisk.some((r) => r.caddy_id === rule.caddy_id)" tone="warning">{{ t('app.security.policies.migrate.willSkip') }}</StatusTag>
              </div>
              </template>
            <div v-else class="migrate-preview-empty">{{ t('app.security.policies.migrate.noBindings') }}</div>
          </div>
        </div>
        <FormNote block>
          <p v-if="migrateStage2SkipRisk.length > 0"><FormNote tone="warning" :text="t('app.security.policies.migrate.ccPolicyRisk', { names: migrateStage2SkipRisk.map((r) => r.name).join(t('app.security.policies.common.sep')) })" /></p>
          <p v-if="migrateCapRisk.length > 0"><FormNote tone="warning" :text="t('app.security.policies.migrate.capRisk', { names: migrateCapRisk.map((r) => r.name).join(t('app.security.policies.common.sep')), max: MAX_POLICIES_PER_RULE })" /></p>
          <p>{{ t('app.security.policies.migrate.deleteNote') }}</p>
        </FormNote>
      </div>
      <template #footer>
        <el-button size="default" :disabled="migrateSaving" @click="cancelMigrate">{{ t('app.security.policies.common.cancel') }}</el-button>
        <el-button size="default" type="warning" :loading="migrateSaving" :disabled="migrateSaving" @click="submitMigrate">{{ t('app.security.policies.migrate.confirm') }}</el-button>
      </template>
    </el-dialog>

    <!-- 混合策略只读查看：按阶段分组展示全部内容，零可编辑字段，底部唯一操作=更新迁移 -->
    <el-dialog v-model="viewPolicyVisible" class="dlg-form" width="min(760px, 94vw)">
      <template #header>
        <DialogHeader :icon="Lock" :title="viewPolicyTitle"
          :subtitle="t('app.security.policies.view.subtitle')" />
      </template>
      <div v-loading="viewPolicyLoading" class="view-policy-body">
        <template v-if="viewPolicyDetail">
          <div v-for="section in viewPolicySections" :key="section.title" class="view-policy-section">
            <DialogSectionHeader :title="section.title" />
            <div class="dialog-panel">
              <div v-for="row in section.rows" :key="row.label" class="view-policy-row">
                <span class="view-policy-label">{{ row.label }}</span>
                <span class="view-policy-value" :title="row.value">{{ row.value }}</span>
              </div>
            </div>
          </div>
          <div class="view-policy-section">
            <DialogSectionHeader :title="t('app.security.policies.view.relatedRulesTitle', { n: viewPolicyBoundRuleRows.length })" />
            <div class="dialog-panel">
              <template v-if="viewPolicyBoundRuleRows.length > 0">
                <div v-for="rule in viewPolicyBoundRuleRows" :key="rule.caddyId" class="view-policy-row">
                  <span class="view-policy-label">{{ rule.name }}</span>
                  <span class="view-policy-value">{{ rule.domain || '-' }}:{{ rule.listenPort }}</span>
                </div>
              </template>
              <div v-else class="view-policy-empty">{{ t('app.security.policies.view.noRules') }}</div>
            </div>
          </div>
        </template>
      </div>
      <template #footer>
        <el-button size="default" @click="viewPolicyVisible = false">{{ t('app.security.policies.common.close') }}</el-button>
        <el-button size="default" v-if="!isReadOnly" type="warning" @click="openMigrateFromView">{{ t('app.security.policies.action.migrate') }}</el-button>
      </template>
    </el-dialog>
    <!-- 策略向导：步骤条 + 分阶段表单（复合编辑 → 960 档；顶边全局 6vh） -->
    <el-dialog v-model="dialogVisible" class="policy-wizard-dialog dlg-form" width="min(960px, 94vw)" :close-on-click-modal="false" :before-close="beforeWizardClose" @close="resetWizard">
      <template #header>
        <DialogHeader :icon="Lock" :title="editingId ? (isReadOnly ? t('app.security.policies.editor.titleView') : t('app.security.policies.editor.titleEdit')) : t('app.security.policies.editor.titleCreate')"
          :subtitle="EDITOR_SUBTITLES[editorPolicyType]" tone="primary" />
      </template>
      <el-steps :active="visualStepIndex" finish-status="success" align-center class="wizard-steps" :class="{ 'is-clickable': stepsClickable && !saving }">
        <el-step
          v-for="step in visibleSteps"
          :key="step"
          :title="WIZARD_STEP_META[step].title"
          :icon="WIZARD_STEP_META[step].icon"
          @click="jumpToStep(step)"
        />
      </el-steps>

      <div class="wizard-content">
        <!-- Step 0: 基础信息 -->
        <div v-show="currentStep === WIZARD_STEP.BASIC" class="step-content">
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <!-- 策略类型：新建时选择（决定步骤条与表单裁剪）；编辑时固定展示。
                 与 el-form-item label 完全同构（用户裁定）；radio 不用 el-radio-group
                 包组——组容器 DIV 会被 EP 注册为表单输入 id 触发 Firefox label-for 告警，
                 改为同 model-value 的独立 radio 纵向列表（首行与输入框基线对齐） -->
            <el-form-item v-if="editingId === null" :label="t('app.security.policies.editor.typeLabel')" required>
              <div class="policy-type-radio-list" role="radiogroup" :aria-label="t('app.security.policies.editor.typeLabel')">
                <el-radio
                  v-for="opt in POLICY_TYPE_CREATE_OPTIONS"
                  :key="opt.value"
                  :model-value="createPolicyType"
                  :value="opt.value"
                  @update:model-value="createPolicyType = opt.value"
                >{{ opt.label }}</el-radio>
              </div>
            </el-form-item>
            <el-form-item v-else :label="t('app.security.policies.editor.typeLabel')" for="policy-type-static">
              <input type="text" id="policy-type-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <StatusTag :tone="policyTypeTone(editorPolicyType)">{{ POLICY_TYPE_LABELS[editorPolicyType] }}</StatusTag>
            </el-form-item>
            <el-form-item :label="t('app.security.policies.editor.nameLabel')" required>
              <el-input v-model="form.name" :placeholder="t('app.security.policies.editor.namePlaceholder')" :maxlength="SECURITY_NAME_MAX_RUNES" show-word-limit />
            </el-form-item>
            <el-form-item :label="t('app.security.policies.editor.descLabel')">
              <el-input v-model="form.description" :placeholder="t('app.security.policies.editor.descPlaceholder')" :maxlength="SECURITY_DESCRIPTION_MAX_RUNES" show-word-limit />
            </el-form-item>
            <el-form-item :label="t('app.security.policies.editor.enabledLabel')">
              <el-switch v-model="form.enabled" />
              <FormNote :text="t('app.security.policies.editor.enabledTip')" />
            </el-form-item>
          </el-form>
        </div>
        <!-- Step: 阶段 0 · 信任名单（stage0 编辑器表单：信任名单内联+引用 + 保留检测记录开关） -->
        <div v-show="currentStep === WIZARD_STEP.TRUST" class="step-content">
          <!-- 「将应用于 N 条已关联规则」投影条已撤销（2026-11-30 用户裁定）：任何策略都靠
               关联规则生效，逐步骤重复这句没有信息量、还占弹框高度；关联规则及其数量只在
               「关联规则」步骤呈现（信任名单 / WAF / 访问控制 / 拦截页步骤同此）。 -->
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <el-form-item :label="t('app.security.policies.stage0.trustIpLabel')">
              <div class="acl-inline-row">
                <el-select v-model="ipWhitelist" multiple filterable allow-create default-first-option :placeholder="t('app.security.policies.common.ipEntryPlaceholder')" class="acl-inline-select" />
                <el-button size="default" v-if="!isReadOnly" link type="primary" class="acl-extract-btn" :disabled="ipWhitelist.length === 0" @click="openExtractDialog('trust')">{{ t('app.security.policies.common.extractAsList') }}</el-button>
              </div>
              <!-- 信任名单语义（跳过哪些阶段 / 混合策略的降级口径）：信任 IP 字段的说明（§27.36） -->
              <FormNote block scope="field"><p>{{ t('app.security.policies.stage0.trustTip') }}</p></FormNote>
            </el-form-item>
            <el-form-item :label="t('app.security.policies.common.refListLabel')">
              <el-select v-model="ipWhitelistRefs" multiple filterable :placeholder="t('app.security.policies.common.refListPlaceholder')" style="width: 100%">
                <!-- 内置威胁名单仅可用于 IP ACL 黑名单（2026-09-24 用户裁定），信任名单不可引用 -->
                <el-option-group v-if="customIpLists.length > 0" :label="t('app.security.policies.common.groupCustom')">
                  <el-option v-for="l in customIpLists" :key="l.id" :label="t('app.security.policies.common.listWithNameCount', { name: presetName(l), count: l.entry_count })" :value="l.id" />
                </el-option-group>
              </el-select>
              <!-- 引用口径 + 条数合计 + 地址级冲突提醒（本区条目：信任 IP × 他策略黑名单）都挂在引用名单字段下 -->
              <FormNote :text="t('app.security.policies.acl.refTip')" />
              <FormNote v-if="showWhitelistRefHint || whitelistSectionAlert" block scope="field">
                <p v-if="showWhitelistRefHint"><FormNote tone="warning" :text="whitelistRefHint" /></p>
                <p v-if="whitelistSectionAlert"><FormNote tone="warning" :text="whitelistSectionAlert" /></p>
              </FormNote>
            </el-form-item>
            <el-form-item :label="t('app.security.policies.stage0.keepDetectLabel')">
              <el-switch v-model="form.trust_detection" />
              <FormNote :text="form.trust_detection ? t('app.security.policies.stage0.detectOn') : t('app.security.policies.stage0.detectOff')" />
            </el-form-item>

          </el-form>
        </div>

        <!-- Step 1: WAF 规则 -->
        <div v-show="currentStep === WIZARD_STEP.WAF_RULES" class="step-content">
          <!-- 一步一个 el-form（§27.35）：标签列按内容自适应是「每个表单取最长标签」——同一步
               拆成多个表单会让各分区的控件列起点错开，所以分区标题、说明块与字段行同在一个表单里。 -->
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <!-- 分区 1 · 检测模式：单选组直接挂在分区标题下（标题即字段名），四态语义说明落在单选组下方。 -->
            <DialogSectionHeader :title="t('app.security.policies.waf.modeLabel')" />
            <!-- 分区标题即字段名：单选组直接挂在分区标题下、左缘与标题同缘（与 CC 步骤
                 同一口径，2026-11-26 用户裁定），不再套一行同名 label 把控件推到标签列之后；
                 单选组无可视 label，由 aria-label 承担可访问名称。 -->
            <div class="mode-choice-row">
              <el-radio-group v-model="form.mode" class="mode-radio-group" :aria-label="t('app.security.policies.waf.modeLabel')">
                <!-- 2026-09-09 四态化:off=CRS 与自定义均不生效;custom_only=仅自定义生效;
                     detection=CRS 只记录;blocking=CRS 阻断。每项标签+描述单行不换行。 -->
                <el-radio value="off">{{ t('app.security.policies.waf.modeOff') }}</el-radio>
                <el-radio value="custom_only">{{ t('app.security.policies.waf.modeCustomOnly') }}</el-radio>
                <el-radio value="detection">{{ t('app.security.policies.waf.modeDetection') }}</el-radio>
                <el-radio value="blocking">{{ t('app.security.policies.waf.modeBlocking') }}</el-radio>
              </el-radio-group>
              <FormNote v-if="form.mode === 'off'" :text="t('app.security.policies.waf.offHint')" tone="warning" />
              <FormNote v-else-if="form.mode === 'custom_only'" :text="t('app.security.policies.waf.customOnlyHint')" tone="warning" />
            </div>
            <FormNote block>
              <p>{{ t('app.security.policies.waf.offTip') }}</p>
              <p>{{ t('app.security.policies.waf.customTip') }}</p>
            </FormNote>

            <!-- 分区 2 · 阈值与规则组：计分口径挂在异常阈值下、CRS 留空语义挂在规则组下（§27.36）。 -->
            <DialogSectionHeader :title="`${t('app.security.policies.waf.thresholdLabel')} / ${t('app.security.policies.waf.crsGroupsLabel')}`" />
            <el-form-item :label="t('app.security.policies.waf.thresholdLabel')">
              <el-select v-model="form.anomaly_threshold" :disabled="crsFieldsOff || isReadOnly" style="width: var(--form-control-w-short)">
                <el-option v-if="[1, 3].includes(form.anomaly_threshold)" :value="1" :label="t('app.security.policies.waf.thStrict', { n: 1 })" disabled />
                <el-option v-if="form.anomaly_threshold === 3" :value="3" :label="t('app.security.policies.waf.thStrict', { n: 3 })" disabled />
                <el-option :value="5" :label="t('app.security.policies.waf.thStandard', { n: 5 })" />
                <el-option :value="10" :label="t('app.security.policies.waf.thLoose', { n: 10 })" />
                <el-option :value="15" :label="t('app.security.policies.waf.thVeryLoose', { n: 15 })" />
                <el-option :value="20" :label="t('app.security.policies.waf.thUltraLoose', { n: 20 })" />
              </el-select>
              <FormNote block scope="field">
                <p>{{ t('app.security.policies.waf.thresholdTip') }}</p>
                <p>{{ t('app.security.policies.waf.thresholdTip2') }}</p>
              </FormNote>
            </el-form-item>
            <el-form-item :label="t('app.security.policies.waf.crsGroupsLabel')">
              <!-- 标准父子联动级联多选：一级规则组节点（剔 01/49/59）→ 二级规则叶
                   （剔 901/949/959，label「ID — 描述」+ 副行「文件 · 分类」）；勾选一级
                   自动全选右侧二级并经 show-checked-strategy="parent" 折叠为单组标签，
                   反选部分二级时一级呈半选态，满选写回时自动折叠为两位组号（保持后端
                   两位组号 ∪ 6 位规则 ID 存储契约不变）；索引未就绪/失败时组节点退化为
                   可选叶子不阻塞整组选择；陈旧规则 ID/遗留文件名由下方 ghost 标签承载。 -->
              <el-cascader
                :key="crsIndexLoaded ? 'ready' : 'pending'"
                v-model="crsGroupCascaderValue"
                :options="crsGroupCascaderOptions"
                :props="crsGroupCascaderProps"
                :filter-method="filterCrsCascaderNode"
                show-checked-strategy="parent"
                :disabled="crsFieldsOff || isReadOnly"
                filterable
                collapse-tags
                collapse-tags-tooltip
                :show-all-levels="false"
                popper-class="crs-rule-popper"
                :placeholder="t('app.security.policies.waf.crsPlaceholder')"
                style="width: 100%"
>
                <template #default="{ data }">
                  <div v-if="data.isRule" class="crs-rule-option" :title="`${data.value} — ${data.fullLabel}`">
                    <div class="crs-rule-option-label">{{ data.label }}</div>
                    <div class="crs-rule-option-meta">{{ data.file }} · {{ crsCategoryLabel(data.category) }}</div>
                  </div>
                  <span v-else>{{ data.label }}</span>
                </template>
              </el-cascader>
              <!-- ghost 标签：CRS 更新后消失的规则 ID / 遗留文件名形态（级联无法映射
                   路径），可读展示（「942100 —（当前 CRS 已无此规则）」式）且可删除 -->
              <div v-if="crsGroupGhostTags.length > 0" class="crs-ghost-tags">
                <StatusTag
                  v-for="opt in crsGroupGhostTags"
                  :key="opt.value"
                  tone="info"
                  :closable="!crsFieldsOff && !isReadOnly"
                  :disable-transitions="true"
                  :title="opt.title"
                  @close="removeCrsGroupValue(opt.value)"
                >{{ opt.label }}</StatusTag>
              </div>
              <!-- 规则组口径 + 跨策略重复 / 响应阶段缺检查 / 超条目上限提醒：规则组字段的字段级说明 -->
              <FormNote block scope="field">
                <p>{{ t('app.security.policies.waf.crsTip') }}</p>
                <p>{{ t('app.security.policies.waf.crsTip2') }}</p>
                <p v-if="crsRuleGroupsOverLimit"><FormNote tone="warning" :text="t('app.security.policies.waf.crsMaxEntriesWarn', { count: crsRuleGroups.length, max: CRS_RULE_GROUPS_MAX_ENTRIES })" /></p>
                <p v-if="wafStepCrsAlert"><FormNote tone="warning" :text="wafStepCrsAlert" /></p>
                <p v-if="hasResponsePhaseGroupWithoutCheck"><FormNote tone="warning" :text="t('app.security.policies.waf.responsePhaseWarn')" /></p>
              </FormNote>
            </el-form-item>
            <!-- 分区 2b · 商业规则包（专业版）：与 CRS 规则组同一套「分组 → 规则」级联选择
                 （父子联动、勾选分组即全选、不选即包内全部），每包可单独启用、设为仅检测、
                 叠加排除。选择不进策略通用载荷：策略保存后经
                 PUT /security/policies/:id/rule-packs 整体替换。未获授权时只给提示。 -->
            <DialogSectionHeader :title="t('app.security.policies.waf.rulePacksLabel')" />
            <el-form-item v-if="!rulePackLicensed" :label="t('app.security.policies.waf.rulePacksLabel')">
              <FormNote :text="t(rulePackCloudOff ? 'app.security.policies.waf.rulePacksCloudServicesOff' : 'app.security.policies.waf.rulePacksProRequired')" />
            </el-form-item>
            <template v-else>
              <el-form-item v-for="pack in rulePacks" :key="pack.pack_id" :label="rulePackName(pack)">
                <el-switch
                  v-model="rulePackEnabled[pack.pack_id]"
                  :aria-label="rulePackName(pack)"
                  :disabled="crsFieldsOff || isReadOnly"
                />
                <FormNote :text="t('app.security.policies.waf.rulePackMeta', { version: pack.version, count: pack.rule_count, date: formatDate(pack.updated_at) })" />
                <!-- 试点规则（§27.45 DS-ST-9）：随包目录带 status，包内计数与逐条标记同口径「仅记录」。 -->
                <FormNote v-if="rulePackCanaryCount(pack) > 0" :text="t('app.security.policies.waf.rulePackCanaryCount', { count: rulePackCanaryCount(pack) })" />
              </el-form-item>
              <template v-for="pack in enabledRulePacks" :key="`${pack.pack_id}-scope`">
                <el-form-item :label="t('app.security.policies.waf.rulePackRules')">
                  <el-cascader
                    v-model="rulePackPaths[pack.pack_id]"
                    :options="rulePackOptions(pack)"
                    :props="crsGroupCascaderProps"
                    show-checked-strategy="parent"
                    :disabled="crsFieldsOff || isReadOnly"
                    filterable
                    collapse-tags
                    collapse-tags-tooltip
                    :show-all-levels="false"
                    :placeholder="t('app.security.policies.waf.rulePackPlaceholder')"
                    style="width: 100%"
                  />
                  <FormNote block scope="field"><p>{{ t('app.security.policies.waf.managedRulePackTip') }}</p></FormNote>
                </el-form-item>
                <el-form-item :label="t('app.security.policies.waf.rulePackDetectionOnly')">
                  <el-switch v-model="rulePackDetectionOnly[pack.pack_id]" :disabled="crsFieldsOff || isReadOnly" />
                  <FormNote :text="t('app.security.policies.waf.rulePackDetectionOnlyTip')" />
                </el-form-item>
                <el-form-item :label="t('app.security.policies.waf.exclusionLabel')">
                  <RuleExclusionEditor
                    v-model:rows="rulePackExclusions[pack.pack_id]"
                    :ip-lists="customIpLists"
                    combined-scopes
                    :disabled="crsFieldsOff || isReadOnly"
                  >
                    <template #target="{ row }">
                      <el-select
                        v-model="row.target"
                        class="exclusion-target-select"
                        filterable
                        :disabled="crsFieldsOff || isReadOnly"
                        :placeholder="t('app.security.policies.waf.rulePackExclusionRulePlaceholder')"
                      >
                        <el-option v-for="meta in pack.rules" :key="meta.rule_id" :label="`${meta.rule_id} — ${rulePackRuleName(meta)}`" :value="meta.rule_id">
                          <div class="rule-pack-rule-option">
                            <span>{{ meta.rule_id }} — {{ rulePackRuleName(meta) }}</span>
                            <StatusTag v-if="meta.status === 'canary'" tone="warning">{{ t('app.security.policies.waf.canaryTag') }}</StatusTag>
                          </div>
                        </el-option>
                      </el-select>
                    </template>
                  </RuleExclusionEditor>
                </el-form-item>
              </template>
            </template>
            <!-- 分区 3 · 响应检查：两个开关都带字段级说明（行内），不再混入其它区的长文。 -->
            <DialogSectionHeader :title="`${t('app.security.policies.waf.checkResponseBody')} / ${t('app.security.policies.waf.logRequestBody')}`" />
            <el-form-item :label="t('app.security.policies.waf.checkResponseBody')">
              <el-switch v-model="form.waf_check_response" :disabled="crsFieldsOff || isReadOnly" />
              <FormNote :text="t('app.security.policies.waf.checkResponseBodyTip')" />
            </el-form-item>
            <el-form-item :label="t('app.security.policies.waf.logRequestBody')">
              <el-switch v-model="form.log_request_body" :disabled="isReadOnly || form.mode === 'off'" />
              <FormNote :text="t('app.security.policies.waf.logRequestBodyTip')" />
              <!-- 字段级纯文本提醒（§27.36）：开启后记录请求体 -->
              <FormNote v-if="form.log_request_body" block scope="field" tone="warning"><p>{{ t('app.security.policies.waf.logRequestBodyWarn') }}</p></FormNote>
            </el-form-item>

            <!-- 分区 4 · 自定义规则与排除：排除口径挂在排除项下、自定义规则入口挂在自定义规则下。 -->
            <DialogSectionHeader :title="`${t('app.security.policies.waf.customRulesLabel')} / ${t('app.security.policies.waf.exclusionLabel')}`" />
            <el-form-item :label="t('app.security.policies.waf.exclusionLabel')" for="radio---11">
              <input type="text" id="radio---11" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <div class="exclusion-body">
              <RuleExclusionEditor
                v-model:rows="crsExcludedRows"
                :ip-lists="customIpLists"
                :disabled="exclusionFieldsOff || isReadOnly"
                :max-rows="CRS_EXCLUDED_MAX_ROWS"
              >
                <template #target="{ row }">
                  <el-autocomplete
                    v-model="row.target"
                    :fetch-suggestions="fetchExclusionSuggestions"
                    size="small"
                    clearable
                    :disabled="exclusionFieldsOff || isReadOnly"
                    popper-class="crs-rule-popper"
                    :placeholder="t('app.security.policies.waf.exclusionSearchPlaceholder')"
                    class="exclusion-target-select"
                  >
                    <template #default="{ item }">
                      <div class="crs-rule-suggestion" :title="`${item.value} — ${item.fullMsg}`">
                        <span class="crs-rule-suggestion-id">{{ item.value }}</span>
                        <span class="crs-rule-suggestion-desc">{{ t('app.security.policies.waf.suggestionDesc', { label: item.label, file: item.file }) }}</span>
                      </div>
                    </template>
                  </el-autocomplete>
                  <StatusTag
                    v-if="exclusionRowGhostLabel(row.target) !== ''"
                    tone="info"
                    class="exclusion-target-ghost"
                    :title="exclusionRowGhostTitle(row.target)"
                    :closable="!exclusionFieldsOff && !isReadOnly"
                    :disable-transitions="true"
                    @close="row.target = ''"
                  >{{ exclusionRowGhostLabel(row.target) }}</StatusTag>
                  <el-tooltip
                    v-if="exclusionRowConflict(row as CrsExcludedRow)"
                    :content="exclusionRowConflict(row as CrsExcludedRow)"
                    placement="top"
                    :show-after="200"
                  >
                    <el-icon class="exclusion-conflict-icon"><WarningFilled /></el-icon>
                  </el-tooltip>
                </template>
              </RuleExclusionEditor>
              </div>
              <!-- 排除口径（有条目时；空态自带引导文案，不重复）+ 拦截评估排除与规则组冲突提醒：排除项字段的字段级说明 -->
              <FormNote v-if="crsExcludedRows.length > 0 || blockingEvalExclusionAlert" block scope="field">
                <p v-if="crsExcludedRows.length > 0">{{ t('app.security.policies.waf.exclusionTableTip') }}</p>
                <p v-if="blockingEvalExclusionAlert"><FormNote tone="warning" :text="t('app.security.policies.waf.blockingEvalWarn')" /></p>
              </FormNote>
            </el-form-item>
            <el-form-item :label="t('app.security.policies.waf.customRulesLabel')">
              <el-select v-model="selectedCustomRules" :disabled="form.mode === 'off'" multiple filterable :placeholder="t('app.security.policies.waf.customRulesPlaceholder')" style="width: 100%">
                <el-option v-for="rule in allCustomRules" :key="rule.id" :label="rule.name" :value="rule.id" />
              </el-select>
              <FormNote block scope="field">
                <p>{{ t('app.security.policies.waf.customRulesTip') }}<AccessibleLink type="primary" @click="goToCustomRulesPage">{{ t('app.security.policies.common.goCreateEdit') }}</AccessibleLink></p>
              </FormNote>
            </el-form-item>
          </el-form>
        </div>
        <!-- Step 2: IP 访问控制 -->
        <div v-show="currentStep === WIZARD_STEP.IP_ACL" class="step-content">
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <DialogSectionHeader :title="t('app.security.policies.acl.divider')" />
            <el-form-item :label="t('app.security.policies.common.enableLabel')">
              <el-switch v-model="form.ip_acl_enabled" />
            </el-form-item>
              <template v-if="form.ip_acl_enabled">
                <!-- 单选说明右置（2026-11-30 用户裁定：说明下沉到字段级）：模式口径紧贴单选组；
                     历史绕过模式的口径同样跟在单选组后。 -->
              <el-form-item :label="t('app.security.policies.common.modeLabel')" for="radio---12">
                <input type="text" id="radio---12" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
                <el-radio-group v-model="form.ip_acl_mode" :aria-label="t('app.security.policies.acl.modeAria')">
                  <el-radio value="deny">{{ t('app.security.policies.acl.modeDeny') }}</el-radio>
                  <el-radio value="allow">{{ t('app.security.policies.acl.modeAllow') }}</el-radio>
                  <!-- 历史 绕过 策略仅作展示，不再提供新选 -->
                  <el-radio v-if="form.ip_acl_mode === '绕过'" value="绕过">{{ t('app.security.policies.acl.modeBypass') }}</el-radio>
                </el-radio-group>
              <FormNote v-if="aclListTip" :text="aclListTip" />
              </el-form-item>
              <el-form-item :label="aclListLabel">
                <div class="acl-inline-row">
                  <el-select v-model="ipACLList" multiple filterable allow-create default-first-option :placeholder="t('app.security.policies.common.ipEntryPlaceholder')" class="acl-inline-select" />
                  <el-button size="default" v-if="!isReadOnly" link type="primary" class="acl-extract-btn" :disabled="ipACLList.length === 0" @click="openExtractDialog('acl')">{{ t('app.security.policies.common.extractAsList') }}</el-button>
                </div>
              </el-form-item>
              <el-form-item :label="t('app.security.policies.common.refListLabel')">
                <el-select v-model="ipACLListRefs" multiple filterable :placeholder="t('app.security.policies.common.refListPlaceholder')" style="width: 100%">
                  <el-option-group v-if="form.ip_acl_mode === 'deny' && builtinIpLists.length > 0" :label="t('app.security.policies.common.groupBuiltin')">
                  <el-option v-for="l in builtinIpLists" :key="l.id" :label="builtinListOptionLabel(l)" :value="l.id" :disabled="isLazyAddressList(l) && !lazyAddressSelectable" />
                </el-option-group>
                <el-option-group v-if="form.ip_acl_mode === 'deny' && crawlerIpLists.length > 0" :label="t('app.security.policies.common.groupCrawler')">
                  <el-option v-for="l in crawlerIpLists" :key="l.id" :label="builtinListOptionLabel(l)" :value="l.id" />
                </el-option-group>
                <el-option-group v-if="customIpLists.length > 0" :label="t('app.security.policies.common.groupCustom')">
                  <el-option v-for="l in customIpLists" :key="l.id" :label="t('app.security.policies.common.listWithNameCount', { name: presetName(l), count: l.entry_count })" :value="l.id" />
                </el-option-group>
                </el-select>
                <!-- 引用口径说明与条数合计挂在「引用名单」字段下：整宽控件 → 自动下置为整宽块 -->
                <FormNote :text="t('app.security.policies.acl.refTip')" />
                <FormNote v-if="showAclRefHint" tone="warning" :text="aclRefHint" />
              </el-form-item>
              <!-- 访问控制区地址级冲突实时警告（本区条目：ACL 列表 + 黑名单）：
                   分区级纯文本提醒（§27.36），el-form 直接子级，不包字段壳。 -->
              <FormNote v-if="aclSectionAlert" block tone="warning"><p>{{ aclSectionAlert }}</p></FormNote>
              </template>
            <!-- 区域之间不画分隔线（2026-12-20 用户裁定：向导各步骤统一去线），靠分区标题与标题上间距分界。 -->
            <DialogSectionHeader :title="t('app.security.policies.geo.divider')" />
            <el-form-item :label="t('app.security.policies.common.enableLabel')">
              <!-- 开关即生效状态：关闭提交 geoip_mode='off'（后端零发射），名单
                   保留不清单（重开即复用）；从 off 重开时控制模式回落 deny。 -->
              <el-switch v-model="form.geoip_enabled" @change="onGeoipEnabledChange" />
              <!-- 开关说明贴在同一行（2026-11-26 用户裁定：启用开关与其描述间距过大——
                   旧实现把它放成下一条 form-item，空出一整行）；IPv6 库两态口径不变。 -->
              <!-- 长口径说明（两句话、含 IPv4/IPv6 与拦截模式分支）：语义上就是块说明，
                   强制下置整宽块——行内只允许单行（§27.32），长句在行内会被挤成 2 行并
                   压到步骤底部按钮（D-1/D-3/D-5 实测）。 -->
              <FormNote hint-layout="below" :text="t(geoV6Enabled ? 'app.security.policies.geo.ipv6Note' : 'app.security.policies.geo.ipv4Note')" />
            </el-form-item>
              <template v-if="form.geoip_enabled">
              <el-form-item :label="t('app.security.policies.common.modeLabel')" for="radio---13">
                <input type="text" id="radio---13" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
                <el-radio-group v-model="form.geoip_mode" :aria-label="t('app.security.policies.geo.modeAria')">
                  <el-radio value="deny">{{ t('app.security.policies.geo.modeDeny') }}</el-radio>
                  <el-radio value="allow">{{ t('app.security.policies.geo.modeAllow') }}</el-radio>
                </el-radio-group>
              </el-form-item>
              <el-form-item :label="t('app.security.policies.geo.regionLabel')">
                <!-- （用户裁决）：区域精确到市——省级联选择；只选省 =
                     整省生效（存量语义），展开选市 = 省+市联合匹配（省/市 形态）。
                     v2.3.7 修正：独立「海外」一级叶子取消——「海外国家」父节点
                     可勾选，勾选 = 全部海外（解析失败/IPv6 兜底哨兵 ∪ 全部
                     已解析国名）；展开按国家粒度勾选，标签中文、提交英文国名。 -->
                <el-cascader
                  v-model="geoipCountries"
                  :options="regionCascaderOptions"
                  :props="{ multiple: true, checkStrictly: true, emitPath: false }"
                  filterable
                  clearable
                  :placeholder="t('app.security.policies.geo.regionPlaceholder')"
                  style="width: 100%"
                />
                <!-- 区域解析口径挂在「区域选择」下（整宽控件 → 下置整宽块）；加载失败带重试 -->
                <FormNote :text="t('app.security.policies.geo.regionTip')" />
                <FormNote v-if="regionsError" block scope="field" tone="error">
                  <p>{{ t('app.security.policies.geo.loadFailed') }} <AccessibleLink type="primary" size="small" @click="fetchRegions">{{ t('app.security.policies.common.retry') }}</AccessibleLink></p>
                </FormNote>
              </el-form-item>
              <!-- v2.3.8 爬虫豁免（方案 B）：已验证搜索引擎/AI 爬虫跳过地域拦截。
                   验证=UA+PTR 双跳（360=官方 IP 段），伪装 UA 独立记「爬虫伪装」事件。 -->
              <el-form-item :label="t('app.security.policies.geo.crawlerLabel')">
                <el-switch v-model="form.geoip_crawler_exempt" />
                <template v-if="form.geoip_crawler_exempt">
                  <el-checkbox-group v-model="form.geoip_crawler_engines" style="margin-left: 12px">
                    <el-checkbox v-for="e in crawlerEngineOptions" :key="e.id" :value="e.id">{{ e.name }}</el-checkbox>
                  </el-checkbox-group>
                </template>
                <!-- 爬虫验证规则与「空选=全豁免」警示挂在「爬虫豁免」字段下（警示只在开启豁免且未勾选时出现） -->
                <FormNote block scope="field">
                  <p>{{ t('app.security.policies.geo.crawlerTip') }}</p>
                  <p v-if="form.geoip_crawler_exempt && form.geoip_crawler_engines.length === 0"><FormNote tone="warning" :text="t('app.security.policies.geo.crawlerNoneWarn')" /></p>
                </FormNote>
              </el-form-item>
              </template>
          </el-form>
        </div>
        <!-- 阶段 2 · CC 防护：突刺/4xx/多UA 触发、人机挑战与豁免（配额限流已下线）。
             版式（DESIGN_SPEC §27.32，2026-11-26 第四轮用户裁定）：防护模式 / 触发后动作
             升级为带彩条的分区标题（DialogSectionHeader），标题下的单选组左缘与标题同缘
             ——不再挂在 144px 标签列之后右移；控件无可视 label 时以 aria-label 承担可访问
             名称（不重复分区标题）。右上「将应用于 N 条已关联规则」提示撤销（关联规则步骤
             已有同一信息）。分区之间不画分隔线（2026-12-20 用户裁定），靠分区标题与标题上间距分界。 -->
        <div v-show="currentStep === WIZARD_STEP.CC && typeAllowsCC" class="step-content cc-step">
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <!-- 分区 1 · 防护模式（三档单选，消灭「智能触发 vs CC检测开关」重复）：
                 none=off / always=force（恒挑战）/ anomaly=auto+检测开（阈值触发）。 -->
            <DialogSectionHeader :title="t('app.security.policies.human.whenLabel')" />
            <!-- 与阶段 3「WAF 检测模式」同形（2026-12-19 用户裁定）：单选组不套字段壳，左缘=标题左缘，
                 可访问名由 aria-label 承担；说明见单选组下方的说明块。 -->
            <div class="mode-choice-row">
              <el-radio-group class="cc-choice-group" :model-value="ccIntervention" :aria-label="t('app.security.policies.human.whenLabel')" @update:model-value="onInterventionChange">
                <el-radio value="none">{{ t('app.security.policies.human.whenNone') }}</el-radio>
                <el-radio value="always">{{ t('app.security.policies.human.whenAlways') }}</el-radio>
                <el-radio value="anomaly">{{ t('app.security.policies.human.whenAnomaly') }}</el-radio>
              </el-radio-group>
            </div>
            <!-- 说明随所选选项变化，落在单选组下方、与选项同左缘：一句只说当前这一档。 -->
            <FormNote block><p>{{ ccModeNote }}</p></FormNote>
              <template v-if="ccIntervention !== 'none'">
              <!-- 分区 2/3 · 统计口径 + 触发条件：仅「智能触发」展开（always=force 恒挑战，阈值不参与）。 -->
              <template v-if="ccIntervention === 'anomaly'">
                <!-- 推荐配置：按站点规模一键填入下方六个条件；集群各节点分别计数，
                     个数 / 速率类推荐值按节点数均摊。 -->
                <DialogSectionHeader :title="t('app.security.policies.human.ccPresetSection')" />
                <el-form-item :label="t('app.security.policies.human.ccProfileLabel')">
                  <el-select v-model="ccProfile" style="width: var(--form-control-w-mid)">
                    <el-option value="custom" :label="t('app.security.policies.human.ccProfileCustom')" disabled />
                    <el-option value="personal" :label="t('app.security.policies.human.ccProfilePersonal')" />
                    <el-option value="business" :label="t('app.security.policies.human.ccProfileBusiness')" />
                    <el-option value="heavy" :label="t('app.security.policies.human.ccProfileHeavy')" />
                    <el-option value="api" :label="t('app.security.policies.human.ccProfileApi')" />
                  </el-select>
                  <FormNote :text="t('app.security.policies.human.ccProfileTip')" />
                </el-form-item>
                <el-form-item :label="t('app.security.policies.human.ccNodesLabel')">
                  <el-input-number v-model="ccPresetNodes" :min="1" :max="999" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote :text="t('app.security.policies.human.ccNodesTip')" />
                </el-form-item>
                <DialogSectionHeader :title="t('app.security.policies.human.ccScopeSection')" />
                <!-- 统计口径：四项触发条件共用的两个参数，本身不是触发条件（DS-CC-3）。
                     单位写在说明开头，不放进输入框（与其它数值项同一形态）。 -->
                <el-form-item :label="t('app.security.policies.human.ccWindowLabel')">
                  <el-input-number v-model="form.cc_rps_window" :min="1" :max="3600" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote :text="t('app.security.policies.human.ccWindowTip')" />
                </el-form-item>
                <el-form-item :label="t('app.security.policies.human.ccMinReqLabel')">
                  <el-input-number v-model="form.cc_min_requests" :min="5" :max="500" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote :text="t('app.security.policies.human.ccMinReqTip')" />
                </el-form-item>
                <DialogSectionHeader :title="t('app.security.policies.human.ccCondSection')" />
                <!-- 触发条件：四项任一命中即执行触发后动作；每行只说本行规则，
                     填 0 / 关闭时说明改为已关闭并提示如何开启（DS-CC-3）。 -->
                <el-form-item :label="t('app.security.policies.human.ccRpsLabel')">
                  <el-input-number v-model="form.cc_rps_limit" :min="1" :max="100000" controls-position="right" style="width: var(--form-control-w-short)" />
                  <!-- 单位 + 窗口内预算：请求速率的字段说明，与其它触发条件同形（行内，放不下才下置）；
                       取值参考由上方推荐配置承担 -->
                  <FormNote :text="t('app.security.policies.human.ccRpsExplain', { sec: form.cc_rps_window, total: ccWindowBudget(form.cc_rps_limit, form.cc_rps_window) })" />
                </el-form-item>
                <el-form-item :label="t('app.security.policies.human.cc4xxLabel')">
                  <el-input-number v-model="form.cc_4xx_ratio" :min="0" :max="100" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote v-if="(form.cc_4xx_ratio ?? 0) > 0" :text="t('app.security.policies.human.cc4xxTip', { min: form.cc_min_requests })" />
                  <FormNote v-else :text="t('app.security.policies.human.cc4xxOffTip')" />
                </el-form-item>
                <el-form-item :label="t('app.security.policies.human.cc4xxCountLabel')">
                  <el-input-number v-model="form.cc_4xx_count" :min="0" :max="500" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote v-if="(form.cc_4xx_count ?? 0) > 0" :text="t('app.security.policies.human.cc4xxCountTip')" />
                  <FormNote v-else :text="t('app.security.policies.human.cc4xxCountOffTip')" />
                </el-form-item>
                <el-form-item :label="t('app.security.policies.human.ccSessionLabel')">
                  <el-switch v-model="form.cc_session_anomaly" />
                  <template v-if="form.cc_session_anomaly">
                    <el-input-number v-model="form.cc_session_ua_threshold" :min="1" :max="100" controls-position="right" style="width: var(--form-control-w-short); margin-left: var(--form-note-gap)" />
                    <FormNote :text="t('app.security.policies.human.ccSessionTip', { min: form.cc_min_requests })" />
                  </template>
                  <FormNote v-else :text="t('app.security.policies.human.ccSessionOffTip')" />
                </el-form-item>
                <!-- 或关系覆盖四项条件，不属于单个字段：本分区唯一说明块，放在字段之后 -->
                <FormNote block><p>{{ t('app.security.policies.human.ccEvalTip') }}</p></FormNote>
              </template>
              <!-- 分区 3 · 触发后动作：三档单选（与「防护模式」正交）；验证方式降为
                   challenge 子参数，动作选项不再含「滑块/JS」字样；force 恒挑战，选择器隐藏。 -->
              <DialogSectionHeader :title="t('app.security.policies.human.actionLabel')" />
          <!-- 同上：单选组不套字段壳（与 WAF 检测模式同形）；说明是覆盖整个分区的整段规则，
               作为分区级说明块放在单选组之后、与标题同左缘（§27.36，dialogFormRhythm R2 每分区一条）。 -->
          <div v-if="ccIntervention === 'anomaly'" class="mode-choice-row">
            <el-radio-group class="cc-choice-group" v-model="form.cc_trigger_action" :aria-label="t('app.security.policies.human.actionLabel')">
              <el-radio value="challenge">{{ t('app.security.policies.human.actionChallenge') }}</el-radio>
              <el-radio value="queue">{{ t('app.security.policies.human.actionQueue') }}</el-radio>
              <el-radio value="reject">{{ t('app.security.policies.human.actionReject') }}</el-radio>
            </el-radio-group>
          </div>
          <FormNote block>
            <!-- 动作含义、响应页面去向、反复命中的后果合成一段（同一主题不拆多段）。 -->
            <p>
              {{ ccIntervention === 'anomaly' ? t('app.security.policies.human.actionTip') : t('app.security.policies.human.alwaysChallengeTip') }}
              <template v-if="ccIntervention === 'anomaly'">{{ t('app.security.policies.human.autobanLinkTip') }}<AccessibleLink type="primary" @click="goToAutobanConfig">{{ t('app.security.policies.human.autobanLinkLabel') }}</AccessibleLink></template>
            </p>
          </FormNote>
          <!-- challenge 子参数：验证方式 + 有效期（仅有效动作=challenge 时显示）。 -->
              <template v-if="ccEffectiveActionValue === 'challenge'">
                <el-form-item :label="t('app.security.policies.human.typeLabel')">
                  <el-radio-group v-model="form.human_verify_type" class="cc-choice-group">
                    <el-radio value="slider">{{ t('app.security.policies.human.typeSlider') }}</el-radio>
                    <el-radio value="js">{{ t('app.security.policies.human.typeJs') }}</el-radio>
                  </el-radio-group>
                </el-form-item>
                <el-form-item :label="t('app.security.policies.human.ttlLabel')">
                  <el-input-number v-model="form.human_verify_ttl" :min="1" :max="1440" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote :text="t('app.security.policies.human.ttlTip')" />
                </el-form-item>
              </template>
              <!-- queue 子参数：等待秒数。 -->
              <el-form-item v-if="ccEffectiveActionValue === 'queue'" :label="t('app.security.policies.human.ccQueueWaitLabel')">
                <el-input-number v-model="form.cc_queue_wait_sec" :min="0" :max="300" controls-position="right" style="width: var(--form-control-w-short)" />
                <FormNote :text="t('app.security.policies.human.ccQueueWaitTip', { sec: form.cc_rps_window })" />
              </el-form-item>
              <!-- 豁免路径：只跳过人机挑战，其后的 WAF/IP 检查照常；作为「触发后动作」分区的最后一个字段，
                   分区之间不画分隔线（2026-12-20 用户裁定）。 -->
              <el-form-item :label="t('app.security.policies.human.exemptPathsLabel')">
                <el-select v-model="form.human_exempt_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.policies.human.exemptPathsTip')" style="width: 100%" />
                <FormNote block scope="field"><p>{{ t('app.security.policies.human.exemptIpGuide') }}</p></FormNote>
              </el-form-item>
              </template>
          </el-form>
        </div>

        <!-- Response security headers: independent standard-header and CSP steps. -->
        <div v-show="currentStep === WIZARD_STEP.STANDARD_HEADERS" class="step-content">
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <DialogSectionHeader :title="t('app.security.policies.responseHeaders.stepStandard')" />
            <el-form-item :label="t('app.security.policies.common.enableLabel')">
              <el-switch
                :model-value="responseHeadersEnabled"
                @change="(value: string | number | boolean) => onResponseHeadersEnabledChange(value === true)"
              />
              <FormNote block scope="field"><p>{{ t('app.security.policies.responseHeaders.enableNote') }}</p></FormNote>
            </el-form-item>
            <template v-if="responseBaselineMode !== 'off'">
              <el-form-item :label="t('app.security.policies.responseHeaders.xctoLabel')">
                <el-radio-group v-model="form.response_headers_x_content_type_options" :aria-label="t('app.security.policies.responseHeaders.xctoLabel')">
                  <el-radio value="off">{{ t('app.security.policies.responseHeaders.xctoOff') }}</el-radio>
                  <el-radio value="nosniff">{{ t('app.security.policies.responseHeaders.xctoNosniffName') }}</el-radio>
                </el-radio-group>
                <FormNote v-if="form.response_headers_x_content_type_options === 'nosniff'" :text="t('app.security.policies.responseHeaders.xctoNosniffDesc')" />
              </el-form-item>
              <el-form-item :label="t('app.security.policies.responseHeaders.referrerLabel')">
                <el-select v-model="form.response_headers_referrer_policy" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.policies.responseHeaders.referrerLabel')">
                  <el-option value="off" :label="t('app.security.policies.responseHeaders.referrerOff')" />
                  <el-option value="strict-origin-when-cross-origin" :label="t('app.security.policies.responseHeaders.referrerRecommendedName')" />
                  <el-option value="no-referrer" :label="t('app.security.policies.responseHeaders.referrerNoneName')" />
                </el-select>
                <FormNote v-if="referrerOptionDesc" :text="t(referrerOptionDesc)" />
              </el-form-item>
              <el-form-item :label="t('app.security.policies.responseHeaders.frameLabel')">
                <el-radio-group v-model="form.response_headers_x_frame_options" :aria-label="t('app.security.policies.responseHeaders.frameLabel')">
                  <el-radio value="off">{{ t('app.security.policies.responseHeaders.frameOff') }}</el-radio>
                  <el-radio value="DENY">{{ t('app.security.policies.responseHeaders.frameDenyName') }}</el-radio>
                  <el-radio value="SAMEORIGIN">{{ t('app.security.policies.responseHeaders.frameSameOriginName') }}</el-radio>
                </el-radio-group>
                <FormNote v-if="frameOptionDesc" :text="t(frameOptionDesc)" />
              </el-form-item>
              <DialogSectionHeader :title="t('app.security.policies.responseHeaders.hstsLabel')" />
              <el-form-item :label="t('app.security.policies.responseHeaders.hstsLabel')">
                <el-switch
                  :model-value="form.response_headers_hsts_enabled"
                  @change="(value: string | number | boolean) => onResponseHSTSEnabledChange(value === true)"
                />
                <FormNote :text="t('app.security.policies.responseHeaders.hstsRisk')" />
              </el-form-item>
              <template v-if="form.response_headers_hsts_enabled">
                <el-form-item :label="t('app.security.policies.responseHeaders.hstsMaxAge')">
                  <el-input-number v-model="form.response_headers_hsts_max_age" :min="0" :max="63072000" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote block scope="field"><p>{{ t('app.security.policies.responseHeaders.hstsMaxAgeNote') }}</p></FormNote>
                </el-form-item>
                <el-form-item :label="t('app.security.policies.responseHeaders.hstsInclude')">
                  <el-switch v-model="form.response_headers_hsts_include_subdomains" />
                  <FormNote :text="t('app.security.policies.responseHeaders.hstsIncludeRisk')" />
                </el-form-item>
              </template>
            </template>
          </el-form>
        </div>
        <div v-show="currentStep === WIZARD_STEP.CONTENT_SECURITY" class="step-content">
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <DialogSectionHeader :title="t('app.security.policies.responseHeaders.stepContent')" />
            <!-- 标准安全头未启用时本步骤只有一句说明；启用后作用范围说明随管理模式开关显示（ResponseSecurityCSP）。 -->
            <FormNote v-if="responseBaselineMode === 'off'" block><p>{{ t('app.security.policies.responseHeaders.contentDisabledNote') }}</p></FormNote>
            <ResponseSecurityCSP
              v-if="responseBaselineMode !== 'off'"
              :response_headers_csp_mode="form.response_headers_csp_mode"
              v-model:response_headers_csp_value="form.response_headers_csp_value"
              v-model:response_headers_csp_template="form.response_headers_csp_template"
              v-model:response_headers_csp_config="form.response_headers_csp_config"
              :disabled="formFrozen"
              @update:response_headers_csp_mode="onResponseCSPModeChange"
              @frame-ancestors-guidance="onFrameAncestorsGuidance"
            />
          </el-form>
        </div>

        <!-- Step 4: 关联规则（2026-11-26 用户裁定：内容左对齐满宽，不再挂在 144px
             标签列之后只占右侧；分区标题用既有「关联规则」词条） -->
        <div v-show="currentStep === WIZARD_STEP.BINDINGS" class="step-content">
          <DialogSectionHeader :title="t('app.security.policies.step.bindings')" />
          <div class="bindings-step-body">
              <div class="rule-bind-field">
                <div class="rule-picker-trigger" role="button" tabindex="0" :class="{ 'is-locked': isReadOnly }" @click="!isReadOnly && openRulePicker()" @keydown.enter.prevent="activateOnce($event, () => !isReadOnly && openRulePicker())" @keydown.space.prevent="activateOnce($event, () => !isReadOnly && openRulePicker())">
                  <span :class="{ 'rule-picker-placeholder': boundRules.length === 0 }">{{ boundRules.length > 0 ? t('app.security.policies.common.selectedCount', { n: boundRules.length }) : t('app.security.policies.bind.pickPlaceholder') }}</span>
                  <el-icon class="rule-picker-arrow"><ArrowDown /></el-icon>
                </div>
                <!-- TCP 规则提示：与下方行首协议标签同左缘（卡片边框 1 + 内边距 12）、
                     12px warning、与列表间距 4（2026-11-26 用户裁定：原先不同左缘且无间距）。 -->
                <div v-if="hasTcpBoundRule" class="tcp-warn-note" role="note">{{ t('app.security.policies.bind.tcpWarn') }}</div>
                <div v-if="boundRuleRows.length > 0" class="bound-rule-list">
                  <div v-for="row in boundRuleRows" :key="row.caddyId" class="bound-rule-row">
                    <div class="bound-rule-head">
                      <StatusTag v-if="row.protocol === 'tcp'" class="proto-tcp-tag rule-proto-badge" tone="info">TCP</StatusTag>
                      <StatusTag v-else tone="primary" class="rule-proto-badge">HTTP</StatusTag>
                      <span class="bound-rule-name" :title="boundRuleTitle(row)">{{ row.name }}</span>
                      <!-- 策略顺序=执行序（用户裁定）：上移/下移调整本策略在该规则绑定链中的
                           位置，只暂存（bindingOrderEdits），随「保存」按新序整链提交；
                           与页面显示无关（拦截页按触发策略归因，见拦截页步骤注记）。 -->
                      <span class="bound-rule-order">
                        <StatusTag v-if="editorPolicyType !== 'response_headers' && bindingOrderPending(row.caddyId)" tone="primary" disable-transitions class="bound-rule-order-tag">{{ t('app.security.policies.bind.orderPending') }}</StatusTag>
                        <el-button v-if="!isReadOnly && editorPolicyType !== 'response_headers'" size="small" link :disabled="saving || !canMoveSelf(row.caddyId, -1)" @click="moveSelfInChain(row.caddyId, -1)">{{ t('app.security.policies.common.moveUp') }}</el-button>
                        <el-button v-if="!isReadOnly && editorPolicyType !== 'response_headers'" size="small" link :disabled="saving || !canMoveSelf(row.caddyId, 1)" @click="moveSelfInChain(row.caddyId, 1)">{{ t('app.security.policies.common.moveDown') }}</el-button>
                      </span>
                      <el-button v-if="!isReadOnly" size="small" link type="danger" class="bound-rule-remove" @click="removeBoundRule(row.caddyId)">{{ t('app.security.policies.common.remove') }}</el-button>
                    </div>
                    <!-- 完整绑定链（执行序，1-based 序号）+ 本策略落点：顺序即保存后的执行序
                         （阶段 0 信任恒先于拦截判定，固定在前）。每条规则的拦截页生效状态
                         统一展示在「拦截页面」配置项说明区。 -->
                    <div class="bound-rule-chain">
                      <span
                        v-for="(entry, idx) in row.chain"
                        :key="entry.policyId ?? 'self'"
                        class="binding-order-chip"
                        :class="['stage-' + chainEntryStageKey(entry), { 'is-self': entry.isSelf, 'is-disabled': !entry.enabled }]"
                      >{{ chainChipText(entry, idx) }}</span>
                    </div>
                  </div>
                </div>
                <!-- 纯文本说明块（§27.36）：性能提醒（条件出现）+ 归属顺序说明 + 归属汇总行
                     （单源派生：逐条整句收敛为一条汇总）。 -->
                <FormNote block>
                  <template v-if="editorPolicyType === 'response_headers'">
                    <p>{{ t('app.security.policies.responseHeaders.bindingTip') }}</p>
                    <p v-if="form.response_headers_hsts_enabled"><FormNote tone="warning" :text="t('app.security.policies.responseHeaders.bindingHstsTls')" /></p>
                    <p v-if="form.response_headers_x_frame_options === 'SAMEORIGIN'"><FormNote tone="warning" :text="t('app.security.policies.responseHeaders.frameSameOriginRisk')" /></p>
                    <p v-if="form.response_headers_x_content_type_options === 'nosniff'"><FormNote tone="warning" :text="t('app.security.policies.responseHeaders.nosniffRisk')" /></p>
                  </template>
                  <template v-else>
                    <p v-if="boundRuleWarnPerf"><FormNote tone="warning" :text="t('app.security.policies.bind.perfWarn')" /></p>
                    <p>{{ t('app.security.policies.bind.orderNote') }}</p>
                  </template>
                  <p>{{ bindingsSummaryLine }}</p>
                </FormNote>
              </div>
          </div>
        </div>

        <!-- Step: 拦截页（阶段 1/2/3 策略可配；阶段 2 状态码恒 429——步内隐藏状态码项） -->
        <div v-show="currentStep === WIZARD_STEP.BLOCK_PAGE" class="step-content">
          <el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">
            <el-form-item :label="t('app.security.policies.bp.pageLabel')">
              <el-select v-model="form.block_page_id" :placeholder="t('app.security.policies.bp.pagePlaceholder')" style="width: var(--form-control-w-mid)">
                <el-option v-if="editorPolicyType !== 'stage2'" :value="0" :label="t('app.security.policies.bp.noPageDefault')" />
                <el-option v-for="p in ccFilteredBlockPages" :key="p.id" :label="pageLabel(p)" :value="p.id" />
              </el-select>
              <!-- 错误校验保留 form-item 内（is-error 换行体系）；归属汇总卡非 stage2 保留。 -->
              <FormNote v-if="challengePageMissingWidget" :text="t('app.security.policies.human.challengePageNeedsWidget')" tone="error" />
              <!-- 字段级说明（纯文本，§27.36）：challenge/queue=组件占位符提示；reject=纯拦截页提示；
                   未配页 / 管理链接提示——都解释「拦截页面」这一项的取值，挂在字段壳内。 -->
              <FormNote v-if="editorPolicyType === 'stage2' && ccEffectiveActionValue !== 'reject'" block scope="field">
                <p>{{ t(ccEffectiveActionValue === 'queue' ? 'app.security.policies.human.queuePageTip' : 'app.security.policies.human.challengePageTip') }} <code class="placeholder-code" v-text="challengePagePlaceholder" /></p>
              </FormNote>
              <FormNote v-if="editorPolicyType === 'stage2' && ccEffectiveActionValue === 'reject'" block scope="field">
                <p>{{ t('app.security.policies.human.rejectPageTip') }}</p>
              </FormNote>
              <FormNote v-if="!challengePageMissingWidget && form.block_page_id === 0" block scope="field">
                <p>{{ t('app.security.policies.bp.noPageTipDefault') }}</p>
              </FormNote>
              <FormNote v-if="!challengePageMissingWidget && form.block_page_id > 0" block scope="field">
                <p>{{ t('app.security.policies.bp.manageTip') }}<AccessibleLink type="primary" @click="goToBlockPagesPage">{{ t('app.security.policies.common.goCreateEdit') }}</AccessibleLink></p>
              </FormNote>
            </el-form-item>
            <!-- 阶段 2「无状态码项」的只读说明，与本步骤的配置提醒（所选页面已失效 / 当前配置
                 不会产生该阶段拦截）互斥，共用本分区唯一的分区级说明块名额（R2）。
                 归属汇总（已关联 N 条 / 兜底 / TCP 差异）只在“关联规则”步骤呈现
                 （2026-11-30 用户裁定：两步重复）。阶段 2 状态码/响应方式由处置动作语义决定
                 （challenge/queue=200、reject=429；响应自动匹配浏览器 HTML/API JSON），不提供选择器。 -->
            <FormNote v-if="editorPolicyType === 'stage2' || blockPageWarnings.length > 0" block>
              <p v-if="editorPolicyType === 'stage2'">{{ t('app.security.policies.human.ccStatusResponseNote') }}</p>
              <template v-else>
                <p v-for="line in blockPageWarnings" :key="line.text"><FormNote :tone="line.tone === 'warning' ? 'warning' : undefined" :text="line.text" /></p>
              </template>
            </FormNote>

            <el-form-item v-if="editorPolicyType !== 'stage2'" :label="t('app.security.policies.bp.statusLabel')">
              <el-select v-model="form.block_status_code" style="width: var(--form-control-w-short)" :disabled="form.block_page_id === 0">
                <el-option v-for="opt in STAGE_BLOCK_STATUS_OPTIONS" :key="opt.value" :value="opt.value" :label="opt.label" />
              </el-select>
              <FormNote :text="form.block_page_id === 0 ? t('app.security.policies.bp.statusTipNoPage') : t('app.security.policies.bp.statusTipDefault')" :tone="form.block_page_id === 0 ? 'warning' : undefined" />
            </el-form-item>

            <!-- 策略级响应方式：拦截页设置恒为双档（HTML + JSON），具体返回哪种在这里选。 -->
            <el-form-item v-if="editorPolicyType !== 'stage2'" :label="t('app.security.policies.bp.responseLabel')">
              <el-radio-group v-model="form.block_response_mode" :disabled="form.block_page_id === 0">
                <el-radio-button value="auto">{{ t('app.security.policies.bp.responseAuto') }}</el-radio-button>
                <el-radio-button value="html">{{ t('app.security.policies.bp.responseHtml') }}</el-radio-button>
                <el-radio-button value="json">{{ t('app.security.policies.bp.responseJson') }}</el-radio-button>
              </el-radio-group>
              <!-- 「自动」的判定口径（枚举请求头）是「拦截响应」字段的字段级说明：
                   贴在控件列左缘、用满剩余宽，不再孤立悬挂在步骤顶部（2026-11-26 用户裁定）。 -->
              <FormNote block scope="field">
                <p>{{ t('app.security.policies.bp.responseTip') }}</p>
              </FormNote>
            </el-form-item>
          </el-form>
        </div>

        <!-- Step: 配置预览（三阶段投影·策略视角——与规则侧流程抽屉共用 buildStageModel 投影） -->
        <div v-show="currentStep === WIZARD_STEP.PREVIEW" class="step-content">
          <div class="preview-meta">
              <span class="preview-meta-name">{{ form.name || '-' }}</span>
            <StatusTag :tone="policyTypeTone(editorPolicyType)">{{ POLICY_TYPE_LABELS[editorPolicyType] }}</StatusTag>
            <StatusTag :tone="boolTone(form.enabled)" effect="light">{{ form.enabled ? t('app.security.policies.status.enabled') : t('app.security.policies.status.disabled') }}</StatusTag>
              <span v-if="form.description" class="preview-meta-desc" :title="form.description">{{ form.description }}</span>
          </div>
          <section v-if="editorPolicyType === 'response_headers'" class="preview-stage-card preview-response-card">
            <DialogSectionHeader :title="t('app.security.policies.responseHeaders.previewTitle')" />
            <div class="dialog-panel">
              <div class="preview-policy-rows">
                <div v-for="header in responsePreviewRows" :key="header.name" class="preview-row">
                  <span class="preview-row-label">{{ header.name }}</span>
                  <span class="preview-row-detail" :title="header.status === 'unmanaged' ? t('app.security.policies.responseHeaders.previewUnmanaged') : header.value">
                    {{ header.status === 'unmanaged' ? t('app.security.policies.responseHeaders.previewUnmanaged') : header.value }}
                  </span>
                </div>
              </div>
              <FormNote block>
                <p v-if="form.response_headers_hsts_enabled"><FormNote tone="warning" :text="t('app.security.policies.responseHeaders.previewHstsTls')" /></p>
                <p>{{ t('app.security.policies.responseHeaders.previewFrameRisk') }}</p>
                <p v-if="form.response_headers_x_frame_options === 'SAMEORIGIN'"><FormNote tone="warning" :text="t('app.security.policies.responseHeaders.frameSameOriginRisk')" /></p>
                <p v-if="form.response_headers_x_content_type_options === 'nosniff'"><FormNote tone="warning" :text="t('app.security.policies.responseHeaders.nosniffRisk')" /></p>
              </FormNote>
            </div>
          </section>
          <div v-else class="preview-pipeline">
            <section
              v-for="stage in previewVisibleStages"
              :key="stage.stage"
              class="preview-stage-card"
              :class="{ 'is-disabled': !stage.enabled }"
>
              <DialogSectionHeader :title="stage.title" />
              <div class="dialog-panel">
                <div v-if="!stage.enabled" class="preview-stage-empty">{{ t('app.security.policies.common.notEnabled') }}</div>
                <template v-if="stage.enabled">
                  <div v-for="group in stage.groups" :key="group.key" class="preview-policy-rows">
                    <div v-for="row in group.rows" :key="row.label" class="preview-row">
                      <span class="preview-row-label">{{ row.label }}</span>
                      <span class="preview-row-detail" :title="row.detail">{{ row.detail }}</span>
                    </div>
                  </div>
                </template>
                <div v-if="stage.enabled && stage.footnote" class="preview-stage-footnote">{{ stage.footnote }}</div>
              </div>
            </section>
          </div>
          <!-- 影响范围与执行序：与上方阶段卡片同构（标题 + 键值行 + 脚注）。 -->
          <section class="preview-stage-card preview-bindings-card">
            <DialogSectionHeader :title="t('app.security.policies.preview.rulesTitle')" :description="boundRules.length > 0 ? t('app.security.policies.preview.rulesCount', { n: boundRules.length }) : t('app.security.policies.preview.rulesNone')" />
            <div class="dialog-panel">
              <div class="preview-policy-rows">
                <div class="preview-row">
                  <span class="preview-row-label">{{ t('app.security.policies.preview.scopeLabel') }}</span>
                  <span class="preview-row-detail">{{ boundRules.length > 0 ? t('app.security.policies.preview.scopeBound', { n: boundRules.length }) : t('app.security.policies.preview.scopeUnbound') }}</span>
                </div>
                <div v-if="editorPolicyType === 'response_headers' && boundRuleRows.length > 0" class="preview-row">
                  <span class="preview-row-label">{{ t('app.security.policies.responseHeaders.previewBoundRules') }}</span>
                  <span class="preview-row-detail">
                    <span v-for="rule in boundRuleRows" :key="rule.caddyId" class="preview-response-rule">
                      {{ rule.name }} · {{ rule.domain || '-' }}:{{ rule.listenPort }} · {{ rule.enableTls ? 'HTTPS' : 'HTTP' }}
                    </span>
                  </span>
                </div>
                <div v-if="orderEditedRules.length > 0" class="preview-row">
                  <span class="preview-row-label">{{ t('app.security.policies.preview.saveLabel') }}</span>
                  <span class="preview-row-detail">{{ t('app.security.policies.preview.orderUpdate', { n: orderEditedRules.length }) }}</span>
                </div>
              </div>
            </div>
          </section>
        </div>
      </div>

      <template #footer>
        <div class="wizard-footer">
          <el-button size="default" v-if="hasPreviousStep" :disabled="saving" @click="prevStep">
            <el-icon><ArrowLeft /></el-icon>{{ t('app.security.policies.common.prevStep') }}
          </el-button>
          <el-button size="default" v-if="hasNextStep" type="primary" :disabled="saving" @click="nextStep">
            {{ t('app.security.policies.common.nextStep') }}<el-icon><ArrowRight /></el-icon>
          </el-button>
          <el-button size="default" v-if="currentStep === WIZARD_STEP.PREVIEW" type="primary" :disabled="isReadOnly" :loading="saving" @click="handleSave">
              <span>{{ t('app.security.policies.common.savePolicy') }}</span><el-icon style="margin-left: 6px;"><Check /></el-icon>
          </el-button>
        </div>
      </template>
    </el-dialog>

    <!-- 关联规则选择器（分区标题 + 可滚动规则清单 → 分栏表单 760 档） -->
    <el-dialog v-model="rulePickerVisible" class="dlg-form" width="min(760px, 94vw)" append-to-body>
      <template #header>
        <DialogHeader :icon="Connection" :title="t('app.security.policies.picker.title')" />
      </template>
      <div class="rule-picker-toolbar">
        <el-input v-model="pickerSearch" :placeholder="t('app.security.policies.picker.searchPlaceholder')" clearable :prefix-icon="Search" class="rule-picker-search" />
        <!-- 协议筛选（默认 HTTP）：TCP（阶段 0/1）放开后候选混排，默认档保持既有 HTTP 选择视野 -->
        <el-select v-model="pickerProtoFilter" class="rule-picker-proto-filter" :aria-label="t('app.security.policies.picker.protoAria')">
          <el-option :label="t('app.security.policies.common.all')" value="all" />
          <el-option label="HTTP" value="http" />
          <el-option label="TCP" value="tcp" />
        </el-select>
      </div>
      <DialogSectionHeader :title="t('app.security.policies.picker.availableTitle')" />
      <div class="dialog-panel">
        <div class="rule-picker-header">
          <el-checkbox
            :model-value="pickerSelectAllChecked"
            :indeterminate="pickerSelectAllIndeterminate"
            :disabled="pickerSelectableRules.length === 0"
            @change="handlePickerSelectAll"
          >{{ t('app.security.policies.common.selectAll') }}</el-checkbox>
          <span class="rule-picker-header-meta">{{ t('app.security.policies.picker.filteredCount', { n: pickerFilteredRules.length }) }}</span>
        </div>
        <div class="rule-picker-list">
          <el-checkbox-group v-model="pickerSelected">
            <div v-for="rule in pickerFilteredRules" :key="rule.caddy_id" class="rule-picker-item">
              <!-- 协议徽标在行首（用户裁定：徽标与下方描述同缩进 16）；复选框只包名称/地址，
                   点名称仍可勾选。 -->
              <div class="rule-picker-main">
                <StatusTag v-if="rule.protocol === 'tcp'" class="proto-tcp-tag rule-picker-proto" tone="info">TCP</StatusTag>
                <StatusTag v-else tone="primary" class="rule-picker-proto">HTTP</StatusTag>
                <el-checkbox :value="rule.caddy_id" :disabled="pickerMeta(rule).blockReason !== ''">
                  <span class="rule-picker-name">{{ rule.name }}</span>
                  <span class="rule-picker-meta">{{ rule.domain || '-' }}:{{ rule.listen_port }}</span>
                </el-checkbox>
              </div>
              <!-- 每条候选规则展示当前绑定链（rank 序=执行序，1-based）与本策略落点；
                   后端必然拒绝的形态（绑定条数上限 / 阶段 2 CC 防护唯一门）在选择阶段
                   禁用并逐条说明原因——冲突在整批提交时会让本片全部失败。 -->
              <div class="rule-binding-preview" :class="{ 'is-empty': pickerMeta(rule).blockReason === '' && pickerMeta(rule).chain.length === 0 }">
                <span v-if="pickerMeta(rule).blockReason" class="rule-binding-limit">{{ pickerMeta(rule).blockReason }}</span>
                <template>
                  <div v-if="pickerMeta(rule).chain.length > 0" class="rule-binding-chips">
                    <span
                      v-for="(entry, idx) in pickerMeta(rule).chain"
                      :key="entry.policyId ?? 'self'"
                      class="binding-order-chip"
                      :class="['stage-' + chainEntryStageKey(entry), { 'is-self': entry.isSelf, 'is-disabled': !entry.enabled }]"
                    >{{ chainChipText(entry, idx) }}</span>
                  </div>
                  <!-- 阶段 0 排位语义：信任 IP 在任何策略判定前直达上游/进入检测，与绑定顺序无关。
                       落点提示独占一行、位于标签区下方（标签占满整行时不再与提示挤在一起） -->
                  <span v-if="editorPolicyType !== 'stage0' && editorPolicyType !== 'response_headers'" class="rule-binding-landing">{{ t('app.security.policies.picker.selfPos', { n: pickerMeta(rule).selfPos }) }}</span>
                </template>
              </div>
            </div>
          </el-checkbox-group>
          <EmptyState v-if="pickerFilteredRules.length === 0" :description="t('app.security.policies.picker.noMatch')" :image-size="60" />
        </div>
      </div>
      <template #footer>
        <div class="picker-footer">
          <span class="picker-count">{{ t('app.security.policies.common.selectedCount', { n: pickerSelected.length }) }}</span>
          <div class="picker-footer-buttons">
            <el-button size="default" :disabled="pickerSelected.length === 0" @click="pickerSelected = []">{{ t('app.security.policies.common.clear') }}</el-button>
            <el-button size="default" @click="rulePickerVisible = false">{{ t('app.security.policies.common.cancel') }}</el-button>
            <el-button size="default" type="primary" @click="confirmRulePicker">{{ t('app.security.policies.common.confirm') }}</el-button>
          </div>
        </div>
      </template>
    </el-dialog>

    <!-- 提取为名单：紧凑表单（名称 / 分类 = 中档 320）→ 480 档（标签 112 + 字段列 320） -->
    <el-dialog v-model="extractDialogVisible" class="dlg-form" width="min(480px, 94vw)" append-to-body :close-on-click-modal="false" :close-on-press-escape="!extracting" :show-close="!extracting">
      <template #header>
        <DialogHeader :icon="Document" :title="t('app.security.policies.extract.title')" :subtitle="t('app.security.policies.extract.subtitle')" />
      </template>
      <FormNote block><p>{{ t('app.security.policies.extract.note') }}</p></FormNote>
      <el-form label-position="left" label-width="auto" @submit.prevent>
        <el-form-item :label="t('app.security.policies.extract.sourceLabel')" for="extract-source-static">
          <input type="text" id="extract-source-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
          <span class="extract-source">{{ extractSide === 'acl' ? aclListLabel : t('app.security.policies.stage0.trustIpLabel') }}{{ t('app.security.policies.extract.inlineCount', { n: extractSourceEntries.length }) }}</span>
        </el-form-item>
        <el-form-item :label="t('app.security.policies.extract.nameLabel')" required>
          <el-input v-model="extractForm.name" :placeholder="t('app.security.policies.extract.namePlaceholder')" maxlength="50" show-word-limit />
        </el-form-item>
        <el-form-item :label="t('app.security.policies.extract.categoryLabel')">
          <el-select v-model="extractForm.category" allow-create filterable default-first-option :placeholder="t('app.security.policies.extract.categoryPlaceholder')" style="width: 100%">
            <el-option v-for="c in IP_LIST_CATEGORIES" :key="c" :label="ipListCategoryLabel(c)" :value="c" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="default" @click="extractDialogVisible = false" :disabled="extracting">{{ t('app.security.policies.common.cancel') }}</el-button>
        <el-button size="default" type="primary" :loading="extracting" @click="confirmExtract">{{ t('app.security.policies.extract.confirm') }}</el-button>
      </template>
    </el-dialog>

    <!-- 行级「绑定规则」：不经编辑器直接重置该策略绑定集（与规则页「安全」弹框共享同一组件） -->
    <SecurityBindingEditor
      v-model="bindRulesVisible"
      mode="policy"
      :policy-id="bindRulesPolicy?.id ?? null"
      :policy-name="bindRulesPolicy ? presetName(bindRulesPolicy) : ''"
      :policies="policies"
      :bindings="securityBindings"
      :rules="allRules"
      @saved="onBindRulesSaved"
    />
  </div>

    <!-- 默认策略弹框（第六轮交互裁定）：地址列表区前置 + 可折叠行（展开显
         用途/策略内容/引用列表）+ 行尾实时状态标签；结果态同构复用行布局。 -->
    <el-dialog
      v-model="defaultsVisible"
      class="dlg-form"
      width="min(760px, 94vw)"
      :close-on-click-modal="false"
      :close-on-press-escape="!defaultsRunning"
      :show-close="!defaultsRunning"
>
      <template #header>
        <DialogHeader :icon="MagicStick" :title="t('app.security.policies.defaults.title')" :subtitle="t('app.security.policies.defaults.subtitle')" tone="primary" />
      </template>
      <div class="defaults-dialog-body">
        <div v-if="!defaultsCatalog && defaultsLoadFailed" class="info-note-bar"><span class="info-note-desc">{{ t('app.security.policies.defaults.loadFailed') }}</span></div>
        <FormNote block>
          <p>{{ t('app.security.policies.defaults.previewTip') }}</p>
          <p v-if="defaultsDisabledCount > 0"><FormNote tone="warning" :text="t('app.security.policies.defaults.disabledTip', { count: defaultsDisabledCount })" /></p>
        </FormNote>
        <template v-for="section in defaultsSections" :key="section.key">
          <DialogSectionHeader :title="section.label" :tone="section.tone" />
          <div class="dialog-panel defaults-panel">
            <div
              v-for="row in section.rows"
              :key="section.key + row.name"
              class="defaults-row"
              :class="{ 'is-open': defaultsExpanded.has(section.key + row.name) }"
              role="button"
              :tabindex="0"
              :aria-expanded="defaultsExpanded.has(section.key + row.name)"
              @click="toggleDefaultsRow(section.key + row.name)"
              @keydown.enter.prevent="activateOnce($event, () => toggleDefaultsRow(section.key + row.name))"
              @keydown.space.prevent="activateOnce($event, () => toggleDefaultsRow(section.key + row.name))"
>
              <div class="defaults-row-head">
                <el-icon class="defaults-chevron"><ArrowRight /></el-icon>
                <span class="defaults-row-name" :title="defaultPresetRowLabel(row, 'desc', t)">{{ defaultPresetRowLabel(row, 'name', t) }}</span>
                <StatusTag :tone="defaultsPolicyTone(row.status)">{{ t(`app.security.policies.defaults.status.${row.status}`) }}</StatusTag>
              </div>
              <div v-if="defaultsExpanded.has(section.key + row.name)" class="defaults-row-detail" @click.stop>
                <div class="defaults-detail-line">
                  <span class="defaults-detail-label">{{ t('app.security.policies.defaults.detailPurpose') }}</span>
                  <span class="defaults-detail-text">{{ defaultPresetRowLabel(row, 'desc', t) }}</span>
                </div>
                <div v-if="row.content" class="defaults-detail-line">
                  <span class="defaults-detail-label">{{ t('app.security.policies.defaults.detailContent') }}</span>
                  <span class="defaults-detail-text">{{ defaultPresetRowLabel(row, 'content', t) }}</span>
                </div>
                <div v-if="(row.listRefs?.length ?? 0) > 0 || (row.systemRefs?.length ?? 0) > 0" class="defaults-detail-line">
                  <span class="defaults-detail-label">{{ t('app.security.policies.defaults.detailRefs') }}</span>
                  <span class="defaults-detail-refs">
                    <StatusTag v-for="r in row.listRefs ?? []" :key="r" tone="info">{{ refName(r) }}</StatusTag>
                    <StatusTag v-for="r in row.systemRefs ?? []" :key="r" tone="info">{{ defaultPresetSystemListLabel(r, defaultsCatalog?.system_lists, t) }}</StatusTag>
                  </span>
                </div>
              </div>
            </div>
          </div>
        </template>
        <div v-if="defaultsPhase === 'done'" class="info-note-bar defaults-done-tip">
          <span v-if="defaultsApplyFailed && defaultsFailedItems.length" class="info-note-desc">{{ t('app.security.policies.defaults.failedItemsTip', { count: defaultsFailedItems.length }) }}</span>
          <span v-else-if="defaultsApplyFailed" class="info-note-desc">{{ t('app.security.policies.defaults.statusUnknownTip') }}</span>
          <span v-else class="info-note-desc">
            {{ t('app.security.policies.defaults.doneBindTip') }}
              <AccessibleLink type="primary" size="small" @click="defaultsVisible = false">{{ t('app.security.policies.defaults.goRules') }}</AccessibleLink>
            {{ t('app.security.policies.defaults.doneListTip') }}
              <AccessibleLink type="primary" size="small" @click="goToIpLists">{{ t('app.security.policies.defaults.goLists') }}</AccessibleLink>
          </span>
        </div>
        <div v-if="defaultsPhase === 'done' && defaultsApplyFailed && defaultsFailedItems.length" class="defaults-failed-names">
          <StatusTag v-for="n in defaultsFailedItems" :key="n.kind + n.name" tone="danger">{{ defaultPresetRowLabel(n, 'name', t) }}</StatusTag>
        </div>
      </div>
      <template #footer>
        <template v-if="!defaultsCatalog && defaultsLoadFailed">
          <el-button size="default" :disabled="defaultsLoading" @click="defaultsVisible = false">{{ t('app.security.policies.common.cancel') }}</el-button>
          <el-button size="default" type="primary" :loading="defaultsLoading" @click="loadDefaultsCatalog">{{ t('app.security.policies.defaults.retry') }}</el-button>
        </template>
        <template v-else-if="defaultsPhase !== 'done'">
          <el-button size="default" :disabled="defaultsRunning" @click="defaultsVisible = false">{{ t('app.security.policies.common.cancel') }}</el-button>
          <el-button size="default" type="primary" :loading="defaultsRunning" :disabled="!defaultsCatalog" @click="runApplyDefaults">{{ t(defaultsAllExist ? 'app.security.policies.defaults.reCreate' : 'app.security.policies.defaults.start') }}</el-button>
        </template>
        <template v-else>
          <el-button size="default" v-if="defaultsApplyFailed" :loading="defaultsRunning" @click="runApplyDefaults">{{ t('app.security.policies.defaults.retry') }}</el-button>
          <el-button size="default" type="primary" @click="defaultsVisible = false">{{ t('app.security.policies.common.close') }}</el-button>
        </template>
      </template>
    </el-dialog>
    <SecurityTestDialog v-model="securityTestVisible" :read-only="isReadOnly" />
</template>

<script setup lang="ts">
import TablePager from '@/components/common/TablePager.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import { ref, onMounted, onUnmounted, computed, watch, h, reactive } from 'vue'
import { ipListCategoryLabel } from '@/utils/ipListCategoryLabel'
import { cityEnName } from '@/utils/cityEnNames'
import { useI18n } from 'vue-i18n'
import { Aim, Plus, Lock, InfoFilled, Connection, Odometer, Link, Check, ArrowLeft, ArrowRight, ArrowDown, Search, WarningFilled, Document, MagicStick } from '@element-plus/icons-vue'
import { ElMessageBox } from 'element-plus'
import type { CascaderNode, CascaderProps } from 'element-plus'
import { request, ApiRequestError, mfaAwareSuccess } from '@/utils/api'
import { CC_DEFAULT_PROFILE, ccMatchProfile, ccRecommendValues, type CCRecommendValues, type CCSiteProfile } from '@/utils/ccRecommend'
import { showSaveResult } from '@/utils/saveResult'
import { defaultsFlowOpening, defaultsFlowSettled, defaultsFlowStarting, failedDefaultItems, type DefaultFailedItem } from '@/utils/defaultPolicyApply'
import { defaultPresetRowLabel, defaultPresetSystemListLabel } from '@/utils/defaultPresets'
import { isCaddyApplyDegraded, mergeBulkResults } from '@/utils/bulkApplyResult'
import { isValidCidr } from '@/utils/ipAddress'
import { popperViewportSafe } from '@/utils/popper'
import { formatDate } from '@/utils/date'
import { useAuthStore } from '@/stores/auth'
import { useCrsRuleIndex, useCrsRuleDirectory, issueCrsIndexSession, crsRuleLabelView, parseCrsExcludedRules, CRS_EXCLUDED_MAX_ROWS } from '@/composables/useCrsRuleIndex'
import { useClampedPagination } from '@/composables/useClampedPagination'
import type { CrsExcludedRow, CrsDirectorySuggestion } from '@/composables/useCrsRuleIndex'
import type { APIResponse, ResponseHeadersPolicyData, UserListItem } from '@/types'
import {
  normalizeResponseHeadersPolicy,
  responseHeaderPreviewRows,
  responseHeadersBaselineMode,
  responseHeadersBindingSupportsRule,
  responseHeadersHaveNonDefault,
  validateResponseHeadersPolicy,
  type ResponseHeadersBaselineMode,
} from '@/utils/responseHeadersPolicy'
import {
  buildResponseSecurityCSPValue,
  normalizeLegacyDisabledWebSocketCSPValue,
  defaultResponseSecurityCSPConfig,
  serializeResponseSecurityCSPConfig,
  type ResponseSecurityCSPMode,
} from '@/utils/responseSecurityCSP'
import type { LicenseOverview, RulePackInfo, RulePackSelection } from '@/types/license'
import {
  canonicalRulePackSelections,
  editorRowToRuleExclusion,
  managedExclusionIssue,
  ruleExclusionToEditorRow,
  rulePackCascaderOptions,
  rulePackDisplayName,
  rulePackPathsFromSelection as rulePackPathsFromSelectionUtil,
  rulePackRuleDisplayName,
  rulePackSelectionFromPaths as rulePackSelectionFromPathsUtil,
  type RulePackGroupNode,
} from '@/utils/rulePackSelection'
import { licenseFeatureEnabled } from '@/utils/licenseCapabilities'
import SecurityBindingEditor from '@/components/SecurityBindingEditor.vue'
import SecurityTestDialog from './SecurityTestDialog.vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import FormNote from '@/components/common/FormNote.vue'
import RuleExclusionEditor from '@/components/security/RuleExclusionEditor.vue'
import ResponseSecurityCSP from '@/components/security/ResponseSecurityCSP.vue'
import { applyResponseHeadersBaseline, emptyResponseHeadersPolicy, withResponseHeadersHSTSEnabled } from '@/utils/responseHeadersPolicy'
import { crsCategoryLabel } from '@/utils/crsCategories.ts'
import { builtinBlockPageLabel, type BlockPageLike } from '@/utils/builtinBlockPages'
import { POLICY_TYPE_LABELS, POLICY_TYPE_SHORT_LABELS, STAGE_BLOCK_STATUS_OPTIONS, aclProducesBlocking, addressAllowDenyConflictText, blockPageMissing, blockPageStageCanIntercept, buildStageModel, ccWindowBudget, chunkForBulk, customRuleCanBlockInMode, entriesIntersect, ensureSharedEntries, formatAclModeDetail, hasGeoIPControl, hasIPACLControl, hasOtherStage2Binding, otherResponseHeadersBinding, hasStage3Features, hasTrustEntries, inferPolicyType, normalizePolicyType, mergeChainOrder, mergeIpEntryCount, mergeIpEntryValues, normalizePolicyChainOrder, parseCrsFilename, parseIPList, parseRefIds, parseUnknownIds, parseUnknownStrings, pickDefaultPolicyTab, sharedEntriesCache, subscribeSharedEntriesCache, trustHitMode, wafModeLabel, IP_LIST_CATEGORIES, CRAWLER_LIST_CATEGORY, MAX_POLICIES_PER_RULE, policySupportsTcp, TCP_BIND_UNSUPPORTED_REASON, SECURITY_BULK_LIMITS, resolveBlockPageAttribution, type BlockPageAttribution, type BlockPageChainPolicy, type BlockPageStage } from '@/utils/securityStages'
import type { RuleStageModel, SecurityPolicyType, SecurityStagePolicy, SecurityStageCustomRule, CrsRuleFileOption } from '@/utils/securityStages'
import { fetchAllCrsRuleFiles } from '@/utils/crsRuleFiles'
import { updaterName } from '@/utils/updaterName'
import { hasOwn } from '@/utils/hasOwn'
import { SECURITY_DESCRIPTION_MAX_RUNES, SECURITY_NAME_MAX_RUNES } from '@/utils/securityLimits'
import {
  CRS_HIDDEN_GROUP_CODES,
  CRS_INFRA_GROUP_CODES,
  CRS_RULE_GROUPS_MAX_ENTRIES,
  buildCrsCascaderOptions,
  cascaderPathsToCrsGroups,
  crsGroupsToCascaderPaths,
  matchesCrsCascaderFilter,
  normalizeCrsGroups,
  type CrsCascaderNode,
} from '@/utils/crsGroups'
import { DEEP_LINK_PARAMS, EVENTS_AUTOBAN_CONFIG, pageUrl } from '@/utils/deepLink'
import { policyDeleteScope } from '@/utils/securityPolicyList'
import { buildPolicyPayload, ccDetectWithoutHumanWarning, ccEffectiveAction, ccFormFromIntervention, ccInterventionFromForm, ccStage2PageOptions, challengePageMissingWidget as challengePageNeedsWidgetCheck, crawlerExemptionNeedsEngines, trustEnabledForPolicyType, type CCIntervention } from '@/utils/policyPayload'
import { activateOnce } from '@/utils/keyboardActivate'
import PageHeader from '@/components/common/PageHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { boolTone, defaultsPolicyTone, migrateChildTone, policyTypeTone } from '@/utils/statusTone'
import { toast } from '@/utils/feedback'

const { t, locale } = useI18n()
// 策略测试弹框（安全策略页主入口）
const securityTestVisible = ref(false)
// 预置内容的显示名：默认策略/预置名单由服务端按身份下发 name_key（语言无关
// 稳定码，单源 internal/models/default_presets.go），界面按词条渲染；用户自建
// （无键）显示原文。未知键 fail-visible（见 utils/defaultPresets）。
const presetName = (row: { name: string; name_key?: string }): string => defaultPresetRowLabel(row, 'name', t)

interface PolicyDetail extends ResponseHeadersPolicyData { id: number; name: string; name_key?: string; description: string; mode: string; anomaly_threshold: number; ip_acl_mode: string; ip_acl_list: string; ip_acl_enabled: boolean; ip_whitelist: string; ip_whitelist_enabled?: boolean; ip_blacklist?: string; ip_acl_list_refs?: string; ip_whitelist_refs?: string; crs_rule_groups: string; crs_excluded_rules: string; custom_rules: string; block_page_id: number; block_status_code: number; block_response_mode?: string; enabled: boolean; updated_at: string; geoip_mode?: string; geoip_countries?: string; geoip_crawler_exempt?: boolean; geoip_crawler_engines?: string; waf_check_response?: boolean; log_request_body?: boolean; trust_detection?: boolean; human_verify_mode?: string; human_verify_type?: string; human_verify_ttl?: number; human_exempt_paths?: string[]; cc_detect_enabled?: boolean; cc_rps_limit?: number; cc_rps_window?: number; cc_4xx_ratio?: number; cc_min_requests?: number; cc_4xx_count?: number; cc_session_anomaly?: boolean; cc_session_ua_threshold?: number; cc_trigger_action?: string; cc_queue_wait_sec?: number;  rule_pack_refs?: RulePackSelection[] }
// 规则行消费面（关联规则行内执行序/投影数据源；协议与域名等展示字段）
interface Rule { caddy_id: string; name: string; domain: string; listen_port: number; protocol: string; enable_tls?: boolean }
// v2.2.0 多策略绑定：/security/bindings 的值从单 BindingInfo 改为数组（rank 序=执行序；
// policy_id 仅作遗留 rank=0 行的并列兜底）
interface BindingInfo { policy_id: number; name: string; name_key?: string; mode: string; enabled: boolean; block_page_id?: number; block_status_code?: number }
interface ChainEntry { policyId: number | null; name: string; name_key?: string; enabled: boolean; isSelf: boolean; blockPageId?: number; blockStatusCode?: number }
interface BoundRuleRow { caddyId: string; name: string; protocol: string; domain: string; listenPort: number; enableTls: boolean; chain: ChainEntry[]; showPerfTip: boolean }
interface BlockPage { id: number; name: string; content?: string; name_key?: string }

// ── 默认策略弹框（用户裁定 2026-11-20 第五轮）──
// name_key 是预置内容的语言无关稳定码（internal/models/default_presets.go 单源）：
// 库内中文名只作身份判据/审计母本，界面按码查词条渲染。
interface DefaultCatalogList { key: string; name: string; name_key?: string; desc: string; category: string; status: string }
interface DefaultCatalogPolicy { name: string; name_key?: string; desc: string; policy_type: string; content: string; status: string; list_refs: string[]; system_list_refs: string[] }
interface DefaultCatalogSystemList { name: string; name_key?: string }
interface DefaultCatalog { lists: DefaultCatalogList[]; policies: DefaultCatalogPolicy[]; system_lists?: DefaultCatalogSystemList[] }
interface DefaultApplyItem { kind: string; name: string; name_key?: string; stage?: string; status: string; id: number }
const defaultsVisible = ref(false)
const defaultsPhase = ref<'preview' | 'running' | 'done'>('preview')
const defaultsRunning = computed(() => defaultsPhase.value === 'running')
const defaultsCatalog = ref<DefaultCatalog | null>(null)
const defaultsItems = ref<DefaultApplyItem[]>([])
// 应用失败态：失败即完成态（phase=done，弹框可关），但结果区必须显性区分
// 「全部成功」——单事务失败整体回滚且失败信封不带已建项，故失败面呈现
// 「状态未知」而非穷举名单（见 utils/defaultPolicyApply.failedDefaultItems）。
const defaultsApplyFailed = ref(false)
// 目录加载态：失败时弹框内必须能重拉（重试按钮），不能只有打开那一次 GET。
const defaultsLoadFailed = ref(false)
const defaultsLoading = ref(false)
const defaultsExpanded = ref(new Set<string>())
const toggleDefaultsRow = (key: string): void => {
  const next = new Set(defaultsExpanded.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  defaultsExpanded.value = next
}
// 阶段分区 tone（语义色）：信任=success / IP 控制=primary / CC=warning / WAF=danger
const DEFAULTS_STAGE_TONE: Record<'stage0' | 'stage1' | 'stage2' | 'stage3' | 'response_headers', 'primary' | 'success' | 'warning' | 'danger'> = {
  stage0: 'success', stage1: 'primary', stage2: 'warning', stage3: 'danger', response_headers: 'primary',
}
interface DefaultsRow { name: string; name_key?: string; desc: string; content: string; status: string; listRefs: string[]; systemRefs: string[] }
interface DefaultsSection { key: string; label: string; tone: 'primary' | 'success' | 'warning' | 'danger'; rows: DefaultsRow[] }
// apply 结果状态覆盖（created/exists/rebuilt → 行标签实时翻新）
const defaultsAppliedStatus = computed(() => {
  const map = new Map<string, string>()
  for (const it of defaultsItems.value) map.set(it.kind + it.name, it.status)
  return map
})
const rowStatus = (kind: string, name: string, catalogStatus: string): string =>
  defaultsAppliedStatus.value.get(kind + name) ?? catalogStatus
// 失败项=目录里有、结果项里没有的条目（kind+name 复合键，utils 纯函数单源）。
// 无结果集（单事务回滚/请求失败）时返回空——此时状态未知，不做全目录差集。
const defaultsFailedItems = computed<DefaultFailedItem[]>(() =>
  failedDefaultItems(defaultsCatalog.value, defaultsItems.value))
const defaultsSections = computed<DefaultsSection[]>(() => {
  if (!defaultsCatalog.value) return []
  const sections: DefaultsSection[] = []
  const listRows = defaultsCatalog.value.lists.map((l) => ({
    name: l.name, name_key: l.name_key, desc: l.desc, content: '', listRefs: [] as string[], systemRefs: [] as string[],
    status: rowStatus('list', l.name, l.status),
  }))
  if (listRows.length > 0) {
    sections.push({ key: 'lists', label: t('app.security.policies.defaults.listsTitle'), tone: 'success', rows: listRows })
  }
  const byStage = new Map<string, DefaultCatalogPolicy[]>()
  for (const pol of defaultsCatalog.value.policies) {
    const arr = byStage.get(pol.policy_type) ?? []
    arr.push(pol)
    byStage.set(pol.policy_type, arr)
  }
  for (const [stage, policies] of byStage) {
    const opt = POLICY_TYPE_CREATE_OPTIONS.find((o) => o.value === stage)
    if (!opt) continue // 未知阶段不入组（fail-safe）
    sections.push({
      key: stage,
      label: opt.label,
      tone: DEFAULTS_STAGE_TONE[opt.value],
      rows: policies.map((pol) => ({
        name: pol.name, name_key: pol.name_key, desc: pol.desc, content: pol.content,
        listRefs: pol.list_refs ?? [], systemRefs: pol.system_list_refs ?? [],
        status: rowStatus('policy', pol.name, pol.status),
      })),
    })
  }
  return sections
})
// 预置名称渲染单源：库内中文名只作身份判据，界面在模板里按 name_key 查词条
// （utils/defaultPresets；未知码 fail-visible 原样显示码）；未登记的行
// （用户自建/旧后端无键）显示后端原文。
// §15 状态标签语义：未创建/已存在=info·success、创建后=success、需重建/已重建/已禁用=warning
  status === 'missing' || status === 'exists' ? 'info' : status === 'created' ? 'success' : 'warning'
// disabled=行存在但 enabled=0（用户手动禁用）。apply（非 reset）不改写它——既不算
// exists 也不算 missing；reset 才删除重建恢复 enabled=1。故「可执行动作」判据必须
// 把 disabled 视为已存在（否则含禁用项时永远停在「开始创建」，而 apply 是空操作，
// 「重新创建/reset」入口彻底不可达=禁用态不可恢复）。
const defaultsAllExist = computed(() => {
  const cat = defaultsCatalog.value
  if (!cat) return false
  const present = (s: string): boolean => s === 'exists' || s === 'disabled'
  return cat.lists.every((l) => present(l.status)) && cat.policies.every((p) => present(p.status))
})
// 禁用项提示：非 reset 的 apply 对它们零动作，必须在确认前告知「重置才恢复」。
const defaultsDisabledCount = computed(() => {
  const cat = defaultsCatalog.value
  if (!cat) return 0
  return cat.lists.filter((l) => l.status === 'disabled').length
    + cat.policies.filter((p) => p.status === 'disabled').length
})
// 用户列表引用：按目录 name_key 渲染（预置列表=键化名称；用户自建列表无键=原文）。
const refName = (ref: string): string => {
  const row = defaultsCatalog.value?.lists.find((l) => l.key === ref)
  return defaultPresetRowLabel(row ?? { name: ref }, 'name', t)
}
const loadDefaultsCatalog = async (): Promise<void> => {
  defaultsLoading.value = true
  try {
    const res = await request.get<APIResponse<DefaultCatalog>>('/security/policies/default-catalog')
    defaultsCatalog.value = res.data ?? null
    defaultsLoadFailed.value = defaultsCatalog.value === null
  } catch {
    defaultsCatalog.value = null
    defaultsLoadFailed.value = true
    toast.error(t('app.security.policies.defaults.loadFailed'))
  } finally {
    defaultsLoading.value = false
  }
}
const openDefaultsDialog = async (): Promise<void> => {
  const flow = defaultsFlowOpening()
  defaultsPhase.value = flow.phase
  defaultsApplyFailed.value = flow.failed
  defaultsItems.value = []
  // 先清快照再拉取：打开瞬间不得渲染上一次的目录（状态可能已过期——
  // 别处刚创建/禁用同名策略，旧快照会把行标签显示成已过时的「未创建」）。
  defaultsCatalog.value = null
  defaultsLoadFailed.value = false
  defaultsVisible.value = true
  await loadDefaultsCatalog()
}
const runApplyDefaults = async (): Promise<void> => {
  // §14 操作确认：批量创建/重建为状态变更操作，取消不执行；全部已存在时走
  // 重新创建（reset）——删除重建全部默认策略（自定义修改丢失，绑定保留）。
  const reset = defaultsAllExist.value
  try {
    await ElMessageBox.confirm(
      t(reset
        ? (defaultsDisabledCount.value > 0
          ? 'app.security.policies.defaults.reConfirmWithDisabled'
          : 'app.security.policies.defaults.reConfirm')
        : 'app.security.policies.defaults.applyConfirm'),
      t('app.security.policies.common.confirmTitle'),
      { type: 'warning' },
    )
  } catch {
    return
  }
  const starting = defaultsFlowStarting()
  defaultsPhase.value = starting.phase
  defaultsApplyFailed.value = starting.failed
  try {
    const res = await request.post<APIResponse<DefaultApplyItem[]>>('/security/policies/apply-defaults', { reset })
    defaultsItems.value = res.data ?? []
    const settled = defaultsFlowSettled(true)
    defaultsPhase.value = settled.phase
    defaultsApplyFailed.value = settled.failed
    // 退化 200（security.savedButCaddyReloadFailed：DB 已提交但重载 Caddy 失败）必须走 showSaveResult
    // 的常驻警告——原实现恒 ElMessage.success，重载失败被伪装成成功、用户
    // 无从得知策略尚未生效。普通成功仍走 MFA 感知提示。
    showSaveResult(res, t('app.security.policies.defaults.doneToast'))
    void fetchData()
    // 目录重拉：行标签从「未创建/需重建」实时翻成「已存在」
    try {
      const cat = await request.get<APIResponse<DefaultCatalog>>('/security/policies/default-catalog')
      defaultsCatalog.value = cat.data ?? defaultsCatalog.value
    } catch { /* 目录刷新失败不覆盖结果态——apply 状态仍已覆盖行标签 */ }
  } catch {
    // 单事务整体回滚：失败面没有已建项（后端错误信封的 Data 恒空），不伪造
    // 部分进度——结果集保持为空，失败名单回落「状态未知」文案。
    const settled = defaultsFlowSettled(false)
    defaultsPhase.value = settled.phase
    defaultsApplyFailed.value = settled.failed
    toast.error(t('app.security.policies.defaults.applyFailed'))
  } finally {
    // 兜底：任何未走到 done 的路径都必须退出 running（失败即完成态，可关框、
    // 可重试）。否则 running 会永久锁死弹框（show-close / escape / 取消全被禁）。
    if (defaultsPhase.value === 'running') {
      const settled = defaultsFlowSettled(false)
      defaultsPhase.value = settled.phase
      defaultsApplyFailed.value = settled.failed
    }
  }
}
// 指引链接：同款深链 window.open（goToBlockPagesPage 同范式）。「返回策略列表」不经
// 此处——用户就在策略列表页，关闭弹框即回到列表，不新开同页标签。
const goToIpLists = () => { window.open(pageUrl('security-rules', { [DEEP_LINK_PARAMS.securityRulesTab]: 'ip-lists' }), '_blank', 'noopener') }

const blockPages = ref<BlockPage[]>([])

interface PolicySummary extends ResponseHeadersPolicyData { crs_stale_selections?: boolean; id: number; name: string; name_key?: string; mode: string; enabled: boolean; rule_count: number; has_waf: boolean; has_ip_control: boolean; has_custom_rules: boolean; anomaly_threshold: number; ip_acl_mode: string; acl_empty_allow?: boolean; ip_acl_list: string; ip_whitelist: string; ip_whitelist_enabled?: boolean; ip_blacklist: string; ip_acl_list_refs?: string; ip_whitelist_refs?: string; crs_excluded_count: number; custom_rules_count: number; custom_rules_ref_count?: number; ip_acl_enabled: boolean; updated_by: number; updated_at: string; crs_rule_groups?: string | string[]; has_geoip?: boolean; geoip_countries?: string; geoip_mode?: string; policy_type?: string; trust_detection?: boolean; trigger_24h?: number; human_verify_mode?: string; human_verify_type?: string; cc_detect_enabled?: boolean; cc_rps_limit?: number; cc_rps_window?: number }




interface RegionTree {
  provinces: string[]
  cities: Record<string, string[]>
  countries?: string[]
  // 海外国家英文→中文映射（regions API 并行字段，单源 geoipnames.CountryNamesCN）；
  // 缺失（旧后端/请求失败）时子节点回退英文标签。
  country_names_cn?: Record<string, string>
}
const regionTree = ref<RegionTree>({ provinces: [], cities: {} })
// 级联选项：各省为父节点（选父 = 整省），省内城市为子节点（省/市 联合匹配）；
// 独立「海外」一级叶子不再展示（v2.3.7 修正）——「海外国家」为分组父节点且
// 可勾选（checkStrictly）：勾选父节点提交「海外」= 全部海外语义（解析失败/
// IPv6 兜底哨兵 ∪ 全部已解析国名，与发射端 geoipLocOperator 的海外条目展开
// 语义一致）；子节点按国家粒度选择，提交英文国名（匹配键形态不变，标签用
// 中文）。选择值仍为扁平字符串数组，下游（geoip_countries 提交/回显）零改动。
const regionCascaderOptions = computed(() => {
  type RegionNode = { value: string; label: string; children?: Array<{ value: string; label: string }> }
  const options: Array<RegionNode> = []
  for (const prov of regionTree.value.provinces) {
    // 「海外」哨兵不再作独立一级叶子——提交值由「海外国家」父节点承载
    if (prov === '海外') continue
    const cities = regionTree.value.cities[prov] || []
    // en:省级名词条映射(value 保持 zh 供后端匹配);市级无 en 数据源,回落原名
    // 裸键兜底:IP 库采样可能引入词条未覆盖的区域名(如广州/武汉这类库内置市级
    // 条目混入省列),t() 返回裸键时回落原名,任何数据变化都不出现 app.security.*
    let provLabel = prov
    if (locale.value === 'en') {
      const mapped = t(`app.security.policies.geo.provinces.${prov}`)
      if (!mapped.includes('app.security.policies')) provLabel = mapped
    }
    if (cities.length === 0) {
      options.push({ value: prov, label: provLabel })
      continue
    }
    options.push({
      value: prov,
      label: provLabel,
      children: cities.map((city) => ({ value: `${prov}/${city}`, label: locale.value === 'en' ? cityEnName(city) : city })),
    })
  }
  const overseas = regionTree.value.countries || []
  if (regionTree.value.provinces.length > 0 || overseas.length > 0) {
    const zhNames = regionTree.value.country_names_cn || {}
    options.push({
      value: '海外',
      label: t('app.security.policies.geo.overseasGroup'),
      children:
        overseas.length > 0
          ? // X5：按展示标签（中文简称，未命中回退英文）排序——
            // 后端 Countries 为英文字典序，中文标签直显时乱序；提交值不变。
            overseas
              .map((country) => ({
                value: country,
                label: locale.value === 'en' ? country : zhNames[country] || country,
              }))
              .sort((a, b) => a.label.localeCompare(b.label, 'zh-Hans-CN'))
          : undefined,
    })
  }
  return options
})

const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)
const readOnlyMessage = computed(() => authStore.readOnlyMessage)

const users = ref<UserListItem[]>([])
// 更新者显示名走 utils/updaterName 单源
const getUpdaterName = (userId?: number) => updaterName(users.value, userId)

const crsRuleOptions = ref<CrsRuleFileOption[]>([])
// CRS 规则索引（约 832 条，id/msg/file/category）：规则组/排除目标级联的规则叶与
// 预览 hover 明细共用；对话框打开时取一次（同会话缓存，openSeq 过期守卫见 useCrsRuleIndex）
const { loaded: crsIndexLoaded, byId: crsIndexById, options: crsIndexOptions, ensureForDialog: ensureCrsRuleIndex } = useCrsRuleIndex()
// —— 排除目标目录（数据源 = 既有端点 GET /security/crs/rule-index 索引单例）：
//    WAF 步骤首次进入时惰性取一次（已加载/在途直接复用，失败静默降级）——
//    search 恒空建议时输入框退化为自由输入，不阻塞排除编辑 ——
const { ensure: ensureCrsDirectory, search: searchCrsDirectory } = useCrsRuleDirectory()
// —— 排除规则行编辑器（存储形态：对象数组 [{target,scope,ips,listRefs,path}]，旧字符串
//     数组读取时由 parseCrsExcludedRules 归一为 scope:all 行；path 仅 scope==='path' 消费）——
const crsExcludedRows = ref<CrsExcludedRow[]>([])

const loading = ref(false)
const saving = ref(false)
// 保存中冻结表单与步骤导航：payload 跨多个 await 组装，在途时的编辑会让
// 「是否生效」取决于编辑落在哪个 await 之后，成功提示也不披露被丢弃的字段。
const formFrozen = computed(() => isReadOnly.value || saving.value)
const policies = ref<PolicySummary[]>([])
// 主列表拉取失败必须可辨识（否则「加载失败」与「确实没有策略」同形，
// 用户会误以为策略被清空）。失败保留旧数据，仅置错误态供横幅+重试。
const policiesLoadError = ref(false)
// 辅助端点部分失败（规则/CRS/拦截页/自定义规则/绑定/用户/地址列表）：
// 计数与冲突告警会静默降级——必须可见点名，不能只 console.warn。
const auxLoadFailures = ref<string[]>([])
// 拦截页列表是否至少成功落地过一次——未落地时不得做「页面已删除/
// 内容为空」的空页预告（bpRes 部分失败会让所有启用策略显示假警告）。
const blockPagesLoaded = ref(false)
// 内置页名称/描述多语言（自定义页回退库内原文）：选择器/摘要/阶段行统一走本组。
const pageLabel = (page: BlockPage | BlockPageLike): string => builtinBlockPageLabel(page, 'name', t)
// 阶段模型（流程/预览行）按显示名入模——行文案里的页面名随界面语言切换。
const blockPagesLocalized = computed(() => blockPages.value.map((p) => ({ ...p, name: pageLabel(p) })))
const policySearch = ref('')

// ── 列表按类型分组（阶段 1/2/3 + 混合兼容组）：policy_type 缺省时按内容推断（inferPolicyType
// 与后端兜底同形状） ──
const activeTypeTab = ref<SecurityPolicyType>('stage1')

// 名单分类显示映射(后端/存储 zh 分类码;下拉 label 翻译,筛选 value 保持 zh)
// ipListCategoryLabel 迁移至 utils/ipListCategoryLabel.ts 单源(三份同构收敛)

const policyTypeOf = (row: PolicySummary): SecurityPolicyType =>
  normalizePolicyType(inferPolicyType(row)) as SecurityPolicyType
// 策略 id → 阶段类型（绑定选择器/提交门的 stage2 唯一性判据用）：与列表分组同一
// 推断口径（inferPolicyType 优先 policy_type 列，缺省按内容推断）。
const policyTypeById = computed<ReadonlyMap<number, SecurityPolicyType>>(() => {
  const map = new Map<number, SecurityPolicyType>()
  for (const p of policies.value) map.set(p.id, policyTypeOf(p))
  return map
})
// 各类型条数（tab 标签 + 默认/回落 tab 选择共用一个计数源）
const policyTypeCounts = computed<Record<SecurityPolicyType, number>>(() => {
  const counts: Record<SecurityPolicyType, number> = { stage0: 0, stage1: 0, stage2: 0, stage3: 0, response_headers: 0, mixed: 0 }
  for (const p of policies.value) {
    const t = normalizePolicyType(policyTypeOf(p)) as SecurityPolicyType
    counts[t]++
  }
  // 旧编号 stage4 由 normalizePolicyType 在读入侧并入 stage3，类型域已无该键。
  return counts
})
// 「混合策略（兼容旧版）」tab 条件可见：仅当存在 mixed 策略（导入或存量）时显示；
// 混合组清空（如更新迁移完成）后当前 tab 回落到第一个非空类型
const policyTypeTabs = computed(() => {
  const counts = policyTypeCounts.value
  // 阶段编号体系：阶段 0 · 信任名单 → 阶段 1 → 阶段 2 → 阶段 3（混合兼容组条件可见）
  const tabs = (['stage0', 'stage1', 'stage2', 'stage3', 'response_headers'] as const).map((type) => ({
    type: type as SecurityPolicyType,
    label: POLICY_TYPE_LABELS[type],
    count: counts[type],
  }))
  if (counts.mixed > 0) tabs.push({ type: 'mixed', label: POLICY_TYPE_LABELS.mixed, count: counts.mixed })
  return tabs
})

// tab 消失（混合组迁移/删除清空）时回落到第一个非空类型——硬编码阶段 1 会让
// 「子策略都在别的 tab」的站点停在空表。
watch(policyTypeTabs, (tabs) => {
  if (!tabs.some((tab) => tab.type === activeTypeTab.value)) {
    activeTypeTab.value = pickDefaultPolicyTab(policyTypeCounts.value)
  }
})

const filteredPolicies = computed(() => {
  const typed = policies.value.filter((p) => policyTypeOf(p) === activeTypeTab.value)
  const query = policySearch.value.trim().toLowerCase()
  if (!query) return typed
  return typed.filter((p) => (p.name || '').toLowerCase().includes(query) || presetName(p).toLowerCase().includes(query))
})

// 客户端分页（与其他表格页同款）：tab/搜索变更回首页；删除后夹紧页码
const policyPage = ref(1)
const policyPageSize = ref(10)
watch([activeTypeTab, policySearch], () => { policyPage.value = 1 })
// 分页夹紧+切片：useClampedPagination 单一范式（取代 computed
// 内副作用赋值反模式）
const { pagedItems: pagedPolicies } = useClampedPagination(filteredPolicies, policyPage, policyPageSize)

// 三阶段启用 chips 谓词：阶段 1=IP 访问控制||地域拦截、阶段 2=CC 防护、
// 阶段 3=与后端 models.PolicyTypeFeatures 的 G3 逐字对齐（mode 三态 ∪ custom_rules
// 引用非空，见 utils/securityStages.hasStage3Features）。判定必须用引用数
// （custom_rules_ref_count，含禁用条目）；custom_rules_count 只数启用规则，
// 「mode=off 且引用规则全部禁用」的边界会少标一条子策略。
const stage3ChipOn = (row: PolicySummary): boolean => {
  return hasStage3Features(row.mode, row.custom_rules_ref_count ?? row.custom_rules_count)
}


// ── 绑定摘要：投影条与预览步自历史起只出摘要（「将应用于 N 条已关联规则」），
// 逐规则绑定链、执行序（上移/下移）与归属提示在「关联规则」步骤 ──

// 内容摘要列（按类型一行摘要）：stage0=信任条数+模式、stage1=模式+ACL+GeoIP、
// stage2=CC 防护（挑战模式/方式 + CC 检测）、stage3=WAF 模式+自定义+CRS 组、mixed=混合（任务 2）

// 关联规则链条目：一律按绑定链顺序显示「N.名称」（2026-11-12 用户裁定：
// 不再为阶段 0 使用特殊措辞；阶段语义由颜色区分，本策略加粗）。
const chainEntryStageKey = (entry: ChainEntry): string => {
  const raw = entry.isSelf
    ? normalizePolicyType(editorPolicyType.value)
    : (() => {
        const policy = policies.value.find((p) => p.id === entry.policyId)
        return policy ? normalizePolicyType(policyTypeOf(policy)) : 'mixed'
      })()
  // CSS 选择器用 stage-0…stage-3 / stage-mixed（raw 形如 stage0）。
  return raw.startsWith('stage') ? raw.slice('stage'.length) : raw
}
// WAF 模式展示词单源已上移 utils/securityStages（wafModeLabel/WAF_MODE_TEXT）——列表摘要、
// 只读详情分段、触发详情策略行、流程投影四处同词（此前文件内两份 + 跨文件一份
// 措辞互斥：拦截/阻断、仅自定义/仅自定义规则）。
const chainChipText = (entry: ChainEntry, index: number): string => {
  const name = entry.isSelf ? t('app.security.policies.common.selfPolicy') : entry.name
  return `${index + 1}.${name}`
}
const boundRuleTitle = (row: BoundRuleRow): string =>
  `${row.name} · ${row.domain || '-'}:${row.listenPort}`

const policySummaryLine = (row: PolicySummary): string => {
  const type = policyTypeOf(row)
  if (type === 'response_headers') {
    const baseline = responseHeadersBaselineMode(row)
    const prefix = 'app.security.policies.responseHeaders.'
    if (baseline === 'off') return t(`${prefix}summaryBaselineOff`)
    if (baseline === 'recommended') return t(`${prefix}summaryBaselineRecommended`)
    // 自定义只列出实际开启的部分，摘要保持一行可读，不罗列未启用的部分。
    const standardCount = [
      row.response_headers_x_content_type_options,
      row.response_headers_referrer_policy,
      row.response_headers_x_frame_options,
    ].filter((value) => !!value && value !== 'off').length
    const cspKey = row.response_headers_csp_mode === 'enforce' ? 'summaryCspEnforce'
      : row.response_headers_csp_mode === 'report-only' ? 'summaryCspReport' : ''
    return [
      standardCount > 0 ? t(`${prefix}summaryStandardCount`, { n: standardCount }) : '',
      row.response_headers_hsts_enabled ? t(`${prefix}summaryHstsOn`) : '',
      cspKey ? t(`${prefix}${cspKey}`) : '',
    ].filter(Boolean).join(' · ')
  }
  if (type === 'stage0') {
    const count = mergeIpEntryCount(ipLists.value, parseIPList(row.ip_whitelist), parseRefIds(row.ip_whitelist_refs))
    return t('app.security.policies.summary.trustSummary', { n: count, mode: trustHitMode(row.policy_type, row.trust_detection) === 'detection' ? t('app.security.policies.stage0.modeDetection') : t('app.security.policies.stage0.modePass') })
  }
  if (type === 'stage2') {
    // 阶段 2 · CC 防护（2026-11-12 用户裁定）：人机挑战与 CC 异常检测同属一条策略。
    const parts: string[] = []
    if (row.human_verify_mode && row.human_verify_mode !== 'off') {
      const modeLabel = row.human_verify_mode === 'force'
        ? t('app.security.policies.human.whenAlways')
        : t('app.security.policies.human.whenAnomaly')
      parts.push(t('app.security.policies.summary.ccChallenge', { mode: modeLabel }))
    }
    if (row.cc_detect_enabled && row.human_verify_mode && row.human_verify_mode !== 'off') {
      parts.push(t('app.security.policies.summary.ccSpike', { n: row.cc_rps_limit ?? 0, sec: row.cc_rps_window ?? 0, total: ccWindowBudget(row.cc_rps_limit, row.cc_rps_window) }))
    }
    return parts.length > 0 ? parts.join(' · ') : t('app.security.policies.common.notEnabled')
  }
  if (type === 'stage3') {
    // 组数口径与编辑器写回同源（normalizeCrsGroups）：历史文件名前缀、重复值、
    // 系统基础组（01/49/59）都不该让「N 组」虚增——否则同一策略在编辑器里是
    // 2 组、在列表摘要里是 4 组，用户无从判断哪份是生效配置。
    const crsCount = normalizeCrsGroups(parseUnknownStrings(row.crs_rule_groups)).length
    // WAF 全关=CRS 与自定义规则均不生效（共享 buildStage3Rows 同门）——不得把
    // 保留的自定义条数说成生效中。
    if (row.mode === 'off') return t('app.security.policies.summary.wafOff')
    const parts = [t('app.security.policies.summary.wafMode', { mode: wafModeLabel(row.mode) }), t('app.security.policies.summary.customCount', { n: row.custom_rules_count })]
    if (row.mode === 'blocking' || row.mode === 'detection') parts.push(crsCount > 0 ? t('app.security.policies.summary.crsGroups', { n: crsCount }) : t('app.security.policies.summary.crsAll'))
    return parts.join(' · ')
  }
  if (type === 'stage1') {
    const geoCount = geoipRegionCount(row)
    // 与锁摘要/详情弹框共用共享投影器口径
    // ① ACL 关闭但遗留独立黑名单仍在拦截时不得显示「未启用 ACL」；
    // ② 地域关闭但保留区域时如实标注「已关闭（保留 N 区域）」。
    // 内容门 hasIPACLControl 只决定「是否有渲染产物」，
    // 列表摘要展示必须与后端 SecurityPolicyHasIPControl（ip_acl_enabled 开启即
    // true）对齐——显式开启 ACL 但名单为空时显示模式与 0 条，而不是「未启用」。
    const aclPart = row.ip_acl_enabled === true || hasIPACLControl(row) ? formatAclModeDetail(ipLists.value, row) : t('app.security.policies.summary.aclOff')
    const geoPart = hasGeoIPControl(row)
      ? t('app.security.policies.summary.geoRegions', { n: geoCount })
      : geoCount > 0 ? t('app.security.policies.summary.geoClosedKeep', { n: geoCount }) : t('app.security.policies.summary.geoOff')
    return `${aclPart} · ${geoPart}`
  }
  return t('app.security.policies.summary.mixedCombo')
}

// ── 绑定执行序编辑（用户裁定：策略顺序=执行序）：关联规则行内上移/下移只暂存
// 本策略在该规则绑定链中的新位置（完整有序 policy_id 列表），随向导「保存」
// 按新序调 PUT /security/rules/:caddy_id/policies 整链提交——后端按提交序持久化
// rank，读路径（渲染链/GET /security/bindings）返回 rank 序。执行序与拦截页
// 显示无关（触发归因，见 resolveBlockPageAttribution）。
const bindingOrderEdits = ref<Record<string, number[]>>({})

// 服务端绑定基线（GET /security/bindings 返回 rank 序）：本策略尚未落库的规则
// （本次会话新关联）基线 = 既有绑定 + 本策略垫底。
const serverChainOrder = (caddyId: string): number[] => {
  const bound = (securityBindings.value[caddyId] || []).map((b) => b.policy_id)
  if (editingId.value !== null && !bound.includes(editingId.value)) bound.push(editingId.value)
  return bound
}

// 阶段 0（信任）恒先于拦截判定：展示与提交序统一把阶段 0 置顶，其余按 rank 序。
// 归一内核单源 normalizePolicyChainOrder（utils，与 mergeChainOrder 共用同一形状）。
const normalizeOrder = (ids: number[]): number[] =>
  normalizePolicyChainOrder(ids, (id) => policyTypeById.value.get(id))

// 展示/提交用的有序链：暂存序优先，否则按服务端基线（阶段 0 置顶）。
const orderedChainPolicyIds = (caddyId: string): number[] =>
  normalizeOrder(bindingOrderEdits.value[caddyId] ?? serverChainOrder(caddyId))

// 暂存序与基线归一后逐位比较：移过去又移回来 = 无暂存（不得触发「顺序待保存」
// 与保存收尾的 PUT）。
const bindingOrderPending = (caddyId: string): boolean => {
  const staged = bindingOrderEdits.value[caddyId]
  return !!staged && JSON.stringify(normalizeOrder(staged)) !== JSON.stringify(normalizeOrder(serverChainOrder(caddyId)))
}
const orderEditedRules = computed<string[]>(() => boundRules.value.filter((caddyId) => bindingOrderPending(caddyId)))

// 同阶段排序约束（用户裁定 2026-11-12）：策略顺序=执行序，但只允许在同阶段
// 内调整——跨阶段排序违反「阶段1 预检→阶段2 CC 防护→阶段3 内容防护(WAF)」
// 原则。阶段 0（信任）恒置顶不参与交换；其余阶段各自成组。
const chainStageGroupOf = (id: number): string => policyTypeById.value.get(id) ?? 'stage3'

const canMoveSelf = (caddyId: string, direction: -1 | 1): boolean => {
  if (editorPolicyType.value === 'response_headers') return false
  const order = orderedChainPolicyIds(caddyId)
  const pos = order.indexOf(editingId.value ?? Number.NaN)
  if (pos < 0) return false
  const target = pos + direction
  if (target < 0 || target >= order.length) return false
  // 同阶段门：目标位置策略与本策略必须同阶段组（stage0 永不参与）
  const selfStage = chainStageGroupOf(editingId.value ?? Number.NaN)
  if (selfStage === 'stage0') return false
  return chainStageGroupOf(order[target]) === selfStage
}
const moveSelfInChain = (caddyId: string, direction: -1 | 1): void => {
  if (!canMoveSelf(caddyId, direction)) return // 同阶段门（与按钮禁用同源）
  const order = orderedChainPolicyIds(caddyId)
  const pos = order.indexOf(editingId.value ?? Number.NaN)
  const target = pos + direction
  if (pos < 0 || target < 0 || target >= order.length) return
  const next = [...order]
  const tmp = next[pos]!
  next[pos] = next[target]!
  next[target] = tmp
  // 归一还原检测：相邻为信任名单（阶段 0）×非阶段 0 时，交换会被
  // 阶段 0 置顶归一还原（触发顺序不变）——保留现状行为（不硬禁用、暂存照常
  // 写入），给 info 反馈代替零反馈的无效点击。
  if (JSON.stringify(normalizeOrder(next)) === JSON.stringify(normalizeOrder(order))) {
    toast.info(t('app.security.policies.msg.swapNoop'))
  }
  bindingOrderEdits.value = { ...bindingOrderEdits.value, [caddyId]: next }
}

// ── 混合策略一键更新迁移（用户裁定）：预演（子策略/重映射/上限风险）→ POST split → 汇总 ──
interface MigratePolicyResult {
  created: Array<{ id: number; name: string; policy_type: string }>
  remapped: number
  skipped: Array<{ rule_id: string; reason: string }>
  deleted_original: boolean
}
const migrateVisible = ref(false)
const migrateSaving = ref(false)
// 迁移弹框会话序号：关闭/换目标即失效——在途 split 响应不得关掉新打开的弹框
// （split 本身不可逆，取消只关闭预演，不撤回已发出的请求）。
let migrateSessionSeq = 0
const migratePolicy = ref<PolicySummary | null>(null)

// 预演子策略类型 = 特征组探测（与 inferPolicyType 同形状的阶段能力谓词；后端按同口径实际生成）
const migrateChildTypes = computed<SecurityPolicyType[]>(() => {
  const p = migratePolicy.value
  if (!p) return []
  const types: SecurityPolicyType[] = []
  // 含信任名单 → 产出「原名（阶段 0）」子策略（后端 trust_detection 恒 1=保留检测，行为保持）
  if (hasTrustEntries(p)) types.push('stage0')
  // 改用 securityStages 单一事实源（ACL 启用 ∧ 内联∪引用
  // 非空，或遗留黑名单非空——与后端 PolicyTypeFeatures 同口径）——旧本地谓词
  // 要求内联条目非空且 migrate 路径不拉条目值，仅靠引用列表的混合策略预演
  // 会漏报阶段 1。
  if (hasIPACLControl(p) || hasGeoIPControl(p)) types.push('stage1')
  if (p.policy_type === 'stage2' || p.human_verify_mode && p.human_verify_mode !== 'off' || p.cc_detect_enabled) types.push('stage2')
  if (stage3ChipOn(p)) types.push('stage3')
  if (responseHeadersHaveNonDefault(p)) types.push('response_headers')
  return types
})

const migrateBoundRules = computed(() => (migratePolicy.value ? policyBoundRules(migratePolicy.value.id) : []))

// 上限风险：规则当前绑定数 - 1（原策略被替换）+ 子策略数 > MAX_POLICIES_PER_RULE → 该规则保持原绑定进 skipped
const migrateCapRisk = computed(() =>
  migrateBoundRules.value.filter((rule) =>
    (securityBindings.value[rule.caddy_id] || []).length - 1 + migrateChildTypes.value.length > MAX_POLICIES_PER_RULE))

// CC 防护唯一门风险：拆分产出 stage2 子策略时，规则现存的其他绑定若已含 stage2
// → 后端逐条 skipped（每条规则最多一条 CC 防护策略；与 SplitSecurityPolicy 的
// otherStage2 门同口径）。摘要缺该策略类型时按未命中处理。
const migrateStage2SkipRisk = computed(() => {
  const policyId = migratePolicy.value?.id
  if (policyId === undefined || !migrateChildTypes.value.includes('stage2')) return []
  const boundIsOtherStage2 = (b: BindingInfo): boolean => {
    const type = policies.value.find((p) => p.id === b.policy_id)?.policy_type
    return type ? type === 'stage2' : false
  }
  return migrateBoundRules.value.filter((rule) =>
    (securityBindings.value[rule.caddy_id] || []).some((b) => b.policy_id !== policyId && boundIsOtherStage2(b)))
})

const openMigrateDialog = (row: PolicySummary): void => {
  if (isReadOnly.value) return
  migrateSessionSeq++
  migratePolicy.value = row
  migrateVisible.value = true
}

const cancelMigrate = (): void => {
  if (migrateSaving.value) return
  migrateSessionSeq++
  migrateVisible.value = false
}

const submitMigrate = async (): Promise<void> => {
  if (isReadOnly.value || migrateSaving.value) return
  const policy = migratePolicy.value
  if (!policy) return
  const sessionSeq = migrateSessionSeq
  migrateSaving.value = true
  try {
    const res = await request.post<APIResponse<MigratePolicyResult>>(`/security/policies/${policy.id}/split`)
    if (sessionSeq !== migrateSessionSeq) return
    const data = res.data
    const parts: string[] = []
    if (data && data.created.length > 0) parts.push(t('app.security.policies.msg.migrateCreated', { n: data.created.length, names: data.created.map((c) => c.name).join(t('app.security.policies.common.sep')) }))
    if (data && data.remapped > 0) parts.push(t('app.security.policies.msg.migrateRemapped', { n: data.remapped }))
    if (data && !data.deleted_original) parts.push(t('app.security.policies.msg.migrateKeepOriginal'))
    mfaAwareSuccess(parts.length > 0 ? parts.join(t('app.security.policies.common.sepSemi')) : t('app.security.policies.msg.migrateDone'))
    // 退化 200（Caddy 应用失败但 DB 已提交）须持续警告可见——语言无关判定
    // （messageKey 优先，zh 标记兜底）；有退化才弹，无退化不重复 toast。
    if (isCaddyApplyDegraded(res)) showSaveResult(res, '')
    if (data && data.skipped.length > 0) {
      toast.warning(t('app.security.policies.msg.migrateSkipped', { n: data.skipped.length, reasons: data.skipped.map((s) => s.reason).join(t('app.security.policies.common.sepSemi')) }))
    }
    migrateVisible.value = false
    await fetchData()
    // 迁移后切到第一个子策略的类型 tab：混合组消失后回落谓词会选「第一个非空」，
    // 但子策略类型顺序与创建结果一致，直接跟随可避免落到不相关的非空 tab。
    const createdType = data?.created.find((c) => c.policy_type === 'stage0' || c.policy_type === 'stage1' || c.policy_type === 'stage2' || c.policy_type === 'stage3' || c.policy_type === 'response_headers')?.policy_type
    if (createdType) activeTypeTab.value = createdType as SecurityPolicyType
  } catch (error: unknown) {
    // 错误提示已由全局拦截器展示
    console.error('migrate policy failed', error)
  } finally {
    migrateSaving.value = false
  }
}

// ── 混合策略只读查看（决策：mixed 不再可编辑，唯一操作 = 更新迁移） ──
const viewPolicyVisible = ref(false)
const viewPolicyLoading = ref(false)
const viewPolicyRow = ref<PolicySummary | null>(null)
const viewPolicyDetail = ref<PolicyDetail | null>(null)
// 查看弹框标题：预置策略按 name_key 渲染，用户自建策略原文。
const viewPolicyTitle = computed<string>(() => {
  if (viewPolicyDetail.value) return presetName(viewPolicyDetail.value)
  if (viewPolicyRow.value) return presetName(viewPolicyRow.value)
  return ''
})
const viewPolicyBindings = ref<string[]>([])

const openViewDialog = async (row: PolicySummary, openSeq: number): Promise<void> => {
  viewPolicyRow.value = row
  viewPolicyVisible.value = true
  viewPolicyLoading.value = true
  viewPolicyDetail.value = null
  viewPolicyBindings.value = []
  try {
    const res = await request.get<APIResponse<{ policy: PolicyDetail; bindings: string[] }>>(`/security/policies/${row.id}`)
    if (openSeq !== policyDialogOpenSeq) return
    viewPolicyDetail.value = res.data?.policy ?? null
    viewPolicyBindings.value = res.data?.bindings ?? []
    // 查看弹框分段计数改 mergeIpEntryCount 纯计数口径（
    // 此前打开查看弹框会拉取引用名单全量条目，USTC 单源 ~460KB）
  } catch (error: unknown) {
    if (openSeq !== policyDialogOpenSeq) return
    console.error('view policy failed', error)
    viewPolicyVisible.value = false
  } finally {
    if (openSeq === policyDialogOpenSeq) viewPolicyLoading.value = false
  }
}

// 只读查看的分段内容：详情接口为字符串形态（ip_* 列表/geo* 为 JSON 文本），计数用合并口径
interface ViewPolicySection { title: string; rows: Array<{ label: string; value: string }> }
const viewPolicySections = computed<ViewPolicySection[]>(() => {
  const d = viewPolicyDetail.value
  if (!d) return []
  const trustCount = mergeIpEntryCount(ipLists.value, parseIPList(d.ip_whitelist), parseRefIds(d.ip_whitelist_refs))
  const geoCount = parseIPList(d.geoip_countries).length
  // 与编辑器/列表摘要同一计数口径（归一后长度）：库值为字符串 JSON，原样计数
  // 会把历史文件名前缀、重复值、系统基础组算成用户选择，详情与编辑器互相矛盾。
  const crsGroupCount = normalizeCrsGroups(parseIPList(d.crs_rule_groups)).length
  const excludedEntries = parseCrsExcludedRules(d.crs_excluded_rules)
  const excludedCount = excludedEntries.length
  // 路径作用域排除在只读详情披露具体前缀（去重后前 3 条 + 「等 N 条」），
  // 否则与旧行为一致仅出计数
  const excludedPaths = [...new Set(excludedEntries.filter((e) => e.scope === 'path' && e.path !== '').map((e) => e.path))]
  const customCount = parseCustomRuleIds(d.custom_rules).length
  const stage3Rows: Array<{ label: string; value: string }> = [{ label: t('app.security.policies.waf.modeLabel'), value: wafModeLabel(d.mode) }]
  if (d.mode === 'blocking' || d.mode === 'detection') {
    stage3Rows.push({ label: t('app.security.policies.waf.thresholdLabel'), value: String(d.anomaly_threshold) })
    stage3Rows.push({ label: t('app.security.policies.waf.crsGroupsLabel'), value: crsGroupCount === 0 ? t('app.security.policies.view.crsAllDefault') : t('app.security.policies.common.groupsCount', { n: crsGroupCount }) })
    stage3Rows.push({ label: t('app.security.policies.waf.exclusionLabel'), value: excludedPaths.length > 0 ? t('app.security.policies.view.excludedWithPath', { n: excludedCount, paths: excludedPaths.slice(0, 3).join(t('app.security.policies.common.sep')) + (excludedPaths.length > 3 ? t('app.security.policies.view.pathMore', { n: excludedPaths.length }) : '') }) : t('app.security.policies.common.countItems', { n: excludedCount }) })
  }
  if (d.mode !== 'off') {
    stage3Rows.push({ label: t('app.security.policies.waf.customRulesLabel'), value: t('app.security.policies.common.countItems', { n: customCount }) })
    stage3Rows.push({ label: t('app.security.policies.waf.checkResponseBody'), value: d.waf_check_response ? t('app.security.policies.status.enabled') : t('app.security.policies.status.off') })
    stage3Rows.push({ label: t('app.security.policies.waf.logRequestBody'), value: d.log_request_body ? t('app.security.policies.status.enabled') : t('app.security.policies.status.off') })
  }
  const page = d.block_page_id > 0 ? blockPages.value.find((p) => p.id === d.block_page_id) : undefined
  // 地域模式词表键（off 已在上游分支排除；未知/空模式显性说明，不得代填 deny）
  const geoipMode = d.geoip_mode ?? 'off'
  const sections: ViewPolicySection[] = [
    {
      title: t('app.security.policies.step.basic'),
      rows: [
        { label: t('app.security.policies.editor.nameLabel'), value: d.name },
        { label: t('app.security.policies.editor.descLabel'), value: d.description || '-' },
        { label: t('app.security.policies.view.typeLabel'), value: POLICY_TYPE_LABELS.mixed },
        { label: t('app.security.policies.editor.enabledLabel'), value: d.enabled ? t('app.security.policies.status.enabled') : t('app.security.policies.status.disabled') },
      ],
    },
    // 阶段 0 段恒出（与流程弹框同口径 2026-09-21：无信任名单也显「未启用」，
    // 缺环节比灰态更误导）；有名单时显条目数与模式，开关关闭标注（未启用）
    {
      title: t('app.security.policies.step.stage0'),
      rows: trustCount === 0
        ? [{ label: t('app.security.policies.stage0.trustListLabel'), value: t('app.security.policies.common.notEnabled') }]
        : [
            { label: t('app.security.policies.stage0.trustListLabel'), value: t('app.security.policies.view.trustCount', { n: trustCount, off: d.ip_whitelist_enabled === false ? t('app.security.policies.common.disabledSuffix') : '' }) },
            { label: t('app.security.policies.view.modeLabel'), value: trustHitMode('mixed', d.trust_detection) === 'detection' ? t('app.security.policies.stage0.detectDetail') : t('app.security.policies.stage0.passDetail') },
          ],
    },
    {
      title: t('app.security.policies.step.stage1'),
      rows: [
        // 与列表摘要同口径——ip_acl_enabled 开启即展示模式（即使名单为空），
        // 内容门只用于阶段能力/类型推断
        { label: t('app.security.policies.acl.divider'), value: d.ip_acl_enabled === true || hasIPACLControl(d) ? formatAclModeDetail(ipLists.value, d) : t('app.security.policies.common.notEnabled') },
        // 信任名单只归阶段 0 段（2026-09-21 用户裁定：独立阶段 0，阶段 1 不再重复展示）
        { label: t('app.security.policies.geo.geoBlockLabel'), value: (d.geoip_mode ?? 'off') !== 'off'
          ? t('app.security.policies.view.geoModeRegions', { mode: hasOwn(GEOIP_MODE_LABELS, geoipMode) ? GEOIP_MODE_LABELS[geoipMode] : geoipMode || t('app.security.policies.view.geoModeUnset'), n: geoCount })
          : (geoCount > 0 ? t('app.security.policies.summary.geoClosedKeep', { n: geoCount }) : t('app.security.policies.common.notEnabled')) },
      ],
    },
    {
      title: t('app.security.policies.step.stage2'),
      rows: [
        { label: t('common.app.views.stages.humanModeLabel'), value: (d.human_verify_mode ?? 'off') !== 'off' ? t('common.app.views.stages.humanMode_' + d.human_verify_mode) : t('app.security.policies.common.notEnabled') },
        { label: t('common.app.views.stages.humanTypeLabel'), value: (d.human_verify_mode ?? 'off') !== 'off' ? t('common.app.views.stages.humanType_' + (d.human_verify_type ?? 'slider')) : '—' },
      ],
    },
    { title: t('app.security.policies.step.stage3'), rows: stage3Rows },
    {
      title: t('app.security.policies.step.blockPage'),
      rows: [
        { label: t('app.security.policies.bp.pageLabel'), value: d.block_page_id > 0
          ? t('app.security.policies.view.pageWithStatus', { name: page?.name ?? t('app.security.policies.common.pageNum', { n: d.block_page_id }), code: d.block_status_code || 403 })
            + ' · ' + t(`app.security.policies.bp.response${d.block_response_mode === 'html' ? 'Html' : d.block_response_mode === 'json' ? 'Json' : 'Auto'}`)
          : t((d.human_verify_mode && d.human_verify_mode !== 'off') || d.cc_detect_enabled ? 'app.security.policies.bp.stage2BuiltinPageLegacy' : 'app.security.policies.bp.noPageDefault') },
        { label: t('app.security.policies.view.attributionLabel'), value: t('app.security.policies.view.attributionValue') },
      ],
    },
  ]
  if (responseHeadersHaveNonDefault(d)) {
    sections.splice(sections.length - 1, 0, {
      title: POLICY_TYPE_LABELS.response_headers,
      rows: responseHeaderPreviewRows(d).map((header) => ({
        label: header.name,
        value: header.status === 'unmanaged' ? t('app.security.policies.responseHeaders.previewUnmanaged') : header.value,
      })),
    })
  }
  return sections
})

const viewPolicyBoundRuleRows = computed(() => viewPolicyBindings.value.map((caddyId) => {
  const rule = allRules.value.find((r) => r.caddy_id === caddyId)
  return { caddyId, name: rule?.name || caddyId, domain: rule?.domain || '', listenPort: rule?.listen_port ?? 0 }
}))

// 只读查看底部唯一操作：更新迁移（关查看框 → 开迁移预演）
const openMigrateFromView = (): void => {
  const row = viewPolicyRow.value
  if (!row) return
  viewPolicyVisible.value = false
  openMigrateDialog(row)
}

// ── 行级「绑定规则」（不经编辑器；与规则页「安全」弹框共享 SecurityBindingEditor） ──
const bindRulesVisible = ref(false)
const bindRulesPolicy = ref<PolicySummary | null>(null)
// 数据就绪门（与 Rules.vue 的 securityBindingsLoading/Error 同源）：编辑器语义是
// 「整集替换/全量重置」，以加载中/失败时的旧快照或空快照打开，会按错误的 delta
// 提交——界面提示更新成功，实际未被看到的既有绑定仍保留。
const securityBindingsLoading = ref(true)
const securityBindingsFailed = ref(false)
const bindRulesOpening = ref(false)

const refreshBindingsSnapshot = async (): Promise<boolean> => {
  securityBindingsLoading.value = true
  try {
    const res = await request.get<APIResponse<Record<string, BindingInfo[]>>>('/security/bindings')
    securityBindings.value = res.data || {}
    securityBindingsFailed.value = false
    return true
  } catch {
    securityBindingsFailed.value = true
    return false
  } finally { securityBindingsLoading.value = false }
}

const openBindRulesDialog = async (row: PolicySummary): Promise<void> => {
  if (securityBindingsLoading.value || securityBindingsFailed.value || bindRulesOpening.value) {
    toast.warning(securityBindingsLoading.value ? t('app.security.policies.msg.bindingsLoading') : t('app.security.policies.msg.bindingsFailedReload'))
    return
  }
  bindRulesOpening.value = true
  try {
    // 打开前重取一次快照（保存是全量替换，旧快照的 delta 不等于当前真实绑定集）
    if (!(await refreshBindingsSnapshot())) {
      toast.error(t('app.security.policies.msg.bindingsRefreshFailed'))
      return
    }
    bindRulesPolicy.value = row
    bindRulesVisible.value = true
  } finally { bindRulesOpening.value = false }
}
const onBindRulesSaved = (): void => { void fetchData() }
const allRules = ref<Rule[]>([])
const securityBindings = ref<Record<string, BindingInfo[]>>({})
const dialogVisible = ref(false)
const editingId = ref<number | null>(null)
const ipACLList = ref<string[]>([])
const ipWhitelist = ref<string[]>([])
const ipWhitelistEnabled = ref(false)
// —— 可复用 IP 地址列表引用（refs）：与内联名单位列存储（ID 数组），保存时序列化
// 为 JSON 数组文本（ip_acl_list_refs / ip_whitelist_refs）；生效口径 = 内联 ∪ 引用条目。
const ipACLListRefs = ref<number[]>([])
const ipWhitelistRefs = ref<number[]>([])
// 引用列表载荷：页面加载/向导打开时刷新，供引用选择器 / 合计条数 / 冲突比较共用。
// v2.3.2 弹框性能重构后续：列表载荷不再内联 entries（大名单 460KB/行）——
// 条目值按需经 GET /security/ip-lists/:id 拉取，落跨组件共享缓存（见下）；
// 仅需条数的口径（列表页摘要/向导 hint）一律走 entry_count，不背条目。
interface IPListRefOption { id: number; name: string; name_key?: string; category?: string; entry_count: number; system?: boolean; entries?: Array<{ value: string; remark: string }> }
const ipLists = ref<IPListRefOption[]>([])
// 引用选择器分组（2026-09-24 用户裁定）：内置威胁名单恒置顶，与自定义列表
// 分组展示（el-option-group 自带分隔线+组标题）。
// 搜索引擎爬虫名单不是威胁（2026-12-19 用户裁定）：按后端播种的 category 从
// 「内置威胁名单」分组里分出来自成一组；它仍是系统名单，只在内置名单可引用的
// 黑名单模式出现。
const isCrawlerList = (row: IPListRefOption): boolean => row.category === CRAWLER_LIST_CATEGORY
const builtinIpLists = computed(() => ipLists.value.filter((l) => l.system && !isCrawlerList(l)))
const crawlerIpLists = computed(() => ipLists.value.filter((l) => l.system && isCrawlerList(l)))
const customIpLists = computed(() => ipLists.value.filter((l) => !l.system))
// 引用名单条目：复用 utils/securityStages 的跨组件共享缓存（代际守卫 + 在途
// 去重，IPLocationAction / TriggerDetailDialog 同源）。模块缓存是普通对象，
// 视图侧以本地镜像 + 订阅保持响应式；写动作经 invalidate 清空后镜像即时刷新。
const ipListEntries = ref<Record<number, string[]>>({ ...sharedEntriesCache })
const unregisterIpListEntries = subscribeSharedEntriesCache(() => {
  ipListEntries.value = { ...sharedEntriesCache }
})
onUnmounted(unregisterIpListEntries)

// 按需补齐引用名单条目（只对未缓存 id 发请求；代际守卫保证写动作后在途响应
// 不会把失效前的旧条目回填）。镜像只在缓存确有新增时重建：命中原缓存仍重建会
// 让全部依赖 ipListEntries 的 computed（跨策略名单并集/Set、本策略合并计数）
// 在每次名单增删时全量重算——万级名单 × N 条启用策略的代价落在下拉增删上。
const ensureIpListEntries = async (ids: number[]): Promise<void> => {
  const cachedBefore = Object.keys(sharedEntriesCache).length
  await ensureSharedEntries(ids, async (id) => {
    const res = await request.get<APIResponse<{ id: number; entries?: Array<{ value: string }> }>>(`/security/ip-lists/${id}`)
    return (res.data?.entries || []).map((e) => e.value.trim()).filter((v) => v !== '')
  })
  if (Object.keys(sharedEntriesCache).length !== cachedBefore) ipListEntries.value = { ...sharedEntriesCache }
}

// Lazy 地址名单（专业版商业 IP 情报库的两个分级）是内置名单行，直接出现在「引用名单」的
// 内置分组里，不在策略里单独占一块配置区：有授权、本地已有数据且内存盘在位才可选；未授权、
// 未更新、内存盘未挂载或状态读取失败时禁用，并在选项文字后给出原因（已选引用仍按名单行显示，不丢标签）。
const LAZY_ADDRESS_OPTION_KEYS = {
  'default_preset.lazyAddressTier1': 'app.security.policies.lazyAddressRefs.optionTier1',
  'default_preset.lazyAddressTier2': 'app.security.policies.lazyAddressRefs.optionTier2',
} as const
interface LazyBuiltinThreatListsResponse {
  licensed: boolean
  installed: boolean
  blocked_reason?: '' | 'ram_disk_missing' | 'cloud_services_off'
  lists: Array<{ name: string; list_id: number; entry_count: number }>
}
const lazyAddressSelectable = ref(false)
const lazyAddressUnavailableReason = ref('')
const isLazyAddressList = (row: IPListRefOption): boolean => row.name_key !== undefined && hasOwn(LAZY_ADDRESS_OPTION_KEYS, row.name_key)
const builtinListOptionLabel = (row: IPListRefOption): string => {
  if (!isLazyAddressList(row)) return t('app.security.policies.common.listWithNameCount', { name: presetName(row), count: row.entry_count })
  const name = t(LAZY_ADDRESS_OPTION_KEYS[row.name_key as keyof typeof LAZY_ADDRESS_OPTION_KEYS])
  const label = t('app.security.policies.common.listWithNameCount', { name, count: row.entry_count })
  return lazyAddressSelectable.value ? label : `${label} · ${lazyAddressUnavailableReason.value}`
}
const fetchLazyAddressAvailability = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<LazyBuiltinThreatListsResponse>>('/security/threat-lists/builtin', { silent: true })
    const data = res.data
    if (!data || !Array.isArray(data.lists)) throw new TypeError('missing Lazy builtin lists')
    lazyAddressSelectable.value = data.licensed === true && data.installed === true && !data.blocked_reason
    lazyAddressUnavailableReason.value = t(
      data.licensed !== true
        ? 'app.security.policies.lazyAddressRefs.optionUnlicensed'
        : data.blocked_reason === 'cloud_services_off'
          ? 'app.security.policies.lazyAddressRefs.optionCloudServicesOff'
          : data.blocked_reason === 'ram_disk_missing'
            ? 'app.security.policies.lazyAddressRefs.optionRamDiskMissing'
            : 'app.security.policies.lazyAddressRefs.optionNotInstalled',
    )
  } catch {
    // 读取失败按不可选处理（不伪造可引用）。
    lazyAddressSelectable.value = false
    lazyAddressUnavailableReason.value = t('app.security.policies.lazyAddressRefs.optionUnavailable')
  }
}
const fetchIpLists = async (seq?: number): Promise<void> => {
  void fetchLazyAddressAvailability()
  try {
    const res = await request.get<APIResponse<IPListRefOption[]>>('/security/ip-lists')
    // 带序列号调用（openDialog）时丢弃过期返回——对话框快速关闭重开后，
    // 旧会话的在途响应不得覆盖新会话已刷新的引用列表缓存
    if (seq !== undefined && seq !== policyDialogOpenSeq) return
    ipLists.value = res.data || []
  } catch { /* 静默失败：引用选择器退化为空列表，冲突比较回退内联口径 */ }
}
// 合并内联 + 引用列表条目（按精确字符串去重，与 v1 匹配口径一致）；缓存中缺失的
// 引用列表跳过（防御性回退为仅内联）。内核统一在 utils/securityStages
// mergeIpEntryValues，本处仅适配共享条目缓存数据源成形。
const mergeIpEntries = (inline: string[], refs: number[]): string[] =>
  mergeIpEntryValues(inline, refs.map((id) => ipListEntries.value[id] ?? []))
// 条数-only 合并口径（列表页摘要用，不拉条目值）：内联去重数 + Σ引用名单
// entry_count。与 mergeIpEntries 的去重合计可能略有出入（内联与引用重叠时），
// 仅作列表页一行摘要展示；精确合计以向导内（条目已加载）为准。
// 本地 mergedIpEntryCount 与 utils/securityStages 共享
// mergeIpEntryCount 逐字重复——删除本地实现，调用点直连共享函数。
// 引用侧合计条数（各列表条目数之和，不去重——去重后的合计在 hint 的「合计」中给出）
const selectedRefEntryCount = (refs: number[]): number => refs.reduce((sum, id) => sum + (ipLists.value.find((l) => l.id === id)?.entry_count ?? 0), 0)
const aclMergedCount = computed(() => mergeIpEntries(ipACLList.value, ipACLListRefs.value).length)
// 保存校验用纯计数口径（不依赖按步惰性拉取的条目值——编辑态跳步
// 直达预览时 mergeIpEntries 会漏未加载列表致假性「名单为空」阻断保存）
const aclSaveCount = computed(() => mergeIpEntryCount(ipLists.value, ipACLList.value, ipACLListRefs.value))
const aclRefHint = computed(() => t('app.security.policies.hint.refCombo', { inline: ipACLList.value.length, refs: selectedRefEntryCount(ipACLListRefs.value), total: aclMergedCount.value }))
const showAclRefHint = computed(() => ipACLList.value.length > 0 || ipACLListRefs.value.length > 0)
const whitelistMergedCount = computed(() => mergeIpEntries(ipWhitelist.value, ipWhitelistRefs.value).length)
const whitelistSaveCount = computed(() => mergeIpEntryCount(ipLists.value, ipWhitelist.value, ipWhitelistRefs.value))
const whitelistRefHint = computed(() => t('app.security.policies.hint.refCombo', { inline: ipWhitelist.value.length, refs: selectedRefEntryCount(ipWhitelistRefs.value), total: whitelistMergedCount.value }))
const showWhitelistRefHint = computed(() => ipWhitelist.value.length > 0 || ipWhitelistRefs.value.length > 0)
// 本策略既有 ip_blacklist（仅用于跨策略冲突比较；本对话框不编辑该字段，
// 保存时由后端指针语义自动保留原值）
const ipBlacklistSelf = ref<string[]>([])
const geoipCountries = ref<string[]>([])
const crsRuleGroups = ref<string[]>([])
const boundRules = ref<string[]>([])

// 解绑/规则集变化即作废对应暂存执行序（移除后重加按基线序重新开始）。
// 位置约束：watch 在 setup 期即注册，必须晚于 boundRules 声明（TDZ）。
watch(boundRules, (rules) => {
  const alive = new Set(rules)
  const entries = Object.entries(bindingOrderEdits.value)
  if (entries.every(([cid]) => alive.has(cid))) return
  const next: Record<string, number[]> = {}
  for (const [cid, order] of entries) {
    if (alive.has(cid)) next[cid] = order
  }
  bindingOrderEdits.value = next
}, { immediate: true })

const originalBoundRules = ref<string[]>([])
// 策略对话框打开序列号——丢弃在途详情 GET 的过期返回。
let policyDialogOpenSeq = 0

// 步骤条按阶段序重排（实体单职化）：基础信息 → 阶段 1 → 阶段 2 → 阶段 3 → 拦截页 → 关联规则 → 预览；
// 可见性按策略类型裁剪（visibleSteps），无该阶段的步骤不出现
const WIZARD_STEP = {
  BASIC: 0,
  TRUST: 1,
  IP_ACL: 2,
  CC: 3,
  WAF_RULES: 4,
  BLOCK_PAGE: 5,
  BINDINGS: 6,
  PREVIEW: 7,
  STANDARD_HEADERS: 8,
  CONTENT_SECURITY: 9,
} as const
type WizardStep = (typeof WIZARD_STEP)[keyof typeof WIZARD_STEP]
const WIZARD_STEP_META: Record<WizardStep, { title: string; icon: typeof InfoFilled }> = {
  [WIZARD_STEP.BASIC]: { title: t('app.security.policies.step.basic'), icon: InfoFilled },
  [WIZARD_STEP.TRUST]: { title: t('app.security.policies.step.stage0'), icon: Connection },
  [WIZARD_STEP.IP_ACL]: { title: t('app.security.policies.step.stage1'), icon: Connection },
  [WIZARD_STEP.CC]: { title: t('app.security.policies.step.stage2'), icon: Odometer },
  [WIZARD_STEP.WAF_RULES]: { title: t('app.security.policies.step.stage3'), icon: Lock },
  [WIZARD_STEP.BLOCK_PAGE]: { title: t('app.security.policies.step.blockPage'), icon: Document },
  [WIZARD_STEP.BINDINGS]: { title: t('app.security.policies.step.bindings'), icon: Link },
  [WIZARD_STEP.PREVIEW]: { title: t('app.security.policies.step.preview'), icon: Check },
  [WIZARD_STEP.STANDARD_HEADERS]: { title: t('app.security.policies.step.standardHeaders'), icon: Lock },
  [WIZARD_STEP.CONTENT_SECURITY]: { title: t('app.security.policies.step.contentSecurity'), icon: Document },
}
const currentStep = ref<WizardStep>(WIZARD_STEP.BASIC)
// 步骤切换后派发 resize：驱动 EP 重算 label 宽度（auto 已知缺陷），并让隐藏步骤内挂载的
// FormNote 拿到非零尺寸后重测（规则向导同款；机制见 FormNote 的待显示重测注释）。
watch(currentStep, () => window.dispatchEvent(new Event('resize')))
// 条目值惰性拉取：进入 IP/信任编辑、拦截页、关联规则或配置预览时补齐缺失
// 条目——后三步同样消费引用条目：拦截页的「该阶段是否会产生拦截」能力门按
// 合并条目数判定（编辑态可点步骤条直接跳转），关联规则/预览的冲突链与预览
// 亦同。漏掉拦截页会让引用型 ACL 在该步被误判为「不会产生该阶段拦截」。
watch([currentStep, ipACLList, ipWhitelist, ipACLListRefs, ipWhitelistRefs], ([step]) => {
  if (step !== WIZARD_STEP.IP_ACL && step !== WIZARD_STEP.TRUST
    && step !== WIZARD_STEP.BLOCK_PAGE && step !== WIZARD_STEP.BINDINGS
    && step !== WIZARD_STEP.PREVIEW) return
  const hasContent = ipACLList.value.length > 0 || ipWhitelist.value.length > 0 ||
    ipBlacklistSelf.value.length > 0 || ipACLListRefs.value.length > 0 || ipWhitelistRefs.value.length > 0
  if (!hasContent) return
  const ids = [...ipACLListRefs.value, ...ipWhitelistRefs.value]
  // 只补本策略 + 共绑 peer 的引用名单（原实现汇总全部策略——含 stage2/3 与
  // 被禁用策略，会把内置威胁大库（单源数百 KB × 若干）整批下载）。无共绑时
  // 冲突警告的「若绑定同一规则」兜底路径按 inline 口径降级（引用条目缺失时
  // mergeIpEntries 跳过该 id），不再为此全量预取。
  const coIds = coBoundPeerIds.value
  for (const p of policies.value) {
    if (!coIds.has(p.id)) continue
    ids.push(...parseRefIds(p.ip_acl_list_refs), ...parseRefIds(p.ip_whitelist_refs))
  }
  void ensureIpListEntries(ids)
})

// 新建类型纵向列表选项（任务 C：与 el-form-item 同构的独立 radio 列表）
const POLICY_TYPE_CREATE_OPTIONS: ReadonlyArray<{ value: 'stage0' | 'stage1' | 'stage2' | 'stage3' | 'response_headers'; label: string }> = [
  { value: 'stage0', label: t('app.security.policies.type.stage0') },
  { value: 'stage1', label: t('app.security.policies.type.stage1') },
  { value: 'stage2', label: t('app.security.policies.type.stage2') },
  { value: 'stage3', label: t('app.security.policies.type.stage3') },
  { value: 'response_headers', label: t('app.security.policies.type.response_headers') },
]
// ── 策略类型（实体单职化）：新建先选类型；编辑态类型由行推断/后端 policy_type 携带 ──
const createPolicyType = ref<'stage0' | 'stage1' | 'stage2' | 'stage3' | 'response_headers'>('stage0')
watch(createPolicyType, (t) => {
  // 新建人机验证策略：默认智能触发（off 会让该类型不产生任何渲染面），触发条件按默认档位给推荐值
  if (t === 'stage2' && form.value.human_verify_mode === 'off') {
    form.value.human_verify_mode = 'auto'
    ensureCcDefaultPreset()
  }
})
const editingPolicyType = ref<SecurityPolicyType | null>(null)
const editorPolicyType = computed<SecurityPolicyType>(() =>
  editingId.value === null ? createPolicyType.value : (editingPolicyType.value ?? 'mixed'))

// 信任名单在编辑器内的生效口径（与保存载荷 trustEnabledForPolicyType 同源）：
// 阶段 0 恒启用——新建阶段 0 时 ipWhitelistEnabled 初值 false 且向导没有开关控件，
// 告警/预览若各自读开关会把恒启用的信任条目判成零生效（跨策略冲突静默）。
const trustEnabledInEditor = computed(() => trustEnabledForPolicyType(editorPolicyType.value, ipWhitelistEnabled.value))

// 弹框副标题按策略类型描述；mixed/缺省保持兼容组总述文案
const EDITOR_SUBTITLES: Record<SecurityPolicyType, string> = {
  stage0: t('app.security.policies.editor.subStage0'),
  stage1: t('app.security.policies.editor.subStage1'),
  stage2: t('app.security.policies.editor.subStage2'),
  stage3: t('app.security.policies.editor.subStage3'),
  response_headers: t('app.security.policies.responseHeaders.editorSubtitle'),
  mixed: t('app.security.policies.editor.subMixed'),
}

// 单职化（2026-11-12 用户裁定，四阶段）：一条策略只含一个阶段——
// stage2=CC 防护（人机挑战是它的动作）、stage3=内容防护（WAF），互斥不共存；
// mixed 兼容组例外。旧编号 stage4 已在读入侧归一，不再参与谓词。
const typeAllowsStage = (stage: 0 | 1 | 2 | 3): boolean =>
  editorPolicyType.value === 'mixed' || editorPolicyType.value === `stage${stage}`
// 挑战/CC 检测阈值属阶段 2（CC 防护）。旧编号 stage4 由 normalizePolicyType 归一。
const typeAllowsCC = computed(() => normalizePolicyType(editorPolicyType.value) === 'stage2' || editorPolicyType.value === 'mixed')

const visibleSteps = computed<readonly WizardStep[]>(() => {
  const steps: WizardStep[] = [WIZARD_STEP.BASIC]
  if (editorPolicyType.value === 'response_headers') {
    steps.push(WIZARD_STEP.STANDARD_HEADERS, WIZARD_STEP.CONTENT_SECURITY, WIZARD_STEP.BINDINGS, WIZARD_STEP.PREVIEW)
    return steps
  }
  if (typeAllowsStage(0)) steps.push(WIZARD_STEP.TRUST)
  if (typeAllowsStage(1)) steps.push(WIZARD_STEP.IP_ACL)
  if (typeAllowsStage(2)) steps.push(WIZARD_STEP.CC)
  if (typeAllowsStage(3)) steps.push(WIZARD_STEP.WAF_RULES)
  // 阶段 0（直通/记录不拦截）无拦截页步骤；阶段 2 可配挑战页（2026-09-25 用户裁定）
  if (editorPolicyType.value !== 'stage0') steps.push(WIZARD_STEP.BLOCK_PAGE)
  steps.push(WIZARD_STEP.BINDINGS, WIZARD_STEP.PREVIEW)
  return steps
})

const visualStepIndex = computed(() => {
  const index = visibleSteps.value.indexOf(currentStep.value)
  return index >= 0 ? index : 0
})

// 类型切换（新建态）后当前步可能被裁剪——回落到基础信息
watch(visibleSteps, (steps) => {
  if (!steps.includes(currentStep.value)) currentStep.value = WIZARD_STEP.BASIC
})

const rulePickerVisible = ref(false)
const pickerSearch = ref('')
// 协议筛选（默认 HTTP）：全部/HTTP/TCP 三档。默认档不是「全部」是有意裁定——
// TCP（L4 阶段 0/1）放开前选择器只见 HTTP，放开后混排，默认 HTTP 保持既有视野。
const pickerProtoFilter = ref<'all' | 'http' | 'tcp'>('http')
const pickerSelected = ref<string[]>([])
const defaultForm = () => ({ name: '', description: '', enabled: true, mode: 'off', anomaly_threshold: 5, ip_acl_enabled: false, ip_acl_mode: 'allow', block_page_id: 1, block_status_code: 403, block_response_mode: 'auto', geoip_enabled: false, geoip_mode: 'deny', geoip_crawler_exempt: false, geoip_crawler_engines: ['googlebot', 'bingbot', 'baiduspider'], waf_check_response: false, log_request_body: false, trust_detection: false, human_verify_mode: 'off', human_verify_type: 'slider', human_verify_ttl: 15, human_exempt_paths: [] as string[], cc_detect_enabled: false, cc_rps_limit: 40, cc_rps_window: 10, cc_4xx_ratio: 80, cc_min_requests: 20, cc_4xx_count: 0, cc_session_anomaly: false, cc_session_ua_threshold: 5, cc_trigger_action: 'challenge', cc_queue_wait_sec: 0, ...emptyResponseHeadersPolicy() })

const form = ref(defaultForm())
const responseBaselineMode = computed<ResponseHeadersBaselineMode>({
  get: () => responseHeadersBaselineMode(form.value),
  set: (mode) => { form.value = applyResponseHeadersBaseline(form.value, mode) },
})
// 标准安全头只有一个启用开关：关 = 五项全部不管理；开 = 三项标准头取推荐值
// （HSTS 与内容安全策略各自独立配置，开开关不会打开它们）。
const responseHeadersEnabled = computed(() => responseBaselineMode.value !== 'off')
const onResponseHeadersEnabledChange = (enabled: boolean): void => {
  responseBaselineMode.value = enabled ? 'recommended' : 'off'
}
const frameOptionDesc = computed(() => {
  if (form.value.response_headers_x_frame_options === 'DENY') return 'app.security.policies.responseHeaders.frameDenyDesc'
  if (form.value.response_headers_x_frame_options === 'SAMEORIGIN') return 'app.security.policies.responseHeaders.frameSameOriginDesc'
  return ''
})
const referrerOptionDesc = computed(() => {
  if (form.value.response_headers_referrer_policy === 'strict-origin-when-cross-origin') return 'app.security.policies.responseHeaders.referrerRecommendedDesc'
  if (form.value.response_headers_referrer_policy === 'no-referrer') return 'app.security.policies.responseHeaders.referrerNoneDesc'
  return ''
})
const responsePreviewRows = computed(() => responseHeaderPreviewRows(form.value))
const onResponseHSTSEnabledChange = (enabled: boolean): void => {
  form.value = withResponseHeadersHSTSEnabled(form.value, enabled)
}
const onResponseCSPModeChange = (mode: ResponseSecurityCSPMode): void => {
  if (mode !== 'off' && form.value.response_headers_csp_value.trim() === '') {
    const config = defaultResponseSecurityCSPConfig('general')
    form.value.response_headers_csp_template = 'general'
    form.value.response_headers_csp_config = serializeResponseSecurityCSPConfig(config)
    form.value.response_headers_csp_value = buildResponseSecurityCSPValue('general', config, form.value.response_headers_csp_value)
  }
  form.value.response_headers_csp_mode = mode
}
const onFrameAncestorsGuidance = (value: 'SAMEORIGIN' | 'DENY' | 'off'): void => {
  form.value.response_headers_x_frame_options = value
}
// v2.3.8 爬虫豁免引擎注册表（geoipnames 单源镜像；ID 稳定——后端白名单校验）
const crawlerEngineOptions = [
  { id: 'googlebot', name: 'Google' },
  { id: 'bingbot', name: 'Bing' },
  { id: 'baiduspider', name: t('app.security.policies.crawler.baidu') },
  { id: 'sogouspider', name: t('app.security.policies.crawler.sogou') },
  { id: 'so360spider', name: '360' },
  { id: 'yisouspider', name: t('app.security.policies.crawler.yisou') },
  { id: 'petalbot', name: t('app.security.policies.crawler.petal') },
  { id: 'duckduckbot', name: 'DuckDuckGo' },
  { id: 'yandexbot', name: 'Yandex' },
  { id: 'gptbot', name: t('app.security.policies.crawler.gpt') },
  { id: 'deepseekbot', name: t('app.security.policies.crawler.deepseek') },
  { id: 'claudebot', name: 'Anthropic Claude' },
  { id: 'perplexitybot', name: 'Perplexity' },
  { id: 'kimisearchbot', name: t('app.security.policies.crawler.kimi') },
  { id: 'bytespider', name: t('app.security.policies.crawler.bytespider') },
]
const selectedCustomRules = ref<number[]>([])
// action/enabled/conditions 供按 Coraza 相位判定真实拦截能力（stageCapableOf）
const allCustomRules = ref<SecurityStageCustomRule[]>([])

// 返回是否加载成功——聚焦流程需区分
// 「列表加载失败」与「策略确已删除」，否则瞬时失败会被误报为「已被删除」。
const fetchData = async (): Promise<boolean> => {
  loading.value = true
  // 行级「绑定规则」的就绪门：主数据/辅助数据都在本次 allSettled 里，门随整体结束释放
  securityBindingsLoading.value = true
  try {
    // allSettled 替代 all——策略主数据失败才整体报错，
    // 辅助数据（规则/CRS 选项/拦截页/绑定/用户）部分失败保留已有数据，
    // 避免「保存策略后任一辅助端点失败 → 整个列表不刷新」的 stale 状态。
    const [polRes, ruleRes, crsRes, bpRes, crRes, bindRes, userRes, ipListRes] = await Promise.allSettled([
      request.get<APIResponse<PolicySummary[]>>('/security/policies'),
      request.get<APIResponse<Rule[]>>('/rules'),
      fetchAllCrsRuleFiles(),
      request.get<APIResponse<BlockPage[]>>('/security/block-pages'),
      request.get<APIResponse<SecurityStageCustomRule[]>>('/security/custom-rules'),
      request.get<APIResponse<Record<string, BindingInfo[]>>>('/security/bindings'),
      request.get<APIResponse<UserListItem[]>>('/users'),
      // IP 地址列表缓存：列表页「IP 控制」能力判定/提示与冲突比较需要引用条目合并口径
      request.get<APIResponse<IPListRefOption[]>>('/security/ip-lists'),
    ])
    if (polRes.status === 'rejected') {
      console.error('Failed to load policies data:', polRes.reason)
      // 错误态显性化——保留旧数据（若有），横幅+重试由模板渲染
      policiesLoadError.value = true
      auxLoadFailures.value = []
      return false
    }
    // 阶段序严格排序（2026-11-12 用户裁定，四阶段）：stage0→stage3，mixed 垫底。
    // 同阶段按名称 localeCompare 稳定；policyTypeOf 已归一旧编号，无 stage4 档。
    policies.value = (polRes.value.data || []).slice().sort((a, b) => {
      const order = { stage0: 0, stage1: 1, stage2: 2, stage3: 3, response_headers: 4, mixed: 5 }
      const oa = order[policyTypeOf(a)] ?? 5, ob = order[policyTypeOf(b)] ?? 5
      return oa !== ob ? oa - ob : a.name.localeCompare(b.name)
    })
    policiesLoadError.value = false
    const failures: string[] = []
    if (ruleRes.status === 'fulfilled') allRules.value = ruleRes.value.data || []
    else failures.push(t('app.security.policies.aux.rules'))
    if (crsRes.status === 'fulfilled') crsRuleOptions.value = crsRes.value || []
    else failures.push(t('app.security.policies.aux.crsOptions'))
    if (bpRes.status === 'fulfilled') { blockPages.value = bpRes.value.data || []; blockPagesLoaded.value = true }
    else failures.push(t('app.security.policies.aux.blockPages'))
    if (crRes.status === 'fulfilled') allCustomRules.value = crRes.value.data || []
    else failures.push(t('app.security.policies.aux.customRules'))
    if (bindRes.status === 'fulfilled') { securityBindings.value = bindRes.value.data || {}; securityBindingsFailed.value = false }
    else { failures.push(t('app.security.policies.aux.bindings')); securityBindingsFailed.value = true }
    if (userRes.status === 'fulfilled') users.value = userRes.value.data || []
    else failures.push(t('app.security.policies.aux.users'))
    if (ipListRes.status === 'fulfilled') ipLists.value = ipListRes.value.data || []
    else failures.push(t('app.security.policies.aux.ipLists'))
    auxLoadFailures.value = failures
    if (failures.length > 0) console.warn(t('app.security.policies.list.auxFailBanner', { items: failures.join(t('app.security.policies.common.sep')) }))
    return true
  } catch (error: unknown) {
    console.error('Failed to load policies data:', error)
    policiesLoadError.value = true
    return false
  } finally {
    loading.value = false
    securityBindingsLoading.value = false
  }
}

// JSON 数组文本解析走 utils/securityStages（单源）：文本 JSON.parse 后委托
// parseUnknownIds 的对象/数字双形态守卫（收敛——原与本模块
// parseUnknownIds 同构两份，存在漂移风险）。
const parseCustomRuleIds = (raw: string | undefined): number[] => {
  if (!raw) return []
  try {
    return parseUnknownIds(JSON.parse(raw))
  } catch { return [] }
}

// CRS 规则组/基础设施 ID 的取值口径全部收敛在 utils/crsGroups（后端 Include 以
// 两位组代码为键；可识别形态归一、不可识别形态原样保留，见该模块文件头）。

// crsOptionCode 从 CRS 文件名提取展示组码（REQUEST-942-*.conf → "942"）——
// 解析单源 utils/securityStages.parseCrsFilename；非 CRS 文件名原样返回。
const crsOptionCode = (filename: string): string => {
  const info = parseCrsFilename(filename)
  return info ? `9${info.code}` : filename
}

// crsOptionPhase（用户反馈）：CRS 规则文件分请求/响应两个阶段——REQUEST-*
// 为请求阶段（请求行/头/参数/体），RESPONSE-* 为响应阶段（响应体）。选项
// 必须区分阶段，否则「942 · SQL 注入」与「955 · Webshell」无法看出分别作用
// 于请求还是响应。命名取 CRS 官方 phase 术语的最简中文：请求 / 响应
//（REQUEST 规则查的不只是请求体，叫「请求体」不准确）。
const crsOptionPhase = (filename: string): string => parseCrsFilename(filename)?.phase ?? t('app.security.policies.waf.phaseRequest')

// 规则组/排除目标级联的已知值全集（两位组号 ∪ 索引规则 ID）——命中即无需 ghost 兜底
const crsKnownTargetValues = computed<Set<string>>(() =>
  new Set([...crsGroupOptions.value.map((o) => o.value), ...crsIndexOptions.value.map((o) => o.id)]))

// ghost 兜底：已选/已存值不在已知值集（CRS 更新后消失的规则 ID/组码、旧字符串数组
// 遗留的文件名/区间形态）时派生可读标签，避免控件回退显示裸值。级联无法映射路径
// 的值（多选侧 ghost 标签 / 排除行 ghost 文本）共用此语义。
interface CrsGhostOption { value: string; label: string; title: string }
const crsGhostOptionFor = (value: string): CrsGhostOption | null => {
  const v = value.trim()
  if (v === '' || crsKnownTargetValues.value.has(v)) return null
  if (parseCrsFilename(v)) {
    const fileRule = crsRuleOptions.value.find((r) => r.filename === v)
    const label = fileRule
      ? t('app.security.policies.waf.fileMetaCat', { phase: crsOptionPhase(v), code: crsOptionCode(v), category: fileRule.category })
      : t('app.security.policies.waf.fileMeta', { phase: crsOptionPhase(v), code: crsOptionCode(v) })
    return { value: v, label, title: v }
  }
  if (/^\d{6}$/.test(v)) {
    // 陈旧判定仅在索引成功加载后生效——加载失败/在途时不得把规则 ID 误标为已移除
    if (!crsIndexLoaded.value) return null
    return { value: v, label: t('app.security.policies.waf.ghostRule', { v }), title: v }
  }
  if (/^\d{2}$/.test(v)) {
    // 两数字组码组：旧版 CRS 遗留的失效组码（如 10/12，当前 CRS 4.x 已无对应文件）。
    // 守卫：规则文件列表未加载/失败（该列表恒 27 组，空=未就绪）时不标记，防误报。
    if (crsRuleOptions.value.length === 0) return null
    if (CRS_HIDDEN_GROUP_CODES.includes(v)) {
      const label = t('app.security.policies.waf.ghost99', { v })
      return { value: v, label, title: label }
    }
    const label = t('app.security.policies.waf.ghostGroup', { v })
    return { value: v, label, title: label }
  }
  return { value: v, label: v, title: v }
}
// 规则组多选框的 ghost 标签（按当前选中值派生）：级联无法映射路径的值以此呈现，可删除
const crsGroupGhostTags = computed<CrsGhostOption[]>(() =>
  crsRuleGroups.value.map(crsGhostOptionFor).filter((o): o is CrsGhostOption => o !== null))

const removeCrsGroupValue = (value: string): void => {
  crsRuleGroups.value = crsRuleGroups.value.filter((v) => v !== value)
}

// crsResponsePhaseGroupCodes：响应阶段 CRS 类别两位代码
//（950-956/980）——这些组仅在「检查响应体」开启时才被后端 Include
//（security.go:169-177），否则静默 no-op。用于给选中响应组但开关关闭的用户
// 一个针对性提示。959 响应评估为系统基础组（随响应检查开启由后端强制加载，
// 不再出现在可选组中），不在此列。
const crsResponsePhaseGroupCodes = ['50', '51', '52', '53', '54', '55', '56', '80']
const hasResponsePhaseGroupWithoutCheck = computed(
  () => (form.value.mode === 'blocking' || form.value.mode === 'detection') && !form.value.waf_check_response && crsRuleGroups.value.some((g) => crsResponsePhaseGroupCodes.includes(/^\d{6}$/.test(g) && g.startsWith('9') ? g.slice(1, 3) : g)),
)

// 区间遗留形态（6 位数字 a-b / a:b）单源判定：评估组排除交集判定与排除行
// ghost 释义共用同一正则（两个消费面必须对「什么算区间形态」口径一致）。
const CRS_RANGE_TARGET_RE = /^(\d{6})\s*[-:]\s*(\d{6})$/
// 拦截评估规则（949 请求阻断评估 / 959 响应评估）排除判定：拦截模式下这两组负责
// 按异常阈值执行阻断，排除后阈值拦截失效。目标形态覆盖两位组号 49/59、949xxx/959xxx
// 六位规则 ID、REQUEST-949-*/-* 文件名，以及与 949000-949999 /
// 959000-959999 相交的区间遗留形态。
const isEvalGroupExclusionTarget = (target: string): boolean => {
  const t = target.trim()
  if (t === '') return false
  if (/^\d{2}$/.test(t)) return t === '49' || t === '59'
  if (/^\d{6}$/.test(t)) return t.startsWith('949') || t.startsWith('959')
  const fileInfo = parseCrsFilename(t)
  if (fileInfo && (fileInfo.code === '49' || fileInfo.code === '59')) return true
  const rangeMatch = CRS_RANGE_TARGET_RE.exec(t)
  if (rangeMatch) {
    const lo = Number(rangeMatch[1])
    const hi = Number(rangeMatch[2])
    return (lo <= 949999 && hi >= 949000) || (lo <= 959999 && hi >= 959000)
  }
  return false
}
// 仅 scope=all 的 949/959 排除使阈值拦截全局失效；scoped 排除只影响命中来源
// IP，不配「全局失效」的无条件告警（审计口径）。
const blockingEvalExclusionAlert = computed(
  () => form.value.mode === 'blocking' && crsExcludedRows.value.some((row) => row.scope === 'all' && isEvalGroupExclusionTarget(row.target)),
)
const crsGroupOptions = computed(() => {
  const seen = new Map<string, string>()
  for (const rule of crsRuleOptions.value) {
    const info = parseCrsFilename(rule.filename)
    const code = info?.code
    // 系统基础组（01/49/59）不提供选择——后端强制加载；99 通用误报豁免非检测
    // 组（全部规则时自动包含），同样不提供选项（v2.3.x 用户裁定）
    if (!code || seen.has(code) || CRS_INFRA_GROUP_CODES.includes(code) || CRS_HIDDEN_GROUP_CODES.includes(code)) continue
    seen.set(code, `${crsOptionPhase(rule.filename)} · 9${code} · ${crsCategoryLabel(rule.category)}`)
  }
  return [...seen.entries()].map(([value, label]) => ({ value, label }))
})

// 排除选择器的组选项：仅剔 "01"（后端硬拒，提供即必现 400）与 "99"（非检测组，
// 误报豁免不应被排除）；49/59 保留可选（检测模式排除评估规则是合法调优，拦截模式
// 下另有 blockingEvalExclusionAlert 警告）
const crsExclusionGroupOptions = computed(() => {
  const seen = new Map<string, string>()
  for (const rule of crsRuleOptions.value) {
    const info = parseCrsFilename(rule.filename)
    const code = info?.code
    if (!code || seen.has(code) || code === '01' || CRS_HIDDEN_GROUP_CODES.includes(code)) continue
    seen.set(code, `${crsOptionPhase(rule.filename)} · 9${code} · ${crsCategoryLabel(rule.category)}`)
  }
  return [...seen.entries()].map(([value, label]) => ({ value, label }))
})

// 从 CRS 文件名提取两位组号（REQUEST-942-*.conf → "42"）——解析单源 parseCrsFilename
const crsGroupCodeOfFile = (file: string): string => parseCrsFilename(file)?.code ?? ''

// CRS 规则组二级选项树（单源 utils/crsGroups.buildCrsCascaderOptions）：
// 索引由 useCrsRuleIndex 一次性拉取缓存，Element Plus 仅渲染当前展开列的节点。
const crsGroupCascaderOptions = computed<CrsCascaderNode[]>(() =>
  buildCrsCascaderOptions(crsGroupOptions.value, crsIndexOptions.value))

const crsGroupCascaderProps: CascaderProps = {
  multiple: true,
}

const filterCrsCascaderNode = (node: CascaderNode, keyword: string): boolean =>
  matchesCrsCascaderFilter(node, keyword)

// 排除行目标归属判定（exclusion 侧 ghost 兜底复用）：两位组号或 6 位规则 ID 命中已知
// 集合即视为有效目标，无法映射返回 null 触发行内 ghost 标签。
type CrsCascaderSide = 'group' | 'exclusion'
const crsValueToPath = (value: string, side: CrsCascaderSide): string[] | null => {
  const v = value.trim()
  if (v === '') return null
  const groups = side === 'group' ? crsGroupOptions.value : crsExclusionGroupOptions.value
  if (/^\d{2}$/.test(v)) return groups.some((g) => g.value === v) ? [v] : null
  if (/^\d{6}$/.test(v)) {
    const entry = crsIndexById.value.get(v)
    if (!entry) return null
    const code = crsGroupCodeOfFile(entry.file)
    if (code === '' || !groups.some((g) => g.value === code)) return null
    return [code, v]
  }
  return null
}

// crs_rule_groups ↔ 标准父子联动级联叶路径双向桥接（纯函数单源 utils/crsGroups）：
// 读侧把两位组号展开为组内全部叶路径；写侧对满选组自动折叠回两位组号，无法映射的
// ghost 值原样保留。
const crsGroupCascaderValue = computed<string[][]>({
  get: () => crsGroupsToCascaderPaths(crsRuleGroups.value, crsGroupCascaderOptions.value),
  set: (paths) => {
    crsRuleGroups.value = cascaderPathsToCrsGroups(paths, crsGroupCascaderOptions.value, crsRuleGroups.value)
  },
})

const crsRuleGroupsOverLimit = computed(
  () => !crsFieldsOff.value && crsRuleGroups.value.length > CRS_RULE_GROUPS_MAX_ENTRIES,
)

const validateCrsRuleGroups = (): boolean => {
  if (crsRuleGroupsOverLimit.value) {
    toast.error(t('app.security.policies.waf.crsMaxEntriesWarn', {
      count: crsRuleGroups.value.length,
      max: CRS_RULE_GROUPS_MAX_ENTRIES,
    }))
    return false
  }
  return true
}

// 排除目标建议源：el-autocomplete 每次输入回调（自带 300ms 防抖）——目录已加载
// 则过滤（id 数字前缀 ∪ msg 关键字，≤50 条）；未加载/加载失败时目录为空，回调
// 空建议 = 输入框退化为纯自由输入，不阻塞。
const fetchExclusionSuggestions = (queryString: string, cb: (items: CrsDirectorySuggestion[]) => void): void => {
  const query = queryString.trim().toLowerCase()
  const customSuggestions = query === '' ? [] : allCustomRules.value
    .filter((rule) => String(rule.id).startsWith(query) || rule.name.toLowerCase().includes(query))
    .map((rule) => ({ value: String(rule.id), label: rule.name, file: t('app.security.policies.waf.customRulesLabel'), fullMsg: rule.name }))
  cb([...customSuggestions, ...searchCrsDirectory(queryString)].slice(0, 50))
}

// 行级矛盾提示：目标同时出现在规则组正选与排除清单——排除恒优先。
// - 单条规则 ID 两边都选 → 矛盾（正选加载、排除又不加载）；
// - 整组排除且该组同时在规则组正选 → 冗余（整组都不加载，正选形同虚设）。
// 仅做提示不阻断：组合「正选组 + 排除组内单条」是正常用法，不在此列。
const exclusionRowConflict = (row: CrsExcludedRow): string => {
  const target = row.target.trim()
  if (target === '' || form.value.mode !== 'blocking' && form.value.mode !== 'detection') return ''
  if (!crsRuleGroups.value.includes(target)) return ''
  return /^\d{2}$/.test(target) ? t('app.security.policies.conflict.redundant') : t('app.security.policies.conflict.contradicts')
}

type SerializedExcludedRow = Omit<CrsExcludedRow, 'path'> & { path?: string }
const serializedExcludedRules = computed<SerializedExcludedRow[]>(() => {
  const seen = new Set<string>()
  const out: SerializedExcludedRow[] = []
  for (const row of crsExcludedRows.value) {
    const target = row.target.trim()
    const path = row.path.trim()
    if (target === '' && row.ips.length === 0 && row.listRefs.length === 0 && path === '') continue
    // 去重键归一：ips/listRefs 排序后参与键——元素相同仅顺序不同的行视为
    // 同条（与后端 dedupeCRSExcludedEntries 的 refs 排序键同族口径；ips 侧后端按
    // 字面键兜底无害，本键在 FE 侧收敛）。仅键归一：下方载荷保持用户输入序。
    const key = `${target}\u0000${row.scope}\u0000${[...row.ips].sort().join(',')}\u0000${[...row.listRefs].sort((a, b) => a - b).join(',')}\u0000${path}`
    if (seen.has(key)) continue
    seen.add(key)
    // 序列化按 scope 剥离非当前作用域的残留——
      // 带外数据（scope=all 但 ips 非空）会 400 卡保存。
      // path 键仅 scope==='path' 携带（其余作用域保持历史形状，payload 字节兼容）
      if (row.scope === 'path') out.push({ target, scope: row.scope, ips: [], listRefs: [], path })
      else out.push({ target, scope: row.scope,
        ips: row.scope === 'ip' ? [...row.ips] : [],
        listRefs: row.scope === 'list' ? [...row.listRefs] : [] })
  }
  return out
})

// 行是否为待校验的有效配置行（非全空行即需通过校验）
const isFilledExclusionRow = (row: CrsExcludedRow): boolean =>
  row.target.trim() !== '' || row.ips.length > 0 || row.listRefs.length > 0 || row.path.trim() !== ''

// 保存/跨步闸门：非空行必须目标齐备，scope=ip 需至少一个 IP，scope=list 需至少一个列表，
// scope=path 需非空路径
const validateExcludedRules = (): boolean => {
  for (let i = 0; i < crsExcludedRows.value.length; i++) {
    const row = crsExcludedRows.value[i]
    if (!row || !isFilledExclusionRow(row)) continue
    if (row.target.trim() === '') {
      toast.error(t('app.security.policies.msg.exclusionNoTarget', { n: i + 1 }))
      return false
    }
    if (row.scope === 'ip' && row.ips.length === 0) {
      toast.error(t('app.security.policies.msg.exclusionNoIp', { n: i + 1 }))
      return false
    }
    if (row.scope === 'list' && row.listRefs.length === 0) {
      toast.error(t('app.security.policies.msg.exclusionNoList', { n: i + 1 }))
      return false
    }
    if (row.scope === 'path') {
      const p = row.path.trim()
      if (p === '') {
        toast.error(t('app.security.policies.msg.exclusionNoPath', { n: i + 1 }))
        return false
      }
      // 与后端 400 规则同口径前置拦截（后端 400 为最终裁决，此处避免保存卡死）：
      // 必须以 / 开头；≤256 字符（输入框 maxlength 已限，此处兜底）；
      // 无空白/控制字符/双引号/反斜杠（渲染为 @beginsWith 字面量，含引号会破配置）
      if (!p.startsWith('/')) {
        toast.error(t('app.security.policies.msg.exclusionPathSlash', { n: i + 1 }))
        return false
      }
      if (p.length > 256 || /[\s"'\\]/.test(p) || /[\u0000-\u0008\u000e-\u001f\u007f]/.test(p)) {
        toast.error(t('app.security.policies.msg.exclusionPathChars', { n: i + 1 }))
        return false
      }
    }
  }
  return true
}

// 托管排除与 CRS 共用行形状，但允许路径+来源组合；所有启用包在跨步和保存前同门校验。
const validateManagedExclusions = (): boolean => {
  for (const pack of enabledRulePacks.value) {
    const rows = rulePackExclusions[pack.pack_id] ?? []
    for (let index = 0; index < rows.length; index++) {
      const issue = managedExclusionIssue(rows[index])
      if (issue === null) continue
      const n = index + 1
      switch (issue.kind) {
        case 'target': toast.error(t('app.security.policies.msg.exclusionNoTarget', { n })); break
        case 'ip': toast.error(t('app.security.policies.msg.exclusionNoIp', { n })); break
        case 'list': toast.error(t('app.security.policies.msg.exclusionNoList', { n })); break
        case 'path': toast.error(t('app.security.policies.msg.exclusionNoPath', { n })); break
        case 'pathSlash': toast.error(t('app.security.policies.msg.exclusionPathSlash', { n })); break
        case 'pathChars': toast.error(t('app.security.policies.msg.exclusionPathChars', { n })); break
        case 'invalidIp': toast.error(t('app.security.policies.msg.invalidCidr', { items: issue.entry })); break
      }
      return false
    }
  }
  return true
}

// 预览目标 label：两位组号 → 组选项 label；6 位 ID → 索引「ID — 描述」（截断版）；
// 旧文件名/未知值 → 解析化文件形态或原值
const exclusionTargetLabel = (target: string): string => {
  if (/^\d{2}$/.test(target)) return crsGroupOptions.value.find((o) => o.value === target)?.label ?? t('app.security.policies.waf.groupLabel', { target })
  const entry = crsIndexById.value.get(target)
  if (entry) return `${target} — ${crsRuleLabelView(entry).label}`
  if (parseCrsFilename(target)) return t('app.security.policies.waf.fileMeta', { phase: crsOptionPhase(target), code: crsOptionCode(target) })
  return target
}

// 排除行 ghost 文本：target 无法映射级联路径（遗留文件名/陈旧 ID/被剔除口径的值如
// 901xxx）时的可读兜底——优先 crsGhostOptionFor（陈旧/遗留语义，含「（当前 CRS 已无
// 此规则）」），已知值回退 exclusionTargetLabel（「ID — 描述」/组 label）；返回空串
// 表示无需 ghost（空 target 或可映射路径）。
const exclusionRowGhostLabel = (target: string): string => {
  const v = target.trim()
  if (v === '' || allCustomRules.value.some((rule) => String(rule.id) === v) || crsValueToPath(v, 'exclusion') !== null) return ''
  return crsGhostOptionFor(v)?.label ?? exclusionTargetLabel(v)
}

// 排除行 ghost 标签的 title 释义：区间遗留形态（如「942100-942199」手输，
// 旧字符串数组存储的常见形态）按字面保存并按字面下发——scope=all 走
// SecRuleRemoveById 原生区间（security.go scopeAllTargets 逐条直出，不展开为
// 规则组内全部规则 ID），作用域限定（指定 IP/地址列表/路径）不支持区间目标
// （保存侧已拒，后端口径「仅 scope=all」）；其余不可映射值维持裸值 title
// （现状行为不变）。返回空串仅当 ghost 标签本身不渲染。
const exclusionRowGhostTitle = (target: string): string => {
  const v = target.trim()
  if (v === '' || allCustomRules.value.some((rule) => String(rule.id) === v) || crsValueToPath(v, 'exclusion') !== null) return ''
  if (CRS_RANGE_TARGET_RE.test(v)) {
    return t('app.security.policies.waf.rangeGhostTitle')
  }
  return v
}



// CRS 配置面禁用门(2026-09-09 四态化):off=全关、custom_only=仅自定义,两者 CRS 均不生效
const crsFieldsOff = computed(() => form.value.mode === 'off' || form.value.mode === 'custom_only')
// 排除同时服务 CRS 与自定义规则；仅自定义模式下 CRS 配置关闭，但排除编辑器仍可写。
const exclusionFieldsOff = computed(() => form.value.mode === 'off')


// 内置威胁名单仅可用于黑名单模式（2026-09-24 用户裁定，与后端
// validateBuiltinThreatListRefs 同口径）：模式切到白名单/免检测时，
// 已选的内置名单引用自动剥离并提示（否则保存将被后端 400 拒绝）
watch(() => form.value.ip_acl_mode, (mode) => {
  if (mode === 'deny') return
  const builtinIds = new Set([...builtinIpLists.value, ...crawlerIpLists.value].map((l) => l.id))
  const kept = ipACLListRefs.value.filter((id) => !builtinIds.has(id))
  if (kept.length !== ipACLListRefs.value.length) {
    ipACLListRefs.value = kept
    toast.warning(t('app.security.policies.msg.builtinDenyOnly'))
  }
})

const ACL_LIST_LABELS: Record<string, string> = { deny: t('app.security.policies.acl.labelDeny'), allow: t('app.security.policies.acl.labelAllow'), 绕过: t('app.security.policies.acl.labelBypass') }
// 词表查表统一过 hasOwn：库值可能命中原型键（constructor/toString/__proto__，
// 只能由带外改库产生），裸下标会把 Object.prototype 上的函数当标签渲染。
const aclListLabel = computed(() => (hasOwn(ACL_LIST_LABELS, form.value.ip_acl_mode)
  ? ACL_LIST_LABELS[form.value.ip_acl_mode]
  : t('app.security.policies.acl.listFallback')))

const GEOIP_MODE_LABELS: Record<string, string> = { deny: t('app.security.policies.geo.modeDeny'), allow: t('app.security.policies.geo.modeAllow') }
// 从 off 态重开开关时控制模式回落 deny（off 只是关闭哨兵，radio 无此项）。
const onGeoipEnabledChange = (enabled: string | number | boolean) => {
  if (enabled && form.value.geoip_mode === 'off') form.value.geoip_mode = 'deny'
}

const ACL_MODE_TIPS: Record<string, string> = {
  deny: t('app.security.policies.acl.hintDeny'),
  allow: t('app.security.policies.acl.hintAllow'),
  绕过: t('app.security.policies.acl.hintBypass'),
}
const aclListTip = computed(() => (hasOwn(ACL_MODE_TIPS, form.value.ip_acl_mode)
  ? ACL_MODE_TIPS[form.value.ip_acl_mode]
  : ''))
// 与后端口径一致：ACL 启用且列表非空，或黑名单非空（内联与引用列表合并计数）。
// 2026-09-21：信任名单（ip_whitelist）不再计入——信任恒归独立阶段 0（用户裁定），
// 计入会把纯信任策略误判为跨阶段 mixed 并在阶段 1 投出空行。
// 地域拦截启用口径与后端 PolicyHasGeoIP 一致：geoip_mode !== 'off' 且区域名单非空
//（off 为关闭哨兵：区域保留不清单，重开即复用）
const geoipRegionCount = (row: PolicySummary): number => parseIPList(row.geoip_countries).length


// /security/bindings 以 rule_caddy_id 为键（v2.2.0 起值为绑定数组，rank 序=执行序），
// 反转为 policy_id → 规则列表供列表 tooltip 使用
const policyRulesMap = computed(() => {
  const map = new Map<number, Rule[]>()
  for (const rule of allRules.value) {
    const bindings = securityBindings.value[rule.caddy_id]
    if (!bindings) continue
    for (const binding of bindings) {
      const list = map.get(binding.policy_id) ?? []
      list.push(rule)
      map.set(binding.policy_id, list)
    }
  }
  return map
})

const policyBoundRules = (policyId: number): Rule[] => policyRulesMap.value.get(policyId) ?? []

const stepsClickable = computed(() => editingId.value !== null)
const hasPreviousStep = computed(() => visualStepIndex.value > 0)
const hasNextStep = computed(() => visualStepIndex.value < visibleSteps.value.length - 1)

const moveToAdjacentWizardStep = (direction: -1 | 1): void => {
  const targetStep = visibleSteps.value[visualStepIndex.value + direction]
  if (targetStep !== undefined) currentStep.value = targetStep
}

const jumpToStep = (step: WizardStep): void => {
  if (!stepsClickable.value || saving.value) return
  currentStep.value = step
}

const validateIpAclList = (): boolean => {
  // 白名单空生效集不再在此阻断（用户裁定 warning-not-block）：保存流在
  // handleSave 里以 ElMessageBox.confirm 显性确认「关联规则将拒绝所有请求」后
  // 照常保存；本函数只保留格式类校验（关闭开关后隐藏的条目不得点名）。
  // 校验只作用于生效字段（与渲染门同源）：关闭 IP 访问控制后内联名单按保留语义
  // 继续回传但零发射，此时点名不可见条目会让用户既看不到也删不掉。
  if (form.value.ip_acl_enabled) {
    const invalidEntry = ipACLList.value.find((entry) => !isValidCidr(entry))
    if (invalidEntry) {
      toast.error(t('app.security.policies.msg.invalidCidr', { items: invalidEntry }))
      return false
    }
  }
  if (ipWhitelistEnabled.value) {
    const invalidTrustEntry = ipWhitelist.value.find((entry) => !isValidCidr(entry))
    if (invalidTrustEntry) {
      toast.error(t('app.security.policies.msg.invalidTrustCidr', { items: invalidTrustEntry }))
      return false
    }
  }
  if (form.value.geoip_enabled && geoipCountries.value.length === 0) {
    toast.error(t('app.security.policies.msg.regionRequired'))
    return false
  }
  return true
}

const validateResponseHeaderEditor = (): boolean => {
  if (editorPolicyType.value !== 'response_headers') return true
  const issue = validateResponseHeadersPolicy(form.value)
  if (issue === null) return true
  const key = issue === 'hstsMaxAge' ? 'validationHstsMaxAge' : issue === 'cspRequired' ? 'validationCspRequired' : issue === 'cspValue' ? 'validationCspValue' : 'validationCspConfig'
  toast.error(t(`app.security.policies.responseHeaders.${key}`))
  currentStep.value = issue === 'hstsMaxAge' ? WIZARD_STEP.STANDARD_HEADERS : WIZARD_STEP.CONTENT_SECURITY
  return false
}

const nextStep = (): void => {
  if (currentStep.value === WIZARD_STEP.BASIC) {
    if (!form.value.name.trim()) {
      toast.warning(t('app.security.policies.msg.nameRequired'))
      return
    }
    moveToAdjacentWizardStep(1)
    return
  }
  if (currentStep.value === WIZARD_STEP.WAF_RULES) {
    if (!validateCrsRuleGroups()) return
    if (!validateExcludedRules() || !validateManagedExclusions()) return
    moveToAdjacentWizardStep(1)
    return
  }
  if (currentStep.value === WIZARD_STEP.IP_ACL) {
    if (!validateIpAclList()) return
    moveToAdjacentWizardStep(1)
    return
  }
  if (currentStep.value === WIZARD_STEP.CONTENT_SECURITY && !validateResponseHeaderEditor()) return
  moveToAdjacentWizardStep(1)
}

const prevStep = (): void => {
  moveToAdjacentWizardStep(-1)
}

const pickerFilteredRules = computed(() => {
  // 阶段 0/1 放开后 TCP 规则可绑定；含 CC 防护/WAF 特征的策略对 TCP 不可绑——
  // 该形态在选择侧由 pickerMeta 置灰并给行内原因（不再只列 HTTP）。
  // 协议筛选先收窄候选（默认 HTTP），搜索再在档内匹配。
  const proto = pickerProtoFilter.value
  const policyCandidates = editorPolicyType.value === 'response_headers' && form.value.response_headers_hsts_enabled
    ? allRules.value.filter((rule) => rule.protocol !== 'tcp' && rule.enable_tls === true)
    : allRules.value
  const candidates = proto === 'all'
    ? policyCandidates
    : policyCandidates.filter((rule) => rule.protocol === (proto === 'tcp' ? 'tcp' : 'http'))
  const query = pickerSearch.value.trim().toLowerCase()
  const matched = (rule: Rule): boolean =>
    rule.name.toLowerCase().includes(query)
    || (rule.domain || '').toLowerCase().includes(query)
    || rule.caddy_id.toLowerCase().includes(query)
  if (!query) return [...candidates]
  return candidates.filter(matched)
})

// 选择器不再分页（2026-11-26 用户裁定：底部分页器无效且多余）——候选全量渲染，
// 容器内部滚动；搜索/协议筛选即时收敛清单。selected 与筛选无关，切档不丢已选。
// 全选作用于当前筛选出且可选择的全部规则（已达绑定上限/CC 防护冲突的规则不可选）。


const pickerSelectableRules = computed(() => pickerFilteredRules.value.filter((rule) => pickerMeta(rule).blockReason === ''))
const pickerFilteredSelectedCount = computed(() => {
  const selected = new Set(pickerSelected.value)
  return pickerSelectableRules.value.reduce((count, rule) => count + (selected.has(rule.caddy_id) ? 1 : 0), 0)
})
const pickerSelectAllChecked = computed(() =>
  pickerSelectableRules.value.length > 0 && pickerFilteredSelectedCount.value === pickerSelectableRules.value.length)
const pickerSelectAllIndeterminate = computed(() =>
  pickerFilteredSelectedCount.value > 0 && pickerFilteredSelectedCount.value < pickerSelectableRules.value.length)

const handlePickerSelectAll = (checked: string | number | boolean): void => {
  const selectableIds = pickerSelectableRules.value.map((rule) => rule.caddy_id)
  if (checked === true) {
    pickerSelected.value = [...new Set([...pickerSelected.value, ...selectableIds])]
    return
  }
  const selectableIdSet = new Set(selectableIds)
  pickerSelected.value = pickerSelected.value.filter((id) => !selectableIdSet.has(id))
}

// 绑定链性能提示阈值：启用策略超过 3 条时提示处理链叠加可能影响转发性能
//（提示文案 bind.perfWarn 同口径）。
const PERF_POLICY_THRESHOLD = 3

watch(currentStep, (step) => {
  if (step === WIZARD_STEP.WAF_RULES && dialogVisible.value) void ensureCrsDirectory()
})

// IP 名单归一化（去空白、去重）统一走 mergeIpEntryValues(values, [])。
// v1 仅做精确字符串匹配——10.0.0.0/8 与 10.0.0.1 之类的 CIDR 包含关系不在本期范围
//（跨策略冲突检测用）。

// 策略 IP 名单按真实生效范围拆分：ACL 允许侧与信任名单不能合并——ACL 与存量
// 非阶段 0 信任仅豁免所属策略，阶段 0 信任则跨策略直通或降级为仅检测。
// 拒绝侧 = 黑名单模式下的 ACL 列表 + 独立 ip_blacklist 字段（由策略页外入口维护）。
// 供 WAF/IP 步骤实时警告消费（绑定步骤冲突死簇已退役）。
// 信任名单须看启用态（三态：关闭=保留名单零生效）——否则对端已关闭的信任名单
// 仍会触发误报冲突告警。返回的三组条目分别归一去重，不再制造第二份合并允许侧。
const ipAclSideEntries = (mode: string, aclEnabled: boolean, aclList: string[], whitelist: string[], blacklist: string[], whitelistEnabled = true): { aclAllow: string[]; trust: string[]; deny: string[] } => {
  const aclAllow = aclEnabled && (mode === 'allow' || mode === '绕过') ? aclList : []
  const trust = whitelistEnabled ? whitelist : []
  const deny: string[] = []
  if (aclEnabled && mode === 'deny') deny.push(...aclList)
  deny.push(...blacklist)
  return { aclAllow: mergeIpEntryValues(aclAllow, []), trust: mergeIpEntryValues(trust, []), deny: mergeIpEntryValues(deny, []) }
}

// 展示链：完整绑定列表（含禁用策略，标灰）+ 本策略，按绑定执行序（rank 序，
// 上移/下移暂存序优先；阶段 0 信任置顶——恒先于拦截判定）。本策略条目以表单
// 实时值为准（编辑中的 name/enabled/block_page_id 可能与服务端快照不同）；
// blockPageId/blockStatusCode 用于拦截页归因提示（触发归因单源
// resolveBlockPageAttribution 消费同一链序——兜底目标=执行序首个有页策略）。
const buildDisplayChain = (caddyId: string): ChainEntry[] => {
  const byId = new Map<number, ChainEntry>()
  for (const b of securityBindings.value[caddyId] || []) {
    if (b.policy_id !== editingId.value) {
      byId.set(b.policy_id, { policyId: b.policy_id, name: presetName(b), name_key: b.name_key, enabled: b.enabled, isSelf: false, blockPageId: b.block_page_id, blockStatusCode: b.block_status_code })
    }
  }
  if (editingId.value !== null) {
    byId.set(editingId.value, { policyId: editingId.value, name: form.value.name || t('app.security.policies.common.selfPolicy'), enabled: form.value.enabled, isSelf: true, blockPageId: form.value.block_page_id, blockStatusCode: form.value.block_status_code })
  }
  return orderedChainPolicyIds(caddyId)
    .map((id) => byId.get(id))
    .filter((entry): entry is ChainEntry => entry !== undefined)
}

const responseBindingConflictText = (existing: BindingInfo[]): string => {
  const occupant = otherResponseHeadersBinding(existing, editingId.value, (id) => policyTypeById.value.get(id))
  if (!occupant) return ''
  return t('app.security.policies.responseHeaders.bindingConflictNamed', {
    name: occupant.name ? presetName(occupant) : `#${occupant.policy_id}`,
  })
}

// 选择器单条规则元信息：绑定链、本策略落点（1-based）、不可选原因（空串=可选）。
// 判据与后端 bulk 校验同源（冲突整批 400，故必须在选择阶段就置灰）：
// ①TCP 规则 × 含 CC 防护/WAF 特征策略（阶段 2/3/混合）→ TCP_BIND_UNSUPPORTED_REASON
// （与 SecurityBindingEditor.pickerBlockReason 同谓词同文案）；
// ②阶段 2（CC 防护）策略 → 该规则已绑定其它 CC 防护策略（每规则仅一条，与
// SecurityBindingEditor.pickerBlockReason 同源谓词）；③每规则绑定条数上限。
// 本策略已在绑定中的规则重选不新增绑定，恒可选。
const pickerMeta = (rule: Rule): { chain: ChainEntry[]; selfPos: number; blockReason: string } => {
  const caddyId = rule.caddy_id
  const existing = securityBindings.value[caddyId] || []
  const selfBound = editingId.value !== null && existing.some((b) => b.policy_id === editingId.value)
  const chain = buildDisplayChain(caddyId)
  let blockReason = ''
  if (!selfBound) {
    if (rule.protocol === 'tcp' && !policySupportsTcp(editorPolicyType.value)) {
      blockReason = TCP_BIND_UNSUPPORTED_REASON
    } else if (editorPolicyType.value === 'response_headers' && responseBindingConflictText(existing) !== '') {
      blockReason = responseBindingConflictText(existing)
    } else if (editorPolicyType.value === 'response_headers' && !responseHeadersBindingSupportsRule(form.value, rule)) {
      blockReason = t('app.security.policies.responseHeaders.bindingHstsTls')
    } else if (editorPolicyType.value === 'stage2'
      && hasOtherStage2Binding(existing, editingId.value, (id) => policyTypeById.value.get(id))) {
      blockReason = t('app.security.policies.picker.blockStage2')
    } else if (existing.length >= MAX_POLICIES_PER_RULE) {
      blockReason = t('app.security.policies.picker.blockCap', { max: MAX_POLICIES_PER_RULE })
    }
  }
  // 本策略落点（1-based）：新建态链里没有 isSelf（editingId=null 不注入本策略），
  // findIndex=-1 会让「本策略排第 0 位」这种无意义落点恒显——新建恒追加到链尾
  // （绑定保存后执行序末位），落点=现有绑定数+1。
  const selfIndex = chain.findIndex((e) => e.isSelf)
  return { chain, selfPos: selfIndex >= 0 ? selfIndex + 1 : existing.length + 1, blockReason }
}

// ================= 跨策略重复/冲突的实时步骤内警告（WAF/IP 步骤） =================
// 比较语义与实时警告共用 ipAclSideEntries/addressAllowDenyConflictText 单源：
// - 比较集合 = 与本策略当前绑定上下文（boundRules，编辑时含服务端既有绑定）共享
//   ≥1 条规则的其他启用策略（与 buildDisplayChain/pickerMeta 同数据源 securityBindings）；
// - 若该集合为空（新建未选规则），退化为全部其他启用策略，文案用「若绑定同一规则」。
// 数据源：策略列表接口（policies）——列表已携带 crs_rule_groups 与全部 IP 名单字段，
// 直接由 policies.value 同步派生（computed），随列表刷新自动更新，无逐策略详情 GET。

interface PeerPolicyView { id: number; name: string; mode: string; policyType: SecurityPolicyType; trustDetection: boolean; crsGroups: string[]; aclAllowSet: ReadonlySet<string>; trustSet: ReadonlySet<string>; denySet: ReadonlySet<string> }
// 响应式依赖只有策略列表与引用名单条目镜像（ipListEntries 仅在缓存确有新增时
// 重建）——编辑态输入（ipACLList/ipWhitelist/ipBlacklistSelf/form）不在依赖
// 面内，故并集与 Set 只在策略或条目镜像变化时重建，不随名单增删重算；实时
// 警告随输入重算的部分仅是本策略侧条目与已建 Set 的求交（O(本策略条目)）。
// 新增编辑输入依赖会让 N 个启用策略 × 万级条目在每次增删时全量重跑。
const peerPolicyViews = computed<PeerPolicyView[]>(() =>
  policies.value
    .filter((p) => p.enabled && p.id !== editingId.value)
    .map((p) => {
      // 对端名单同样采用合并口径（内联 ∪ 引用列表条目）；引用列表缓存缺失时
      // mergeIpEntries 跳过该 id，防御性回退为仅内联
      const sides = ipAclSideEntries(
        p.ip_acl_mode,
        p.ip_acl_enabled,
        mergeIpEntries(parseIPList(p.ip_acl_list), parseRefIds(p.ip_acl_list_refs)),
        mergeIpEntries(parseIPList(p.ip_whitelist), parseRefIds(p.ip_whitelist_refs)),
        parseIPList(p.ip_blacklist),
        p.ip_whitelist_enabled !== false,
      )
      // 预建 Set——实时警告随输入逐字符重算，不得每次对万级名单做 includes。
      return { id: p.id, name: presetName(p), mode: p.mode, policyType: policyTypeOf(p), trustDetection: p.trust_detection === true, crsGroups: normalizeCrsGroups(parseUnknownStrings(p.crs_rule_groups)), aclAllowSet: new Set(sides.aclAllow), trustSet: new Set(sides.trust), denySet: new Set(sides.deny) }
    }),
)

// 与本策略共享 ≥1 条绑定规则的其他策略 ID（含禁用；禁用策略在 peerPolicyViews
// 构建时已被过滤，仅启用策略参与比较）
const coBoundPeerIds = computed<Set<number>>(() => {
  const ids = new Set<number>()
  for (const caddyId of boundRules.value) {
    for (const b of securityBindings.value[caddyId] || []) {
      if (b.policy_id !== editingId.value) ids.add(b.policy_id)
    }
  }
  return ids
})

const comparisonContext = computed<{ peers: PeerPolicyView[]; coBound: boolean }>(() => {
  const coIds = coBoundPeerIds.value
  const coPeers = peerPolicyViews.value.filter((p) => coIds.has(p.id))
  if (coPeers.length > 0) return { peers: coPeers, coBound: true }
  // 有共绑策略但均已禁用 → 不产生警告（同 active 口径）
  if (coIds.size > 0) return { peers: [], coBound: true }
  return { peers: peerPolicyViews.value, coBound: false }
})

// WAF 步骤：CRS 规则组与其他策略重复的实时警告。空数组 = 加载全部规则组，
// 随当前选择实时重算——修复「有时候不显示」。
const wafStepCrsAlert = computed<string>(() => {
  if (form.value.mode !== 'blocking' && form.value.mode !== 'detection') return ''
  const { peers, coBound } = comparisonContext.value
  const selfGroups = crsRuleGroups.value
  const dups: Array<{ name: string; overlap: string[] }> = []
  for (const peer of peers) {
    if (peer.mode !== 'blocking' && peer.mode !== 'detection') continue
    let overlap: string[]
    if (selfGroups.length === 0 && peer.crsGroups.length === 0) overlap = [t('app.security.policies.conflict.allGroups')]
    else if (selfGroups.length === 0) overlap = peer.crsGroups
    else if (peer.crsGroups.length === 0) overlap = selfGroups
    else overlap = selfGroups.filter((g) => peer.crsGroups.includes(g))
    if (overlap.length > 0) dups.push({ name: peer.name, overlap })
  }
  if (dups.length === 0) return ''
  const names = dups.slice(0, 2).map((d) => t('app.security.policies.common.nameQuoted', { name: d.name })).join(t('app.security.policies.common.sep')) + (dups.length > 2 ? t('app.security.policies.common.etcCountSuffix', { n: dups.length }) : '')
  let overlapUnion = [...new Set(dups.flatMap((d) => d.overlap))]
  if (overlapUnion.includes(t('app.security.policies.conflict.allGroups'))) overlapUnion = [t('app.security.policies.conflict.allGroups')]
  const overlapShown = overlapUnion.slice(0, 3).join(t('app.security.policies.common.sep')) + (overlapUnion.length > 3 ? t('app.security.policies.common.etcSuffix') : '')
  return coBound
    ? t('app.security.policies.conflict.crsOverlapNow', { names, groups: overlapShown })
    : t('app.security.policies.conflict.crsOverlapIfCoBound', { names, groups: overlapShown })
})

// IP 步骤：允许/信任名单 × 黑名单的地址级提示按真实生效范围分流——
// ACL/存量信任仅属策略本地，阶段 0 信任跨策略直通或保留检测。
// 按「本策略条目来源」拆到所属分区展示，避免无论冲突条目在哪都堆到信任名单下：
// - aclSectionAlert（访问控制区）：ACL 列表（允许侧=allow/绕过、拒绝侧=deny）
//   + ip_blacklist（服务端加载、本向导不编辑，语义属拒绝侧 → 归访问控制区）；
// - whitelistSectionAlert（信任名单区）：ip_whitelist（允许侧）。
// 名单生效口径与保存语义对齐：ip_whitelist 随保存下发且受 ip_whitelist_enabled
// 三态门应用——**门控在 computed 内**（信任关闭 = 条目零生效，与引擎发射门 /
// ipAclSideEntries 同源），不参与跨策略冲突比较；阶段 0 恒启用（与保存载荷
// trustEnabledForPolicyType 同源——新建阶段 0 时 ipWhitelistEnabled 初值 false
// 且无开关控件，按开关判断会漏掉恒启用信任条目的跨策略冲突）；模板只渲染结果，
// 不做二次判断。若把门挪到显示层，关闭态会误报「本策略信任 X 却在被拦截」的伪冲突。
// ip_acl_list 仅 ip_acl_enabled 时生效（同 ipAclSideEntries）；ip_blacklist 非空
// 即生效（无开关，但其警告随访问控制区显示，显示门控 form.ip_acl_enabled）。
// v1 仅精确字符串匹配，不展开 CIDR 包含。
// 冲突条目来源标注：内联直接命中不标注；仅经引用列表带入的条目标注列表名，
// 消除「地址不在访问控制名单（内联）却报冲突」的观感矛盾——引用即生效
const entrySourceSuffix = (entry: string, inline: string[], refs: number[]): string => {
  if (inline.includes(entry)) return ''
  const names = refs
    .filter((id) => (ipListEntries.value[id] || []).some((e) => e.trim() === entry))
    .map((id) => {
      const list = ipLists.value.find((l) => l.id === id)
      return t('app.security.policies.common.nameQuoted', { name: list ? presetName(list) : `#${id}` })
    })
  return names.length > 0 ? t('app.security.policies.conflict.fromRefLists', { names: names.join(t('app.security.policies.common.sep')) }) : ''
}

const aclSectionAlert = computed<string>(() => {
  const { peers, coBound } = comparisonContext.value
  const aclEnabled = form.value.ip_acl_enabled
  // 本策略条目采用合并口径（内联 ∪ 引用列表），对端 peers 已在 peerPolicyViews 合并
  const mergedAcl = mergeIpEntries(ipACLList.value, ipACLListRefs.value)
  const aclAllow = aclEnabled && (form.value.ip_acl_mode === 'allow' || form.value.ip_acl_mode === '绕过') ? mergedAcl : []
  const aclDeny = aclEnabled && form.value.ip_acl_mode === 'deny' ? mergedAcl : []
  // 同一条目同时出现在 ACL 拒绝列表与黑名单时只按 ACL 列表口径报一次（黑名单
  // 在本向导不可见，避免同地址两条仅名单名不同的重复提示）
  const blacklist = mergeIpEntryValues(ipBlacklistSelf.value, []).filter((e) => !aclDeny.includes(e))
  if (aclAllow.length === 0 && aclDeny.length === 0 && blacklist.length === 0) return ''
  // 与 CRS 告警同口径：共绑 = 确定性冲突（当下就拦截）；非共绑 = 假设性提示
  //（仅当未来绑定同一规则才成立）
  const suffix = coBound ? '' : t('app.security.policies.conflict.ifCoBoundSuffix')
  const items: string[] = []
  for (const peer of peers) {
    for (const entry of entriesIntersect(aclAllow, peer.denySet)) {
      items.push(t('app.security.policies.conflict.selfAclDeny', { addr: entry, peer: peer.name, detail: addressAllowDenyConflictText({ kind: 'acl', denyPolicyName: peer.name }), suffix }))
    }
    for (const entry of entriesIntersect(aclDeny, peer.aclAllowSet)) {
      items.push(t('app.security.policies.conflict.selfAclAllow', { addr: entry, src: entrySourceSuffix(entry, ipACLList.value, ipACLListRefs.value), peer: peer.name, detail: addressAllowDenyConflictText({ kind: 'acl', denyPolicyName: t('app.security.policies.common.selfPolicy') }), suffix }))
    }
    for (const entry of entriesIntersect(aclDeny, peer.trustSet)) {
      items.push(t('app.security.policies.conflict.selfAclTrust', { addr: entry, src: entrySourceSuffix(entry, ipACLList.value, ipACLListRefs.value), peer: peer.name, detail: addressAllowDenyConflictText({ kind: 'trust', policyType: peer.policyType, trustDetection: peer.trustDetection, denyPolicyName: t('app.security.policies.common.selfPolicy') }), suffix }))
    }
    for (const entry of entriesIntersect(blacklist, peer.aclAllowSet)) {
      items.push(t('app.security.policies.conflict.selfDenyAllow', { addr: entry, peer: peer.name, detail: addressAllowDenyConflictText({ kind: 'acl', denyPolicyName: t('app.security.policies.common.selfPolicy') }), suffix }))
    }
    for (const entry of entriesIntersect(blacklist, peer.trustSet)) {
      items.push(t('app.security.policies.conflict.selfDenyTrust', { addr: entry, peer: peer.name, detail: addressAllowDenyConflictText({ kind: 'trust', policyType: peer.policyType, trustDetection: peer.trustDetection, denyPolicyName: t('app.security.policies.common.selfPolicy') }), suffix }))
    }
  }
  if (items.length === 0) return ''
  return items.slice(0, 2).join(t('app.security.policies.common.sepSemi')) + (items.length > 2 ? t('app.security.policies.conflict.moreSuffix', { n: items.length }) : '')
})

const whitelistSectionAlert = computed<string>(() => {
  const { peers, coBound } = comparisonContext.value
  // 信任名单同样合并引用列表条目后与对端比较
  // 三态：信任关闭零生效（与后端发射门同口径），不参与跨策略冲突比较；
  // 阶段 0 恒启用（与保存载荷 trustEnabledForPolicyType 同源）
  const trust = trustEnabledInEditor.value ? mergeIpEntries(ipWhitelist.value, ipWhitelistRefs.value) : []
  if (trust.length === 0) return ''
  const suffix = coBound ? '' : t('app.security.policies.conflict.ifCoBoundSuffix')
  const items: string[] = []
  for (const peer of peers) {
    for (const entry of entriesIntersect(trust, peer.denySet)) {
      items.push(t('app.security.policies.conflict.selfTrustDeny', { addr: entry, src: entrySourceSuffix(entry, ipWhitelist.value, ipWhitelistRefs.value), peer: peer.name, detail: addressAllowDenyConflictText({ kind: 'trust', policyType: editorPolicyType.value, trustDetection: form.value.trust_detection, denyPolicyName: peer.name }), suffix }))
    }
  }
  if (items.length === 0) return ''
  return items.slice(0, 2).join(t('app.security.policies.common.sepSemi')) + (items.length > 2 ? t('app.security.policies.conflict.moreSuffix', { n: items.length }) : '')
})

// 本策略拦截页「按阶段实际生效」判定——单源走 resolveBlockPageAttribution
// （与 caddy.go 触发归因口径逐条对齐：阶段 1 deny 链/阶段 3 逐策略合成码，
// 阶段 2 429 恒走兜底路由）。旧实现 `enabled && block_page_id>0` 恒渲染绿色
// 「生效中」，多策略绑定下是假绿。
const BLOCK_PAGE_STAGE_LABEL: Record<BlockPageStage, string> = { 1: t('app.security.policies.stageName.s1'), 2: t('app.security.policies.stageName.s2'), 3: t('app.security.policies.stageName.s3') }
const pageHasContent = (id: number): boolean =>
  blockPagesLoaded.value && id > 0 && !blockPageMissing(id, blockPages.value, blockPagesLoaded.value)
const editorBlockPageStages = (): BlockPageStage[] => {
  const type = normalizePolicyType(editorPolicyType.value)
  if (type === 'stage1') return [1]
  if (type === 'stage2') return [2]
  if (type === 'stage3') return [3]
  if (type === 'mixed') return [1, 2, 3]
  return [] // stage0 无拦截页概念
}
// 归因输入（单源 resolveBlockPageAttribution 的视图适配）：链序=绑定执行序
// （buildDisplayChain，兜底扫描按此序取首个有页策略）。stage1DenyContributor
// 仅 isSelf 消费——本策略是否发射可触发拦截的阶段 1 deny 链（deny 模式 ACL
// 有条目 ∪ 独立黑名单非空 ∪ GeoIP 启用有区域）；allow 模式 ACL 只参与交集外
// 恒拒（兜底路由），无归属语义。
const selfDenyContributor = computed<boolean>(() =>
  (form.value.ip_acl_enabled && form.value.ip_acl_mode !== 'allow' && form.value.ip_acl_mode !== '绕过' && aclMergedCount.value > 0)
  || ipBlacklistSelf.value.length > 0
  || (form.value.geoip_enabled && geoipCountries.value.length > 0))

const attributionInput = (chain: ChainEntry[]): BlockPageChainPolicy[] => chain.map((e) => ({
  policyId: e.policyId,
  name: e.name,
  enabled: e.enabled,
  isSelf: e.isSelf,
  blockPageId: e.blockPageId ?? 0,
  pageHasContent: pageHasContent(e.blockPageId ?? 0),
  stage1DenyContributor: e.isSelf ? selfDenyContributor.value : undefined,
}))

// 能力门：归因只判「页有效 + 触发归属/链位置」，不看该阶段是否真的会拦截——
// stage3 默认 off、stage1 无 ACL/地域/黑名单 deny 链时页面永不显示。不过门会
// 与同页「WAF 关闭」「未启用 ACL」的摘要自相矛盾。
const stageCapableOf = (stage: BlockPageStage): boolean => blockPageStageCanIntercept({
  stage,
  mode: form.value.mode,
  hasBlockingCustomRule: selectedCustomRules.value.some((id) => {
    const rule = allCustomRules.value.find((r) => r.id === id)
    return !!rule && customRuleCanBlockInMode(form.value.mode, rule)
  }),
  hasAclEntries: aclProducesBlocking(form.value.ip_acl_enabled, form.value.ip_acl_mode, aclMergedCount.value),
  hasBlacklistEntries: ipBlacklistSelf.value.length > 0,
  hasGeoip: form.value.geoip_enabled && geoipCountries.value.length > 0,
})

// 逐阶段归因（过能力门）：拦截页步骤注记与关联规则行内提示共用同一结果。
const capableAttributions = (chain: ChainEntry[]): BlockPageAttribution[] => {
  const stages = editorBlockPageStages()
  return stages
    .filter((stage) => stageCapableOf(stage))
    .map((stage) => resolveBlockPageAttribution(stage, attributionInput(chain)))
}

// 关联规则步骤归属汇总行（单源派生）：兜底目标名在全部规则一致时点名，否则泛指。
const bindingsSummaryLine = computed<string>(() => {
  const total = boundRuleRows.value.length
  if (editorPolicyType.value === 'response_headers') {
    return total > 0 ? t('app.security.policies.preview.scopeBound', { n: total }) : t('app.security.policies.preview.scopeUnbound')
  }
  const winners = new Set<string>()
  for (const row of boundRuleRows.value) {
    for (const r of capableAttributions(row.chain)) {
      if (r.effective === 'peer' && r.winnerName) winners.add(r.winnerName)
    }
  }
  const winnerPart = winners.size === 1 ? t('app.security.policies.common.nameQuoted', { name: [...winners][0] ?? '' }) : ''
  return t('app.security.policies.bp.bindingsAttribution', { n: total, winner: winnerPart })
})

// 拦截页步骤的配置提醒（2026-11-30 用户裁定：归属汇总只在“关联规则”步骤呈现，本步骤不再
// 重复）：①所选页面已失效（已删除/内容为空）→ 警示 + 兜底说明；②当前配置不会产生该阶段
// 拦截 → 页面用不上（能力门行）。类型门先行：阶段 0 策略无拦截页概念，不出任何提示。
const blockPageWarnings = computed<Array<{ text: string; tone: 'info' | 'warning' }>>(() => {
  const editorStages = editorBlockPageStages()
  if (editorStages.length === 0) return []
  const warnings: Array<{ text: string; tone: 'info' | 'warning' }> = []
  const pageId = form.value.block_page_id
  if (pageId > 0 && blockPagesLoaded.value && blockPageMissing(pageId, blockPages.value, blockPagesLoaded.value)) {
    warnings.push({ text: t('app.security.policies.bp.pageInvalid'), tone: 'warning' })
    warnings.push({ text: t('app.security.policies.bp.fallbackNote'), tone: 'info' })
  }
  const capableStages = new Set(editorStages.filter((stage) => stageCapableOf(stage)))
  for (const stage of editorStages.filter((s) => !capableStages.has(s))) {
    warnings.push({ text: t('app.security.policies.bp.stageIneffective', { stage: BLOCK_PAGE_STAGE_LABEL[stage] }), tone: 'info' })
  }
  return warnings
})

// Step 4 已关联规则的逐条视图：绑定链 + 执行序（冲突/失效页提示已收敛到
// WAF/IP 步骤实时警告与拦截页步骤归属汇总卡，行内不再重复提示）
const boundRuleRows = computed<BoundRuleRow[]>(() => boundRules.value.map((caddyId) => {
  const rule = allRules.value.find((r) => r.caddy_id === caddyId)
  const chain = buildDisplayChain(caddyId)
  return {
    caddyId,
    name: rule?.name || caddyId,
    protocol: rule?.protocol || 'http',
    domain: rule?.domain || '',
    listenPort: rule?.listen_port ?? 0,
    enableTls: rule?.enable_tls === true,
    chain,
    // 性能提示应按实际生效的处理链计——禁用策略不产生处理链，
    // 计入会虚高（提示"超过 3 条可能影响性能"在不达 3 条时误报）。
    showPerfTip: editorPolicyType.value !== 'response_headers' && chain.filter((e) => e.enabled).length > PERF_POLICY_THRESHOLD,
  }
}))

// 步骤顶紧凑预警（用户裁定：三条灰横幅按预警语义收敛为两条条件行——
// TCP 断连注记仅在绑定 TCP 规则时出现）。
const boundRuleWarnPerf = computed(() => editorPolicyType.value !== 'response_headers' && boundRuleRows.value.some((r) => r.showPerfTip))
const hasTcpBoundRule = computed(() => boundRuleRows.value.some((r) => r.protocol === 'tcp'))


// 配置预览 = 三阶段投影（策略视角）：以「本策略为唯一绑定」构造模型——
// 与规则侧流程抽屉共用 buildStageModel 同一投影；阶段外字段按类型裁剪（与服务端
// 显式 policy_type 提交时的归一零值同口径，预览即所得）
const previewModel = computed<RuleStageModel>(() => {
  const previewPolicy: SecurityStagePolicy = {
    id: editingId.value ?? 0,
    name: form.value.name || t('app.security.policies.common.selfPolicy'),
    // 类型随投影下发：信任模式/阶段能力判定按类型区分（非阶段 0 恒保留检测）
    policy_type: editorPolicyType.value,
    mode: typeAllowsStage(3) ? form.value.mode : 'off',
    enabled: form.value.enabled,
    // 阶段 1 不再承载信任名单（阶段 0 独立）；has_ip_control 只计 ACL 与黑名单
    // 原始字段必须随投影一并下发：buildStage1Rows 的 hasIPACLControl 在字段齐备时
    // 走「ACL 启用 ∧ 内联∪引用非空」定义判定，缺 ip_acl_enabled 会把引用了名单的
    // 策略误判为未启用（预览阶段 1 恒灰）。
    ip_acl_enabled: typeAllowsStage(1) && form.value.ip_acl_enabled,
    // 阶段 0 信任名单恒启用（与保存侧 buildPolicyPayload 的
    // trustEnabledForPolicyType 同口径）；其余类型按开关三态
    ip_whitelist_enabled: trustEnabledInEditor.value,
    block_page_id: typeAllowsStage(1) ? form.value.block_page_id : 0,
    block_status_code: form.value.block_status_code,
    has_ip_control: typeAllowsStage(1) && ((form.value.ip_acl_enabled && aclMergedCount.value > 0) || ipBlacklistSelf.value.length > 0),
    has_geoip: typeAllowsStage(1) && form.value.geoip_enabled && geoipCountries.value.length > 0,
    has_custom_rules: typeAllowsStage(3) && selectedCustomRules.value.length > 0,
    geoip_countries: JSON.stringify(typeAllowsStage(1) ? geoipCountries.value : []),
    custom_rules_count: typeAllowsStage(3) ? selectedCustomRules.value.length : 0,
    ip_acl_mode: form.value.ip_acl_mode,
    ip_acl_list: JSON.stringify(ipACLList.value),
    ip_whitelist: JSON.stringify(ipWhitelist.value),
    human_verify_mode: form.value.human_verify_mode,
    human_verify_type: form.value.human_verify_type,
    human_verify_ttl: form.value.human_verify_ttl,
    human_exempt_paths: form.value.human_exempt_paths,
    cc_detect_enabled: form.value.cc_detect_enabled,
    cc_rps_limit: form.value.cc_rps_limit,
    cc_rps_window: form.value.cc_rps_window,
    cc_4xx_ratio: form.value.cc_4xx_ratio,
    cc_min_requests: form.value.cc_min_requests,
    cc_4xx_count: form.value.cc_4xx_count,
    cc_session_anomaly: form.value.cc_session_anomaly,
    cc_session_ua_threshold: form.value.cc_session_ua_threshold,
    cc_trigger_action: form.value.cc_trigger_action,
    cc_queue_wait_sec: form.value.cc_queue_wait_sec,
    ip_blacklist: JSON.stringify(ipBlacklistSelf.value),
    ip_acl_list_refs: JSON.stringify(ipACLListRefs.value),
    ip_whitelist_refs: JSON.stringify(ipWhitelistRefs.value),
    geoip_mode: form.value.geoip_enabled ? form.value.geoip_mode : 'off',
    geoip_crawler_exempt: form.value.geoip_enabled && form.value.geoip_crawler_exempt,
    geoip_crawler_engines: JSON.stringify(form.value.geoip_crawler_engines ?? []),
    trust_detection: form.value.trust_detection,
  }
  // stage2 也投影策略页（可配拦截页的只读视图补呈现；stage0 无拦截页概念）
  const showBlockPage = editorPolicyType.value !== 'stage0'
  return buildStageModel(
    [{
      policy_id: previewPolicy.id,
      name: previewPolicy.name,
      mode: previewPolicy.mode,
      enabled: form.value.enabled,
      block_page_id: showBlockPage ? form.value.block_page_id : 0,
      block_status_code: form.value.block_status_code,
    }],
    [previewPolicy],
    ipLists.value,
    blockPagesLocalized.value,
    null,
  )
})

// 配置预览阶段裁剪（任务 F）：分类策略只显示本类型阶段的分组内容（不再出现其他阶段的
// 「未启用」灰条）；mixed 才显示全阶段
const previewVisibleStages = computed(() => {
  const type = editorPolicyType.value
  if (type === 'response_headers') return []
  if (type === 'mixed') return previewModel.value.stages
  const stageNo: 0 | 1 | 2 | 3 = type === 'stage0' ? 0 : type === 'stage1' ? 1 : type === 'stage2' ? 2 : 3
  return previewModel.value.stages.filter((s) => s.stage === stageNo)
})

const openRulePicker = (): void => {
  pickerSelected.value = [...boundRules.value]
  pickerSearch.value = ''
  pickerProtoFilter.value = 'http'
  rulePickerVisible.value = true
}

const confirmRulePicker = (): void => {
  boundRules.value = [...pickerSelected.value]
  rulePickerVisible.value = false
}

const removeBoundRule = (caddyId: string): void => {
  boundRules.value = boundRules.value.filter((id) => id !== caddyId)
}

// —— 提取为地址列表：内联名单一键转为可复用列表并改为引用 ——
const extractDialogVisible = ref(false)
const extractSide = ref<'acl' | 'trust'>('acl')
const extractForm = ref({ name: '', category: '' })
const extracting = ref(false)
const extractSourceEntries = computed<string[]>(() => (extractSide.value === 'acl' ? ipACLList.value : ipWhitelist.value))

const openExtractDialog = (side: 'acl' | 'trust'): void => {
  extractSide.value = side
  extractForm.value = { name: '', category: '' }
  extractDialogVisible.value = true
}

const confirmExtract = async (): Promise<void> => {
  if (extracting.value) return
  const name = extractForm.value.name.trim()
  if (!name) { toast.warning(t('app.security.policies.msg.listNameRequired')); return }
  if (name.length > 50) { toast.warning(t('app.security.policies.msg.listNameTooLong')); return }
  if (extractForm.value.category.length > 32) { toast.warning(t('app.security.policies.msg.categoryTooLong')); return }
  const sourceEntries = extractSourceEntries.value.map((value) => value.trim()).filter((value) => value !== '')
  if (sourceEntries.length === 0) { toast.warning(t('app.security.policies.msg.extractEmpty')); return }
  if (sourceEntries.length > 2000) { toast.warning(t('app.security.policies.msg.extractMax')); return }
  try {
    await ElMessageBox.confirm(t('app.security.policies.msg.extractConfirm', { name, n: sourceEntries.length }), t('app.security.policies.common.confirmTitle'), { type: 'warning' })
  } catch { return }
  // 捕获对话框会话——在途 POST 落地时若用户已关窗并打开另一策略，
  // 续体不得把 A 的列表 id 写进 B 的表单（持久化损坏）。
  const openSeq = policyDialogOpenSeq
  extracting.value = true
  try {
    const res = await request.post<APIResponse<{ id: number }>>('/security/ip-lists', {
      name,
      description: '',
      category: extractForm.value.category.trim(),
      // entries 与其余名单字段同口径：JSON 数组文本（后端 Entries 为 string）
      entries: JSON.stringify(sourceEntries.map((value) => ({ value, remark: t('app.security.policies.extract.remark') }))),
    })
    const newId = res.data?.id
    if (!newId) throw new Error(t('app.security.policies.msg.createdListNoId'))
    // 会话已切换（关窗重开另一策略）时丢弃续体——refs/内联写入
    // 属于表单会话状态，落到新会话即持久化损坏。
    if (openSeq !== policyDialogOpenSeq) return
    // 交换语义：新建列表 → 追加到该侧 refs → 清空内联（合并生效集不变）；
    // 策略本身不在此保存——用户在向导中显式点「保存」才落库
    if (extractSide.value === 'acl') {
      ipACLListRefs.value = [...new Set([...ipACLListRefs.value, newId])]
      ipACLList.value = []
    } else {
      ipWhitelistRefs.value = [...new Set([...ipWhitelistRefs.value, newId])]
      ipWhitelist.value = []
    }
    extractDialogVisible.value = false
    // 刷新引用列表缓存：选择器选项与「合计 N 条」提示立即反映新列表
    await fetchIpLists(openSeq)
    showSaveResult(res, t('app.security.policies.msg.extractDone', { name }))
  } catch (error: unknown) {
    // 409 重名 / 400 条目非法已由全局拦截器 toast，这里仅记录避免 unhandled rejection
    console.error('Failed to extract IP list:', error)
  } finally { extracting.value = false }
}

// 拦截页列表按弹框打开刷新：判「页面已删除」必须用本次打开的权威快照。旧实现
// 直接拿页面加载时的 blockPages 判定——他端/API 在本页加载后新建的页面会被读成
// 「已删除」，并被静默改写成默认页（保存即落库，拦截响应体/状态码归因随之改变）。
// 返回 false = 本次未取得权威快照，调用方不得据此改写用户已绑定的页面。
const refreshBlockPages = async (openSeq: number): Promise<boolean> => {
  try {
    const res = await request.get<APIResponse<BlockPage[]>>('/security/block-pages', { silent: true })
    if (openSeq !== policyDialogOpenSeq) return false
    blockPages.value = res.data || []
    blockPagesLoaded.value = true
    return true
  } catch {
    return false
  }
}

async function openDialog(row?: PolicySummary) {
  // 对话框打开序列号（同 Rules.vue wizardOpenSeq 模式）——
  // 详情 GET 在途期间用户再点"新建策略"或另一行"编辑"，首个返回会覆盖
  // editingId/表单，把保存语义错位成 PUT 到错误策略。
  const openSeq = ++policyDialogOpenSeq
  // 地域说明两态词条依赖 v6 开关快照：开关在规则页可切换，每次打开弹框补拉
  // （静默、不阻塞表单加载；失败保持保守「仅 IPv4」文案）。
  void fetchGeoV6Enabled()
  // 引用名单条目不再按会话清空：取数走跨组件共享缓存（IP 地址列表的写入口
  // 已统一调用 invalidateSharedEntriesCache 使条目失效重拉），此处清空只会
  // 让向导重复下载同一批大名单。
  // 混合策略（兼容旧版）：「编辑」改为只读查看弹框——零可编辑字段，唯一操作=更新迁移
  if (row && policyTypeOf(row) === 'mixed') {
    await openViewDialog(row, openSeq)
    return
  }
  editingId.value = row?.id ?? null
  // 编辑态类型固定（行 policy_type 或内容推断）；新建态由 createPolicyType 驱动
  editingPolicyType.value = row ? policyTypeOf(row) : null
  if (row) {
    try {
      const [res, blockPagesFresh] = await Promise.all([
        request.get<APIResponse<{ policy: PolicyDetail; bindings: string[] }>>(`/security/policies/${row.id}`),
        refreshBlockPages(openSeq),
      ])
      if (openSeq !== policyDialogOpenSeq) return
      const d = res.data?.policy
      if (!d) throw new Error(t('app.security.policies.msg.detailNoData'))
      form.value = {
        name: d.name,
        description: d.description,
        enabled: d.enabled,
        mode: d.mode,
        anomaly_threshold: d.anomaly_threshold,
        ip_acl_enabled: d.ip_acl_enabled,
        ip_acl_mode: d.ip_acl_mode ?? '',
        block_page_id: d.block_page_id,
        block_status_code: d.block_status_code || 403,
        block_response_mode: d.block_response_mode || 'auto',
        geoip_enabled: false,
        geoip_mode: d.geoip_mode ?? 'off',
        geoip_crawler_exempt: d.geoip_crawler_exempt === true,
        // 字段缺失 → 默认三引擎；显式 "[]" 原样保留（后端空集语义=全部引擎）——
        // 用兜底改写成三项会让「全部」在任意一次保存后被静默收窄。
        geoip_crawler_engines: d.geoip_crawler_engines === undefined || d.geoip_crawler_engines === ''
          ? ['googlebot', 'bingbot', 'baiduspider']
          : parseIPList(d.geoip_crawler_engines),
        waf_check_response: d.waf_check_response ?? false,
        log_request_body: d.log_request_body ?? false,
        trust_detection: d.trust_detection === true,
        human_verify_mode: d.human_verify_mode ?? 'off',
        human_verify_type: d.human_verify_type ?? 'slider',
        human_verify_ttl: d.human_verify_ttl ?? 30,
        human_exempt_paths: Array.isArray(d.human_exempt_paths) ? d.human_exempt_paths : parseIPList(d.human_exempt_paths as unknown as string),
        cc_detect_enabled: d.cc_detect_enabled ?? false,
        cc_rps_limit: d.cc_rps_limit ?? 40,
        cc_rps_window: d.cc_rps_window ?? 10,
        cc_4xx_ratio: d.cc_4xx_ratio ?? 80,
        cc_min_requests: d.cc_min_requests ?? 20,
        cc_4xx_count: d.cc_4xx_count ?? 0,
        cc_session_anomaly: d.cc_session_anomaly ?? false,
        cc_session_ua_threshold: d.cc_session_ua_threshold ?? 5,
        cc_trigger_action: d.cc_trigger_action ?? 'challenge',
        cc_queue_wait_sec: d.cc_queue_wait_sec ?? 0,
        ...normalizeResponseHeadersPolicy(d),
    }
    // 存量旧「禁用 WebSocket」CSP 的加载映射（与后端发射点归一同判据）：必须在
    // wizardSnapshot 之前落到表单——否则子组件挂载归一（或本行后置）都会让
    // 「未保存更改」误判脏；只读/禁用态同样在快照前收敛，关闭不弹确认。
    form.value.response_headers_csp_value = normalizeLegacyDisabledWebSocketCSPValue(form.value.response_headers_csp_value)
    ipACLList.value = parseIPList(d.ip_acl_list)
    ipWhitelist.value = parseIPList(d.ip_whitelist)
    ipACLListRefs.value = parseRefIds(d.ip_acl_list_refs)
    ipWhitelistRefs.value = parseRefIds(d.ip_whitelist_refs)
    // 三态开关读真实持久化值（旧数据缺字段回退名单非空派生）
    ipWhitelistEnabled.value = typeof d.ip_whitelist_enabled === 'boolean' ? d.ip_whitelist_enabled : ipWhitelist.value.length > 0
    ipBlacklistSelf.value = parseIPList(d.ip_blacklist)
    geoipCountries.value = parseIPList(d.geoip_countries)
    form.value.geoip_enabled = (d.geoip_mode ?? 'off') !== 'off' && geoipCountries.value.length > 0
      crsRuleGroups.value = normalizeCrsGroups(parseIPList(d.crs_rule_groups))
      initRulePackEditor(d.rule_pack_refs ?? [])
      crsExcludedRows.value = parseCrsExcludedRules(d.crs_excluded_rules)
      selectedCustomRules.value = parseCustomRuleIds(d.custom_rules)
      boundRules.value = res.data?.bindings || []
      // 拦截页面失效兜底：block_page_id=0 是「无拦截页面」的合法状态（schema 默认 0），
      // 原样保留不得回退；仅当引用的页面 id>0 且「本次打开取到的权威快照」里不存在
      // 时才回退默认页（优先 #1，其次第一个可用页），避免保存写回无效 id。
      // 快照取不到（refreshBlockPages 失败）时保持用户已绑定的页面不动——用陈旧
      // 快照或空列表判「已删除」会把仍存在的页面静默改掉。
      if (form.value.block_page_id > 0 && blockPagesFresh) {
        if (!blockPages.value.some((p) => p.id === form.value.block_page_id)) {
          form.value.block_page_id = blockPages.value.find((p) => p.id === 1)?.id ?? blockPages.value[0]?.id ?? 0
          toast.warning(t('app.security.policies.msg.pageResetDefault'))
        }
      } else if (form.value.block_page_id > 0 && !blockPagesFresh) {
        toast.warning(t('app.security.policies.msg.pageRefreshFailed'))
      }
    } catch (error: unknown) {
      // catch 路径也要先比对序列号——GET 失败的过期请求会清空
      // 在途新编辑的 editingId（try 前同步赋值的旧值），保存误走 POST 创建
      // 重复策略。
      if (openSeq !== policyDialogOpenSeq) return
      // HTTP 错误已由全局拦截器 toast；本地契约异常（200+code0 但响应缺数据）无用户
      // 提示。两类失败都保持弹窗关闭：editingId 已在 try 前赋值，若照常打开弹窗，
      // 共享 form ref 残留上一行数据，会以旧值静默覆盖新行（PUT 覆盖写链）。
      console.error('Failed to load policy detail:', error)
      editingId.value = null
      return
    }
  } else { resetForm() }
  // 每次打开对话框刷新引用列表缓存（提取为列表/他处新建后选项保持最新）；
  // 传入 openSeq 丢弃过期返回，防止快速关闭重开后旧响应覆盖新缓存
  void fetchIpLists(openSeq)
  // CRS 规则索引同口径：每次对话框打开取一次（同会话内步骤切换复用缓存），
  // 供规则组/排除目标的单条规则选项与预览明细共用（openSeq 过期守卫见 useCrsRuleIndex）
  void ensureCrsRuleIndex(issueCrsIndexSession())
  // 共绑判定依赖 securityBindings（页面挂载时加载的快照）——对话框打开时轻量
  // 刷新一次，外部变更（他端会话/API）的绑定关系才能进入冲突告警口径；
  // 同样按 openSeq 丢弃过期返回
  request.get<APIResponse<Record<string, BindingInfo[]>>>('/security/bindings')
    .then((res) => { if (openSeq !== policyDialogOpenSeq) return; securityBindings.value = res.data || {} })
    .catch(() => { /* 刷新失败保留快照兜底 */ })
  // 规则行（执行序/投影数据源）同节奏刷新一次，与绑定明细同口径
  request.get<APIResponse<Rule[]>>('/rules')
    .then((res) => { if (openSeq !== policyDialogOpenSeq) return; allRules.value = res.data || [] })
    .catch(() => { /* 刷新失败保留快照兜底 */ })
  originalBoundRules.value = [...boundRules.value]
  wizardSnapshot = wizardStateSnapshot()
  currentStep.value = WIZARD_STEP.BASIC
  dialogVisible.value = true
}

const resetForm = () => {
  form.value = defaultForm()
  initRulePackEditor([])
  ipACLList.value = []; ipWhitelist.value = []; ipWhitelistEnabled.value = false; ipBlacklistSelf.value = []; ipACLListRefs.value = []; ipWhitelistRefs.value = []; geoipCountries.value = []; crsRuleGroups.value = []; crsExcludedRows.value = []; selectedCustomRules.value = []; boundRules.value = []; editingId.value = null
  bindingOrderEdits.value = {}
}

let wizardSnapshot = ''
const wizardStateSnapshot = (): string => JSON.stringify({
  form: form.value,
  ipACLList: ipACLList.value,
  ipWhitelist: ipWhitelist.value,
  ipWhitelistEnabled: ipWhitelistEnabled.value,
  ipBlacklistSelf: ipBlacklistSelf.value,
  ipACLListRefs: ipACLListRefs.value,
  ipWhitelistRefs: ipWhitelistRefs.value,
  geoipCountries: geoipCountries.value,
  crsRuleGroups: crsRuleGroups.value,
  crsExcludedRows: crsExcludedRows.value,
  selectedCustomRules: selectedCustomRules.value,
  boundRules: boundRules.value,
  bindingOrderEdits: bindingOrderEdits.value,
})
const wizardDirty = computed(() => dialogVisible.value && wizardSnapshot !== '' && wizardStateSnapshot() !== wizardSnapshot)

// ---- 商业规则包（专业版）----
// 已安装目录与授权特性来自 GET /license（管理员接口，非管理员静默为空）。
// 选择不进策略通用载荷（那套载荷带阶段归零矩阵）：编辑器只维护内存态，策略保存
// 成功后经 PUT /security/policies/:id/rule-packs 整体替换。
const rulePacks = ref<RulePackInfo[]>([])
const rulePackLicensed = ref(false)
/** 有授权但本节点关闭了云服务：已选的规则包保留在策略里、暂不生效，也不可修改。 */
const rulePackCloudOff = ref(false)
/** 试点（canary）规则数：包内随目录带 status（active|canary|retired）。 */
const rulePackCanaryCount = (pack: RulePackInfo): number => (pack.rules ?? []).filter((meta) => meta.status === 'canary').length
/** 每包是否启用（启用 = 出现在策略的规则包选择里）。 */
const rulePackEnabled = reactive<Record<string, boolean>>({})
/** 级联值：叶子路径 [分组, 规则号]；不选 = 包内全部。 */
const rulePackPaths = reactive<Record<string, string[]>>({})
const rulePackDetectionOnly = reactive<Record<string, boolean>>({})
const rulePackExclusions = reactive<Record<string, CrsExcludedRow[]>>({})
/** 打开编辑器时的基线：保存时据此判断规则包选择是否变化。 */
let savedRulePackSelections: string = '[]'

const loadRulePackCatalog = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<LicenseOverview>>('/license', { silent: true })
    rulePacks.value = res.data?.rule_packs ?? []
    rulePackCloudOff.value = licenseFeatureEnabled(res.data, 'commercial_waf') && res.data?.cloud_services_usable === false
    rulePackLicensed.value = licenseFeatureEnabled(res.data, 'commercial_waf') && !rulePackCloudOff.value
  } catch {
    rulePacks.value = []
    rulePackCloudOff.value = false
    rulePackLicensed.value = false
  }
}

const enabledRulePacks = computed(() => rulePacks.value.filter((pack) => rulePackEnabled[pack.pack_id] === true))

const zhLocale = computed(() => locale.value.startsWith('zh'))
const rulePackName = (pack: RulePackInfo): string => rulePackDisplayName(pack, zhLocale.value)
const rulePackRuleName = (meta: RulePackInfo['rules'][number]): string => rulePackRuleDisplayName(meta, zhLocale.value)
const rulePackOptions = (pack: RulePackInfo): RulePackGroupNode[] => rulePackCascaderOptions(pack, zhLocale.value)
const rulePackPathsFromSelection = (pack: RulePackInfo, selection: RulePackSelection): string[] =>
  rulePackPathsFromSelectionUtil(pack, selection, zhLocale.value)
const rulePackSelectionFromPaths = (pack: RulePackInfo, paths: string[]): RulePackSelection =>
  rulePackSelectionFromPathsUtil(pack, paths, zhLocale.value, rulePackDetectionOnly[pack.pack_id] === true, (rulePackExclusions[pack.pack_id] ?? []).map(editorRowToRuleExclusion))

const editorRulePackSelections = (): RulePackSelection[] => enabledRulePacks.value.map((pack) => rulePackSelectionFromPaths(pack, rulePackPaths[pack.pack_id] ?? []))

const initRulePackEditor = (selections: RulePackSelection[]): void => {
  for (const key of Object.keys(rulePackEnabled)) delete rulePackEnabled[key]
  for (const key of Object.keys(rulePackPaths)) delete rulePackPaths[key]
  for (const key of Object.keys(rulePackDetectionOnly)) delete rulePackDetectionOnly[key]
  for (const key of Object.keys(rulePackExclusions)) delete rulePackExclusions[key]
  const canonical = canonicalRulePackSelections(selections)
  for (const selection of canonical) {
    const pack = rulePacks.value.find((item) => item.pack_id === selection.pack_id)
    rulePackEnabled[selection.pack_id] = true
    rulePackPaths[selection.pack_id] = pack ? rulePackPathsFromSelection(pack, selection) : []
    rulePackDetectionOnly[selection.pack_id] = selection.detection_only === true
    rulePackExclusions[selection.pack_id] = (selection.excluded_rules ?? []).map(ruleExclusionToEditorRow)
  }
  savedRulePackSelections = JSON.stringify(canonical)
}

const resetWizard = () => {
  currentStep.value = WIZARD_STEP.BASIC
  editingId.value = null
  editingPolicyType.value = null
  rulePickerVisible.value = false
  // 执行序暂存须随向导复位清空——否则编辑策略 A 暂存的新顺序会跨会话
  // 泄漏到绑定同规则的策略 B（保存时按 A 的暂存序提交）。
  bindingOrderEdits.value = {}
  wizardSnapshot = ''
}

const beforeWizardClose = (done: () => void): void => {
  if (saving.value) return
  if (!wizardDirty.value) {
    done()
    return
  }
  void ElMessageBox.confirm(t('app.security.policies.msg.unsavedConfirm'), t('app.security.policies.msg.discard'), {
    type: 'warning', confirmButtonText: t('app.security.policies.msg.discard'), cancelButtonText: t('app.security.policies.msg.keepEditing'),
  }).then(() => done()).catch(() => { /* 继续编辑：保留当前弹框与全部暂存 */ })
}

// 挑战页组件占位符按验证方式分流：JS 用 {{human_js_widget}}，滑块用
// {{human_verify_widget}}——内置页/自定义页校验与提示共用此单源。
const challengePagePlaceholder = computed<string>(() => {
  if (ccEffectiveActionValue.value === 'queue') return '{{queue_widget}}'
  return form.value.human_verify_type === 'js' ? '{{human_js_widget}}' : '{{human_verify_widget}}'
})

// 何时介入三档（UI 重组映射，数据模型零破坏）：none/always/anomaly ↔
// human_verify_mode + cc_detect_enabled。auto+检测关历史态归一 anomaly。
const ccIntervention = computed<CCIntervention>(() => ccInterventionFromForm({
  humanVerifyMode: form.value.human_verify_mode,
  ccDetectEnabled: form.value.cc_detect_enabled,
}))
const onInterventionChange = (v: string | number | boolean | undefined): void => {
  const f = ccFormFromIntervention(v as CCIntervention)
  form.value.human_verify_mode = f.human_verify_mode
  form.value.cc_detect_enabled = f.cc_detect_enabled
  if (v === 'anomaly') ensureCcDefaultPreset()
}

// 防护模式的说明随所选选项变化（一句只说当前这一档），落在单选组下方。
const CC_MODE_NOTE_KEY: Record<CCIntervention, string> = { none: 'whenNoneTip', always: 'whenAlwaysTip', anomaly: 'whenAnomalyTip' }
const ccModeNote = computed(() => t(`app.security.policies.human.${CC_MODE_NOTE_KEY[ccIntervention.value]}`))

// ── 推荐配置：按站点规模一键填入六个触发条件；集群各节点分别计数，
//     个数 / 速率类推荐值按节点数均摊（规则见 utils/ccRecommend）。──
const ccProfile = ref<CCSiteProfile | 'custom'>('custom')
const ccPresetNodes = ref(1)
const ccCurrentValues = (): CCRecommendValues => ({
  window: form.value.cc_rps_window ?? 10,
  minRequests: form.value.cc_min_requests ?? 20,
  rpsLimit: form.value.cc_rps_limit ?? 40,
  ratio4xx: form.value.cc_4xx_ratio ?? 0,
  count4xx: form.value.cc_4xx_count ?? 0,
  uaThreshold: form.value.cc_session_ua_threshold ?? 5,
  sessionAnomaly: form.value.cc_session_anomaly === true,
})
const applyCcPreset = (profile: CCSiteProfile | 'custom'): void => {
  if (profile === 'custom') return
  const values = ccRecommendValues(profile, ccPresetNodes.value)
  form.value.cc_rps_window = values.window
  form.value.cc_min_requests = values.minRequests
  form.value.cc_rps_limit = values.rpsLimit
  form.value.cc_4xx_ratio = values.ratio4xx
  form.value.cc_4xx_count = values.count4xx
  form.value.cc_session_ua_threshold = values.uaThreshold
  form.value.cc_session_anomaly = values.sessionAnomaly
}
// 取值与某档推荐值完全一致才显示该档；手动改过任一项即回落为「自定义」。
// 识别要等真实节点数就绪（ccNodesReady）：已保存的取值按打开时的节点数识别一次，
// 不能先按单节点识别、再被节点数变化带着整体改写。
watch([
  () => form.value.cc_rps_window, () => form.value.cc_min_requests, () => form.value.cc_rps_limit,
  () => form.value.cc_4xx_ratio, () => form.value.cc_4xx_count, () => form.value.cc_session_ua_threshold,
  () => form.value.cc_session_anomaly,
], () => {
  if (ccNodesReady.value) ccProfile.value = ccMatchProfile(ccCurrentValues(), ccPresetNodes.value)
})
watch(ccProfile, (profile) => applyCcPreset(profile))
// 节点数变化（集群上线 / 下线或手动修改）：仍等于某档推荐值的取值整体跟随，手动改过的不动。
watch(ccPresetNodes, () => {
  if (ccNodesReady.value && ccProfile.value !== 'custom') applyCcPreset(ccProfile.value)
})
// 新建策略首次进入「智能触发」且触发条件还是表单初值时，按默认档位给推荐值；
// 节点数未就绪时先挂起，就绪后按真实节点数填入。
let ccDefaultPresetPending = false
const ensureCcDefaultPreset = (): void => {
  if (editingId.value !== null || ccProfile.value !== 'custom') return
  if (!ccNodesReady.value) {
    ccDefaultPresetPending = true
    return
  }
  const defaults = defaultForm()
  const current = ccCurrentValues()
  const pristine = current.window === defaults.cc_rps_window && current.minRequests === defaults.cc_min_requests
    && current.rpsLimit === defaults.cc_rps_limit && current.ratio4xx === defaults.cc_4xx_ratio
    && current.count4xx === defaults.cc_4xx_count && current.uaThreshold === defaults.cc_session_ua_threshold
    && current.sessionAnomaly === (defaults.cc_session_anomaly === true)
  if (pristine) applyCcPreset(CC_DEFAULT_PROFILE)
}
// 节点数默认取集群当前在线节点数（本节点 + 在线从节点）；读不到按单节点计，可手动修改。
const ccNodesReady = ref(false)
let ccNodeCountRequest = 0
const loadCcPresetNodes = async (): Promise<void> => {
  const requestSeq = ++ccNodeCountRequest
  let online = 1
  try {
    const res = await request.get<APIResponse<readonly { status?: string }[]>>('/cluster/nodes', { silent: true })
    if (requestSeq !== ccNodeCountRequest || !dialogVisible.value) return
    online = 1 + (res.data ?? []).filter((node) => node.status === 'online').length
  } catch {
    /* 读不到节点列表：按单节点计，节点数仍可手动修改 */
  }
  if (requestSeq !== ccNodeCountRequest || !dialogVisible.value) return
  ccPresetNodes.value = online
  ccNodesReady.value = true
  if (ccProfile.value === 'custom') ccProfile.value = ccMatchProfile(ccCurrentValues(), ccPresetNodes.value)
  if (ccDefaultPresetPending) {
    ccDefaultPresetPending = false
    ensureCcDefaultPreset()
  }
}
const ccNodesLoaded = ref(false)
watch([dialogVisible, typeAllowsCC], ([visible, allowed], previous) => {
  if (!visible) {
    ccNodesLoaded.value = false
    ccNodesReady.value = false
    ccDefaultPresetPending = false
    ccProfile.value = 'custom'
    return
  }
  if (!allowed || ccNodesLoaded.value) return
  ccNodesLoaded.value = true
  void loadCcPresetNodes()
  if (!previous || !previous[0]) ensureCcDefaultPreset()
})
// 有效处置动作：force 恒 challenge（后端 force 不经动作分流）；驱动子参数
// 显示与拦截页过滤/校验，避免「force 选了 queue 但实际挑战」的口径分叉。
const ccEffectiveActionValue = computed<string>(() => ccEffectiveAction(form.value.human_verify_mode, form.value.cc_trigger_action))
// 拦截页步 stage2 页面下拉：按有效动作过滤兼容页（mixed 不过滤，兼 WAF 页）。
// 处置动作/验证方式切换后，已选自定义页若不再兼容（stage2）→ 重置为默认页(0)，
// 避免下拉显示空值。mixed 不重置（单页兼 WAF，由校验提示引导）。
watch([ccEffectiveActionValue, () => form.value.human_verify_type], () => {
  if (editorPolicyType.value !== 'stage2') return
  // challenge/queue：0=「不使用」已从下拉隐藏，为 0 或不兼容时自动选语义对应
  // 的内置页（滑块 9005 / JS 9006 / 排队 9007），用户想用自定义页自行改选。
  const action = ccEffectiveActionValue.value
  if (action === 'challenge' || action === 'queue') {
    if (form.value.block_page_id === 0 || challengePageNeedsWidgetCheck({
      policyType: editorPolicyType.value,
      blockPageId: form.value.block_page_id,
      blockPages: blockPages.value,
      humanVerifyType: form.value.human_verify_type,
      ccTriggerAction: action,
    })) {
      form.value.block_page_id = action === 'queue' ? 9007
        : form.value.human_verify_type === 'js' ? 9006 : 9005
    }
    return
  }
  // reject：0（已隐藏的 auto 态）或通用默认页(1)时接管为语义对应的限流拦截页 9001，
  // 用户显式选过的其他页不覆盖。
  if (action === 'reject' && (form.value.block_page_id === 0 || form.value.block_page_id === 1)) {
    form.value.block_page_id = 9001
  }
  if (form.value.block_page_id > 0 && challengePageNeedsWidgetCheck({
    policyType: editorPolicyType.value,
    blockPageId: form.value.block_page_id,
    blockPages: blockPages.value,
    humanVerifyType: form.value.human_verify_type,
    ccTriggerAction: action,
  })) {
    form.value.block_page_id = 0
  }
})
const ccFilteredBlockPages = computed(() => ccStage2PageOptions(blockPages.value, editorPolicyType.value, ccEffectiveActionValue.value, form.value.human_verify_type))

// 占位符校验单源（utils/policyPayload）：0=内置挑战页一等路径放行，仅 >0 真实页
// 校验当前动作组件；保存门与提示线共用，不内联第二份判定。
const challengePageMissingWidget = computed<boolean>(() => challengePageNeedsWidgetCheck({
  policyType: editorPolicyType.value,
  blockPageId: form.value.block_page_id,
  blockPages: blockPages.value,
  humanVerifyType: form.value.human_verify_type,
  ccTriggerAction: ccEffectiveActionValue.value,
}))

const handleSave = async () => {
  if (saving.value) return
  if (!form.value.name.trim()) {
    toast.warning(t('app.security.policies.msg.nameRequired'))
    currentStep.value = WIZARD_STEP.BASIC
    return
  }
  if (!validateResponseHeaderEditor()) return
  if (editorPolicyType.value === 'response_headers') {
    const invalidBinding = boundRules.value.find((caddyId) => {
      const rule = allRules.value.find((item) => item.caddy_id === caddyId)
      return !!rule && !responseHeadersBindingSupportsRule(form.value, rule)
    })
    if (invalidBinding) {
      toast.error(t('app.security.policies.responseHeaders.bindingHstsTls'))
      currentStep.value = WIZARD_STEP.BINDINGS
      return
    }
  }
  if (editorPolicyType.value === 'stage2' && challengePageMissingWidget.value) {
    toast.error(t('app.security.policies.human.challengePageNeedsWidget'))
    currentStep.value = WIZARD_STEP.BLOCK_PAGE
    return
  }
  // CC-only 警告（非阻断）：CC 检测开启但人机验证关闭 → CC 阈值永不
  // 生效（仅挑战页判定攻击性行为）。就近 warning 提示后照常保存，不 return。
  if (ccDetectWithoutHumanWarning({ policyType: editorPolicyType.value, ccDetectEnabled: form.value.cc_detect_enabled, humanVerifyMode: form.value.human_verify_mode })) {
    toast.warning(t('app.security.policies.human.ccNeedsHuman'))
  }
  // 类型裁剪后的阶段不参与校验（步骤已被裁剪，校验跳转目标不存在）
  // 阶段 0 信任名单策略：名单（内联∪引用合并口径）必须非空
  if (typeAllowsStage(0) && whitelistSaveCount.value === 0) {
    toast.error(t('app.security.policies.msg.stage0NeedsIp'))
    currentStep.value = WIZARD_STEP.TRUST
    return
  }
  // stage0 信任内联条目此前绕过 CIDR 前置校验（开关门恒
  // false、typeAllowsStage(1) 恒 false）——逐条前置，报错带定位（后端 400 兜底）。
  if (typeAllowsStage(0)) {
    const bad = ipWhitelist.value.find((v) => !isValidCidr(v))
    if (bad !== undefined) {
      toast.error(t('app.security.policies.msg.invalidTrustEntry', { entry: bad }))
      currentStep.value = WIZARD_STEP.TRUST
      return
    }
  }
  if (typeAllowsStage(1) && !validateIpAclList()) {
    currentStep.value = WIZARD_STEP.IP_ACL
    return
  }
  if (typeAllowsStage(3) && (!validateCrsRuleGroups() || !validateExcludedRules() || !validateManagedExclusions())) {
    currentStep.value = WIZARD_STEP.WAF_RULES
    return
  }
  // 爬虫豁免开启但未勾选任何引擎 = 后端渲染器空集语义「全部引擎」
  // （crawlerEngineSelected: len==0 → true，为兼容存量不允许改），而 UI 复选框
  // 「全不选」的直觉语义是「不豁免任何引擎」——两者相反，必须阻止静默放宽。
  if (typeAllowsStage(1) && crawlerExemptionNeedsEngines({ geoipEnabled: form.value.geoip_enabled, crawlerExempt: form.value.geoip_crawler_exempt, engines: form.value.geoip_crawler_engines })) {
    toast.error(t('app.security.policies.msg.crawlerNoneSelected'))
    currentStep.value = WIZARD_STEP.IP_ACL
    return
  }
  // 白名单空生效集：warning-not-block（用户裁定）。不再阻断保存，改为显性确认
  // 后照常保存（与 ipListSaveGuard 先例同形态）；运行时 fail-closed 恒拒语义
  // 不变，确认文案与渲染事实一致。
  if (typeAllowsStage(1) && form.value.ip_acl_enabled && form.value.ip_acl_mode === 'allow' && aclSaveCount.value === 0) {
    try {
      await ElMessageBox.confirm(t('app.security.policies.msg.emptyAllowConfirm'), t('app.security.policies.msg.emptyAllowTitle'), { type: 'warning', confirmButtonText: t('app.security.policies.common.continueSave'), cancelButtonText: t('app.security.policies.common.cancel') })
    } catch { return }
  }
  // 保存确认（与提取为列表/删除确认同款 warning 弹窗）：取消静默返回，不进入提交
  try {
    await ElMessageBox.confirm(t('app.security.policies.msg.saveConfirm', { name: form.value.name.trim() }), t('app.security.policies.common.confirmTitle'), { type: 'warning' })
  } catch { return }
  saving.value = true
  try {
    // v2.2.0 上限守卫：POST bind 为 additive，与 PUT /security/rules/:caddy_id/policies
    // 同受服务端 maxBindingsPerRule 上限门约束；本流程的绑定上限闸门在客户端先行。
    // 保存前刷新绑定快照，避免并发会话下用过期数据放行超限绑定。
    try {
      const bindRes = await request.get<APIResponse<Record<string, BindingInfo[]>>>('/security/bindings')
      securityBindings.value = bindRes.data || {}
    } catch { /* 快照刷新失败时用已有数据兜底守卫 */ }
    const added = boundRules.value.filter((id) => !originalBoundRules.value.includes(id))
    const removed = originalBoundRules.value.filter((id) => !boundRules.value.includes(id))
    const overLimit = added.filter((caddyId) => {
      const siblings = (securityBindings.value[caddyId] || []).filter((b) => b.policy_id !== editingId.value)
      return siblings.length >= MAX_POLICIES_PER_RULE
    })
    if (overLimit.length > 0) {
      const names = overLimit.map((id) => allRules.value.find((r) => r.caddy_id === id)?.name || id).join(t('app.security.policies.common.sep'))
      toast.error(t('app.security.policies.msg.capReached', { max: MAX_POLICIES_PER_RULE, names }))
      currentStep.value = WIZARD_STEP.BINDINGS
      return
    }
    const responseConflict = editorPolicyType.value === 'response_headers'
      ? added.filter((caddyId) => responseBindingConflictText(securityBindings.value[caddyId] || []) !== '')
      : []
    if (responseConflict.length > 0) {
      toast.error(responseConflict.map((caddyId) => responseBindingConflictText(securityBindings.value[caddyId] || [])).filter((text) => text !== '').join(t('app.security.policies.common.sepSemi')))
      currentStep.value = WIZARD_STEP.BINDINGS
      return
    }
    // 阶段 2 唯一门（与选择器置灰同一谓词）：每条规则仅一条 CC 防护策略，后端 bulk
    // 对冲突整片 400——不在此拦截会先落库策略、再同步失败，重试永不成功。
    const stage2Conflict = editorPolicyType.value === 'stage2'
      ? added.filter((caddyId) => hasOtherStage2Binding(
        securityBindings.value[caddyId] || [],
        editingId.value,
        (id) => policyTypeById.value.get(id),
      ))
      : []
    if (stage2Conflict.length > 0) {
      const names = stage2Conflict.map((id) => allRules.value.find((r) => r.caddy_id === id)?.name || id).join(t('app.security.policies.common.sep'))
      toast.error(t('app.security.policies.msg.stage2Conflict', { names }))
      currentStep.value = WIZARD_STEP.BINDINGS
      return
    }
    // 名单保留语义（与 ip_acl_list 对齐）：关闭开关不清空已配置的名单，保存时
    // 始终回传当前名单内容，避免"关掉开关再打开"丢数据；ip_blacklist 本页不下发，
    // 后端指针语义自动保留原值。区域控制开关 = geoip_mode 三态：开启提交
    // deny/allow，关闭提交 'off'（后端零发射、caddygeoip handler 不注入）；
    // geoip_enabled 是编辑器本地派生开关，后端无此字段，不下发。
    // IP 地址列表引用（refs）：与内联名单位列存储的列表 ID 数组，同样以 JSON
    // 数组文本下发（ip_acl_list_refs / ip_whitelist_refs）；后端将引用列表条目与
    // 内联条目合并生效，允许/拒绝侧归属与对应内联字段一致。
    // 显式白名单：仅提交 UpdateSecurityPolicyRequest 实际字段；组装单源见
    // utils/policyPayload。
    const payload = buildPolicyPayload({
      name: form.value.name,
      description: form.value.description,
      enabled: form.value.enabled,
      mode: form.value.mode,
      anomalyThreshold: form.value.anomaly_threshold,
      ipAclEnabled: form.value.ip_acl_enabled,
      ipAclMode: form.value.ip_acl_mode,
      ipAclList: ipACLList.value,
      ipAclListRefs: ipACLListRefs.value,
      ipWhitelist: ipWhitelist.value,
      ipWhitelistRefs: ipWhitelistRefs.value,
      ipWhitelistEnabled: ipWhitelistEnabled.value,
      crsRuleGroups: crsRuleGroups.value,
      crsExcludedRules: serializedExcludedRules.value,
      customRuleIds: selectedCustomRules.value,
      blockPageId: form.value.block_page_id,
      blockStatusCode: form.value.block_status_code,
      blockResponseMode: form.value.block_response_mode,
      geoipCountries: geoipCountries.value,
      geoipEnabled: form.value.geoip_enabled,
      geoipMode: form.value.geoip_mode,
      geoipCrawlerExempt: form.value.geoip_crawler_exempt,
      geoipCrawlerEngines: form.value.geoip_crawler_engines ?? [],
      wafCheckResponse: form.value.waf_check_response,
      logRequestBody: form.value.log_request_body,
      trustDetection: form.value.trust_detection,
      policyType: editorPolicyType.value,
      humanVerifyMode: form.value.human_verify_mode,
      humanVerifyType: form.value.human_verify_type,
      humanVerifyTtl: form.value.human_verify_ttl,
      humanExemptPaths: form.value.human_exempt_paths,
      ccDetectEnabled: form.value.cc_detect_enabled,
      ccRpsLimit: form.value.cc_rps_limit,
      ccRpsWindow: form.value.cc_rps_window,
      cc4xxRatio: form.value.cc_4xx_ratio,
      ccMinRequests: form.value.cc_min_requests,
      cc4xxCount: form.value.cc_4xx_count,
      ccSessionAnomaly: form.value.cc_session_anomaly,
      ccSessionUaThreshold: form.value.cc_session_ua_threshold,
      ccTriggerAction: form.value.cc_trigger_action,
      ccQueueWaitSec: form.value.cc_queue_wait_sec,
      responseHeaders: normalizeResponseHeadersPolicy(form.value),
    })
    let saveRes: APIResponse<{ id: number }> | undefined
    if (editingId.value) {
      saveRes = await request.put(`/security/policies/${editingId.value}`, payload)
    } else {
      saveRes = await request.post<APIResponse<{ id: number }>>('/security/policies', payload)
      const createdId = saveRes.data?.id
      if (!createdId) throw new Error(t('app.security.policies.msg.createdPolicyNoId'))
      editingId.value = createdId
      // 新建落库即转入已保存实体（后续 bind/执行序提交用新 id）——同步锁定
      // 编辑器类型为用户所选类型：否则 editingPolicyType 仍为 null，editorPolicyType
      // fallback 'mixed' → 步骤瞬间跳全阶段、标题/标签错变「混合策略」（bind 失败
      // 保持打开重试时用户停留在此错乱视图）。
      editingPolicyType.value = createPolicyType.value
    }
    // 商业规则包选择（专业版）：策略行已落库，选择经独立端点整体替换。未获授权或
    // 选择未变化不提交。响应契约（后端单源）：渲染拒绝=400
    // security.caddyValidationFailedNotSaved（选择未落库不 bump——基线不动，表单保持
    // 未保存态，重开编辑器仍显示旧选择）；传输失败=退化提交 200
    // security.savedButCaddyApplyFailed（DB 已落 Caddy 未应用——基线照常更新，最终提示
    // 用该键词条，不被策略本体成功提示掩盖）。
    let rulePackDegraded: { message?: string; messageKey?: string } | undefined
    if (rulePackLicensed.value && JSON.stringify(editorRulePackSelections()) !== savedRulePackSelections) {
      try {
        const rulePackRes: APIResponse<{ message?: string; messageKey?: string }> = await request.put(`/security/policies/${editingId.value}/rule-packs`, { rule_pack_refs: editorRulePackSelections() })
        savedRulePackSelections = JSON.stringify(editorRulePackSelections())
        if (rulePackRes.messageKey === 'security.savedButCaddyApplyFailed') {
          rulePackDegraded = { message: rulePackRes.message, messageKey: rulePackRes.messageKey }
        }
      } catch (error) {
        // 渲染拒绝 400：该键文案已由全局拦截器按界面语言 toast（词条走 apiMessages
        // 映射），这里不再叠固定措辞；其余失败（网络等）回落既有措辞。
        if (!(error instanceof ApiRequestError && error.messageKey === 'security.caddyValidationFailedNotSaved')) {
          toast.warning(t('app.security.policies.msg.rulePackSaveFailed'))
        }
        return
      }
    }
    // v2.2.0 多策略绑定保存组合：新增/取消走策略侧批量端点
    // （单事务批量增删本策略绑定行，不触碰兄弟绑定——与原逐规则
    // additive POST/DELETE 语义一致，但从 N 次全链请求收敛为 1 次单渲染请求）。
    // 逐片响应汇总后再呈现——只保留末片会让早先分片的
    // 退化 200（Caddy 应用失败但 DB 已提交）被覆盖丢失。
    const bindResponses: Array<{ message?: string; messageKey?: string } | undefined> = []
    try {
      // 2026-09-08 审计 FE1：捕获响应传 showSaveResult——退化 200+后缀
      // （Caddy 应用失败但 DB 已提交）时持续警告可见（有全局横幅兜底但即时
      // 反馈更佳）。bulk 端点同样经 finishTxApply 可产生后缀。
      // 后端单次 bind+unbind 合计 ≤100（超限整批 400 且原样重试仍失败）
      // ——按方向分片提交（每片 ≤100，天然满足合计上限）；端点幂等，重试安全。
      for (const ids of chunkForBulk(added, SECURITY_BULK_LIMITS.policyBindings)) {
        bindResponses.push(await request.post<{ message?: string; messageKey?: string }>(`/security/policies/${editingId.value}/bindings/bulk`, {
          bind: ids,
          unbind: [],
        }))
      }
      for (const ids of chunkForBulk(removed, SECURITY_BULK_LIMITS.policyBindings)) {
        bindResponses.push(await request.post<{ message?: string; messageKey?: string }>(`/security/policies/${editingId.value}/bindings/bulk`, {
          bind: [],
          unbind: ids,
        }))
      }
    } catch (error: unknown) {
      // 失败的绑定请求已由全局拦截器 toast，这里仅记录并中止收尾。
      // 业务校验失败（400：绑定上限/CC 防护唯一门/规则不存在等）是结构性拒绝——
      // 原样重试必然再失败，不能承诺「可重试」；其余（网络/5xx）幂等重试安全。
      console.error('Failed to sync policy bindings:', error)
      toast.warning(error instanceof ApiRequestError && error.status === 400
        ? t('app.security.policies.msg.bindRejected')
        : t('app.security.policies.msg.bindPartialFail'))
      return
    }
    // 绑定执行序应用（用户裁定：策略顺序=执行序）：随批量端点 orders 字段单事务
    // 应用——N 条规则一次渲染+一次 reload（逐规则整链 PUT 是 N×渲染+reload 的
    // 保存耗时回归，v2.2.0 批量绑定同因修过一次）。单规则校验失败进 skipped
    // 不整体拒绝：坏规则保持「顺序待保存」待下次保存重试，好规则即时清标记；
    // 与现状一致的顺序服务端零写入幂等（unchanged，不推 cluster_version）。
    // bind/unbind 与 orders 分请求提交（同一规则混入两者是后端 400 冲突面）。
    const skippedOrderNotes: string[] = []
    for (const ids of chunkForBulk(orderEditedRules.value, SECURITY_BULK_LIMITS.policyBindings)) {
      const orders: Record<string, number[]> = {}
      // orders 合并：staged 对「打开时基线」的重排应用到**最新基线链**
      // （serverChainOrder 读保存前刷新的 securityBindings 快照）——整链重建语义
      // 下，staged 未涉及的并发新增/本次 bulk bind 新绑定成员不再被静默剔除，
      // 按其阶段锚定最近同阶段成员后（无锚点尾插）；staged 相对序与阶段 0 置顶
      // 归一不变式由 mergeChainOrder 单源保证。
      for (const caddyId of ids) {
        orders[caddyId] = mergeChainOrder(
          bindingOrderEdits.value[caddyId] ?? [],
          serverChainOrder(caddyId),
          (id) => policyTypeById.value.get(id),
        )
      }
      try {
        const res = await request.post<APIResponse<{ ordered?: number; unchanged?: number; skipped?: Array<{ rule_id: string; reason: string }> }>>(`/security/policies/${editingId.value}/bindings/bulk`, {
          bind: [],
          unbind: [],
          orders,
        })
        bindResponses.push(res)
        const skippedItems = res.data?.skipped ?? []
        // 先归集 skipped 再回写——被跳过的规则未应用新序，保持「顺序待保存」
        // 待重试；成功规则即时清标记，下次保存重试只补坏规则。
        const skippedIds = new Set(skippedItems.map((item) => item.rule_id))
        const next = { ...bindingOrderEdits.value }
        for (const caddyId of ids) {
          if (skippedIds.has(caddyId)) {
            for (const item of skippedItems) {
              if (item.rule_id === caddyId) {
                skippedOrderNotes.push(t('app.security.policies.msg.orderSkipNote', { name: allRules.value.find((rule) => rule.caddy_id === caddyId)?.name || caddyId, reason: item.reason }))
              }
            }
          } else {
            delete next[caddyId]
          }
        }
        bindingOrderEdits.value = next
      } catch (error: unknown) {
        // 失败不静默：整片保持暂存，对话框保持打开以便重试（与绑定同步失败同款
        // 处理：结构性 400 不承诺可重试，其余幂等重试安全）。
        console.error('apply binding order failed', error)
        toast.warning(error instanceof ApiRequestError && error.status === 400
          ? t('app.security.policies.msg.orderRejected')
          : t('app.security.policies.msg.orderPartialFail'))
        return
      }
    }
    if (skippedOrderNotes.length > 0) {
      toast.warning(t('app.security.policies.msg.orderSkipped', { notes: skippedOrderNotes.join(t('app.security.policies.common.sepSemi')) }))
    }
    // 保存结果单条呈现：服务端 message 与退化语义键原样保留（语言无关判定）。
    // 规则包选择退化提交时最终提示取该退化信封（策略本体已成功，不掩盖退化）。
    showSaveResult(
      rulePackDegraded ?? { message: saveRes?.message || t('app.security.policies.common.saveSuccess'), messageKey: saveRes?.messageKey },
      rulePackDegraded ? '' : t('app.security.policies.common.saveSuccess'),
    )
    // bind/执行序的退化 200 也需可见（有退化才弹，无退化不重复 toast）；
    // 汇总全部分片而非末片，判定走语言无关单源。
    const mergedBind = mergeBulkResults(bindResponses)
    if (isCaddyApplyDegraded(mergedBind)) showSaveResult(mergedBind, '')
    // 保存后停在本次保存的类型 tab——否则新建非阶段 1 策略后列表仍停在
    // 阶段 1 空表，用户误读为「保存未生效」。类型须在关闭前取：关闭触发的
    // resetWizard 会清空 editingId/editingPolicyType。
    const savedType = editorPolicyType.value
    dialogVisible.value = false
    activeTypeTab.value = savedType
    fetchData()
    // 本地契约 throw(如「响应缺少 id」)不经 axios 拦截器,
    // 空 catch 会静默吞掉——点保存无反应且已落库可致重试重复创建;按错误
    // 来源分流:ApiRequestError=HTTP 层(拦截器已 toast,不二次弹),其余
    // (本地 throw)在此提示。
  } catch (error) {
    if (!(error instanceof ApiRequestError)) {
      toast.error(error instanceof Error ? error.message : t('app.security.policies.msg.saveFailed'))
    }
  } finally { saving.value = false }
}

const deletingPolicyId = ref<number | null>(null)
// 删除确认的级联披露：删策略会同事务删除其全部绑定（规则本身保留、规则上的其它
// 策略不受影响）。确认框只写明将解除的绑定数量，不列规则名；数量判定走
// utils/securityPolicyList（纯函数）。
const policyDeleteMessage = (row: PolicySummary) => {
  const confirm = t('app.security.policies.msg.deleteConfirm', { name: presetName(row) })
  const count = policyDeleteScope(row.rule_count, securityBindingsFailed.value ? 0 : policyBoundRules(row.id).length)
  return count === 0 ? confirm : h('div', [h('div', confirm), h('p', { class: 'confirm-scope-lead' }, t('app.security.policies.msg.deleteScopeLead', { n: count }))])
}
function handleDelete(row: PolicySummary) {
  // 重入守卫(快速双击叠加双确认框→双 DELETE 误报)+
  // 取消与失败分离(原空 catch 同时吞掉网络失败,行滞留至下轮)。
  if (deletingPolicyId.value !== null) return
  deletingPolicyId.value = row.id
  ElMessageBox.confirm(policyDeleteMessage(row), t('app.security.policies.msg.deleteTitle'), { type: 'warning', confirmButtonText: t('app.security.policies.msg.deleteConfirmBtn'), cancelButtonText: t('app.security.policies.common.cancel') })
    .then(async () => {
      const del = await request.delete(`/security/policies/${row.id}`)
      showSaveResult(del, t('app.security.policies.common.deleted'))
      fetchData()
    })
    .catch(() => { /* 用户取消:不动列表;HTTP 失败已由全局拦截器 toast */ })
    .finally(() => { deletingPolicyId.value = null })
}

// 列表行内启停：与向导内「启用状态」同一写入口——PUT /security/policies/:id 只提交
// {enabled}（权限门、重启用悬空引用门、操作审计与 Caddy 生效链路都是同一条路径）。
// 开关 v-model 先行翻转：进入函数时 row.enabled 已是目标状态。
const policyTogglingId = ref<number | null>(null)
// 启停确认的受影响规则清单（2026-11-26 用户裁定）：/security/bindings 已按规则给出
// 绑定链，筛出包含本策略的规则；规则 display name 由 allRules 对照，缺失回落 caddy_id。
const affectedRuleNamesFor = (policyId: number): string[] => {
  const nameByCaddyId = new Map(allRules.value.map((r) => [String(r.caddy_id), r.name]))
  return Object.entries(securityBindings.value)
    .filter(([, chain]) => (chain || []).some((b) => b.policy_id === policyId))
    .map(([caddyId]) => nameByCaddyId.get(caddyId) || caddyId)
}

const togglePolicy = async (row: PolicySummary): Promise<void> => {
  const nextEnabled = row.enabled
  if (isReadOnly.value || policyTogglingId.value !== null) {
    row.enabled = !nextEnabled
    return
  }
  policyTogglingId.value = row.id
  try {
    const action = nextEnabled ? t('app.security.policies.action.enable') : t('app.security.policies.action.disable')
    // 清单必须基于最新绑定快照（开关是立即生效的写操作）；取数失败仍按旧快照披露。
    await refreshBindingsSnapshot()
    const affected = affectedRuleNamesFor(row.id)
    const body = h('div', [
      h('div', t('app.security.policies.msg.toggleConfirm', { action, name: presetName(row) })),
      h('p', { class: 'confirm-scope-lead' }, t('app.security.policies.msg.affectedRulesLead')),
      affected.length > 0
        ? h('ul', { class: 'confirm-scope-list' }, affected.map((name) => h('li', name)))
        : h('div', t('app.security.policies.bind.none')),
    ])
    await ElMessageBox.confirm(body, t('app.security.policies.msg.affectedRulesTitle'), { type: 'warning' })
    const res = await request.put(`/security/policies/${row.id}`, { enabled: nextEnabled })
    // DB 已提交但 Caddy 应用失败的退化 200 必须可见（否则开关态与实际生效不一致）
    if (isCaddyApplyDegraded(res)) showSaveResult(res, '')
    await fetchData()
  } catch (error) {
    // 取消/失败：开关回滚。真实失败时再回读列表——写已生效但响应丢失（网关 5xx/超时）
    // 时只拨回本地开关会让页面与服务端长期相反（规则列表启停同口径）；取消不是失败，不回读。
    row.enabled = !nextEnabled
    if (error === 'cancel' || error === 'close') return
    void fetchData()
  } finally {
    policyTogglingId.value = null
  }
}

const goToCustomRulesPage = () => { window.open(pageUrl('security-rules', { [DEEP_LINK_PARAMS.securityRulesTab]: 'custom' }), '_blank', 'noopener') }
const goToBlockPagesPage = () => { window.open(pageUrl('security-block-pages'), '_blank', 'noopener') }
// 「查看自动封禁配置」：深链带配置意图，事件页进页后打开自动封禁配置弹框
const goToAutobanConfig = () => { window.open(pageUrl('security-events', { [DEEP_LINK_PARAMS.eventsAutoban]: EVENTS_AUTOBAN_CONFIG }), '_blank', 'noopener') }
const openRuleInNewTab = (caddyId: string): void => {
  // 交接改走 URL query（rs 参数），Rules.vue onMounted 消费后清除。
  window.open(pageUrl('rules', { [DEEP_LINK_PARAMS.ruleSearch]: caddyId }), '_blank', 'noopener')
}

// 地域树加载失败显性化——不再静默清空（保留已加载/已选值可见可
// 编辑），给 toast 与弹框内重试入口；「加载失败」不伪装成「无区域」。
const regionsError = ref(false)
const fetchRegions = async () => {
  try {
    const res = await request.get<APIResponse<RegionTree>>('/security/ip2region/regions')
    regionTree.value = {
      provinces: res.data?.provinces || [],
      cities: res.data?.cities || {},
      countries: res.data?.countries || [],
      country_names_cn: res.data?.country_names_cn || {},
    }
    regionsError.value = false
  } catch {
    regionsError.value = true
    toast.error(t('app.security.policies.msg.regionLoadFailed'))
  }
}

// IPv6 地理库开关快照（GET /security/ip2region 的 v6_enabled）：地域说明按
// 两态切换词条。读取失败/未落地保持 false——按「仅 IPv4」保守文案披露，
// 不虚构 v6 已启用；开关在规则页切换，本页每次打开弹框补拉一次。
const geoV6Enabled = ref(false)
const fetchGeoV6Enabled = async () => {
  try {
    const res = await request.get<APIResponse<{ v6_enabled?: boolean }>>('/security/ip2region', { silent: true })
    geoV6Enabled.value = res.data?.v6_enabled === true
  } catch { /* 保持保守默认（仅 IPv4 文案） */ }
}

// Lazy 内容动作只有 URL 深链：SecurityRuleSets 与当前页不在同一组件父子树，
// 不能持有本页 expose 引用；公开方法同时供可达宿主与挂载深链复用。
async function openPolicyStageConfiguration(type: 'stage1' | 'stage3', step: WizardStep): Promise<void> {
  const candidates = policies.value.filter((p) => policyTypeOf(p) === type)
  const row = candidates.find(p => p.enabled) ?? candidates[0]
  activeTypeTab.value = type
  if (row) await openDialog(row)
  else {
    createPolicyType.value = type
    await openDialog()
  }
  if (dialogVisible.value) currentStep.value = step
}
async function openLazyIPFeedConfiguration(): Promise<void> {
  await openPolicyStageConfiguration('stage1', WIZARD_STEP.IP_ACL)
}
defineExpose({ openLazyIPFeedConfiguration })

onMounted(async () => {
  // 安全事件页「查看策略」交接改走 URL query（sp=策略 ID / sp-search=名称
  // 关键词），消费后 replaceState 清除——localStorage 通道在多标签/隐私模式下错乱。
  const query = new URLSearchParams(window.location.search)
  const search = query.get(DEEP_LINK_PARAMS.policySearch)
  if (search) policySearch.value = search
  const focusId = Number(query.get(DEEP_LINK_PARAMS.policyId) || 0)
  const openIpFeed = query.get(DEEP_LINK_PARAMS.policyIpFeed) === '1'
  const openWafExclusions = query.get(DEEP_LINK_PARAMS.policyWafExclusions) === '1'
  if (search || query.has(DEEP_LINK_PARAMS.policyId) || query.has(DEEP_LINK_PARAMS.policyIpFeed) || query.has(DEEP_LINK_PARAMS.policyWafExclusions)) window.history.replaceState(null, '', window.location.pathname)
  const loaded = await fetchData()
  await loadRulePackCatalog()
  // 首屏默认落在第一个非空类型（全空回落阶段 1）——硬编码阶段 1 会让只部署
  // 阶段 0/2/3 策略的站点首屏看到空表 +「暂无安全策略」。
  if (loaded) activeTypeTab.value = pickDefaultPolicyTab(policyTypeCounts.value)
  if (search && loaded) {
    const query = search.trim().toLowerCase()
    const matched = policies.value.find((p) => (p.name || '').toLowerCase() === query)
      ?? policies.value.find((p) => (p.name || '').toLowerCase().includes(query))
    if (matched) activeTypeTab.value = policyTypeOf(matched)
  }
  if (openIpFeed && loaded) {
    await openLazyIPFeedConfiguration()
  } else if (openWafExclusions && loaded) {
    await openPolicyStageConfiguration('stage3', WIZARD_STEP.WAF_RULES)
  } else if (focusId && loaded) {
    // 仅列表加载成功时才判定「已被删除」；加载失败时全局拦截器已弹错误
    // toast，这里不再叠加误导性的「已被删除」提示。
    const row = policies.value.find((p) => p.id === focusId)
    if (row) openDialog(row)
    else toast.warning(t('app.security.policies.msg.policyDeleted', { id: focusId }))
  }
  fetchRegions()
})
</script>

<style scoped>
.exclusion-body { width: 100%; min-width: 0; }
/* .table-toolbar 已收敛 main.css（DS-FT 单源：右对齐工具行）。 */
/* .rules-pagination 已收敛 styles/main.css（四处逐字重复单源化） */

.mode-radio-group :deep(.el-radio__label) { white-space: nowrap; }
.mode-radio-group { flex-wrap: wrap; row-gap: 4px; }
/* 列表：策略搜索与类型 tab 同排（§27.32，2026-11-26 用户裁定）——检索框贴 tab 行
 * 右侧，不再独占工具行；tab 折行时检索框仍右吸附。 */
.policy-tabs-row { display: flex; align-items: flex-start; gap: 16px; }
.policy-tabs-row .policy-type-tabs { flex: 1 1 auto; min-width: 0; }
/* 检索框与 tab 文字同一中线：tab 头 40 高、输入 28 → 上偏 6。 */
.policy-tabs-row .policy-search { flex: 0 0 280px; width: 280px; margin-top: 6px; }
@media (max-width: 1100px) {
  .policy-tabs-row { flex-wrap: wrap; }
  .policy-tabs-row .policy-search { flex: 1 1 auto; width: 100%; }
}
/* CC 步骤（§27.32，2026-11-26 第四轮用户裁定）：
 * - 防护模式 / 触发后动作 = 带彩条分区标题（DialogSectionHeader），单选组左缘与标题
 *   同缘（弹框表单 label 上置后没有 144px 左标签列，控件不右移）；
 * - 分区之间不画分隔线（2026-12-20 用户裁定）：分区标题的上间距走全局节奏；
 *   说明一律落在它解释的控件下方（§27.36），标题后不再挂说明块。 */
/* CC 步骤的单选组（防护模式 / 触发后动作 / 验证方式）：与 WAF 检测模式同形的普通单选
   （2026-12-19 用户裁定，取代「分段按钮均分铺满」与随后的「每段 160」），按内容宽左对齐。 */
.cc-choice-group { flex-wrap: wrap; row-gap: 4px; }
.cc-choice-group :deep(.el-radio__label) { white-space: nowrap; }
.wizard-steps { margin-bottom: var(--form-section-gap); }
.wizard-steps :deep(.el-step__title) { white-space: nowrap; font-size: var(--fs-body); }
.wizard-steps.is-clickable :deep(.el-step) { cursor: pointer; }

/* 内联名单行：select 占满剩余宽度，「提取为列表」链接按钮贴右侧（仅内联非空时出现） */
.acl-inline-row { display: flex; align-items: center; gap: 8px; width: 100%; }
.acl-inline-row .acl-inline-select { flex: 1; min-width: 0; }
.acl-extract-btn { flex-shrink: 0; margin-left: auto; }

.extract-source { font-size: var(--fs-body); color: var(--text-secondary); }

/* 步骤正文不再自写视口限高公式（§26-2）：弹框体由全局 max-height 单源滚动。 */
/* 弹框正文左右留白 24/24 由 .el-dialog__body 单源；此处右侧不再额外缩 8px
   （CC/关联规则步骤实测内容右缘比左缘多缩 8px）。 */
.wizard-content { min-height: 360px; }
/* 弹框内 cascader 弹性兜底：本体不超出控件列宽（CRS 规则组 / 排除行 / 区域选择共用） */
.wizard-content :deep(.el-cascader) { max-width: 100%; }

/* 表单行左右内缩由 .dlg-form 正文 24px 单源承担（§26-5：禁止各行自写间距）。 */
.step-content { padding: var(--form-note-gap) 0; }

.step-content :deep(.el-form-item) {
  padding: 0;
}

.wizard-footer {
  display: flex;
  justify-content: flex-end;
  gap: 12px;
}

/* —— 排除规则行编辑器（WAF 步骤）——
   空态不渲染表格：单行紧凑引导（12px 灰调说明 + 添加按钮贴右），
   高度约一行，避免 el-empty 撑高挤占弹框；有条目才渲染表格。 */

.rule-bind-field { width: 100%; }
.bindings-step-body { width: 100%; min-width: 0; }

.rule-picker-trigger.is-locked { cursor: not-allowed; opacity: .7; }
.rule-picker-trigger {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  height: 32px;
  padding: 0 12px;
  border: 1px solid var(--border);
  background: var(--surface-card);
  cursor: pointer;
  font-size: var(--fs-body);
  color: var(--text-regular);
  box-sizing: border-box;
  transition: border-color 0.2s ease;
}
.rule-picker-trigger:hover { border-color: var(--text-muted); }
/* 焦点环走 main.css 全局单源（DS-ST-2）。 */
.rule-picker-placeholder { color: var(--text-muted); }
.rule-picker-arrow { color: var(--text-muted); font-size: var(--fs-note); }

.bound-rule-list { display: flex; flex-direction: column; gap: 12px; margin-top: 4px; }
/* TCP 断连说明（§27.32，2026-11-26 用户裁定）：左缘与下方行的协议徽标同缘
   （卡片边框 1 + 内边距 12 = 13px），12px warning；**允许折行**——nowrap 会让英文长句
   溢出容器、与相邻文本视觉重叠（zh 960 宽看不出，en/窄屏实测重叠）。上下各 8，
   与卡片列表间距 4。 */
.tcp-warn-note {
  /* 左缘 = 卡片边框 1 + 内边距 12（两项都在间距令牌尺上，避免越档字面量）。 */
  margin: 8px 0 0 calc(1px + 12px);
  font-size: var(--fs-note);
  line-height: 1.35;
  color: var(--warning);
  overflow-wrap: anywhere;
}
/* 关联规则步骤：列表定高自滚——本步唯一滚动容器，弹框 body 不再出第二条滚动条 */
.policy-wizard-dialog .bound-rule-list { max-height: 40vh; min-height: 200px; overflow-y: auto; padding-right: 4px; }
.bound-rule-row { border: 1px solid var(--border); padding: 12px; }
.bound-rule-head { display: flex; align-items: center; gap: 8px; }
.bound-rule-name { font-weight: 500; color: var(--text-primary); font-size: var(--fs-body); flex: 1; min-width: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.bound-rule-remove { margin-left: 6px; }
.bound-rule-chain { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 6px; }


/* 2026-10-03 模板归一：向导表单内提示条不再有「表单项控件列」载体——
   统一为 el-form-item 包裹（EP label-width 自动对齐控件列，零 CSS 覆盖）
   单条缩进规则（宽度随容器自适应，无第二种弹框样式）。 */

.binding-order-chip { font-size: var(--fs-note); padding: 0 8px; background: var(--surface-hover); color: var(--text-regular); border: 1px solid var(--border); display: inline-flex; align-items: center; line-height: 18px; vertical-align: middle; }
.binding-order-chip.is-self { font-weight: 700; box-shadow: inset 0 0 0 1px currentColor; }
.binding-order-chip.is-disabled { opacity: 0.55; text-decoration: line-through; }
/* 同阶段同色（阶段语义靠颜色区分，文案只保留序号）。 */
.binding-order-chip.stage-0 { background: var(--success-bg); color: var(--el-color-success-dark-2); border-color: var(--el-color-success-light-5); }
.binding-order-chip.stage-1 { background: var(--primary-bg); color: var(--el-color-primary-dark-2); border-color: var(--el-color-primary-light-5); }
.binding-order-chip.stage-2 { background: var(--accent-bg); color: var(--accent-strong); border-color: var(--accent-soft); }
.binding-order-chip.stage-3 { background: var(--cyan-bg); color: var(--cyan); border-color: var(--cyan-border); }
.binding-order-chip.stage-mixed { background: var(--surface-hover); color: var(--text-regular); border-color: var(--border); }

/* 描述与协议徽标同缩进（2026-11-26 用户裁定）：行首徽标 x = 条目左内边距 16，
   下方绑定链与落点文字走同一条左缘（margin-left 0；旧 24px 比徽标右偏）。 */
.rule-binding-preview { margin: 2px 0 4px 0; }
.rule-binding-preview.is-empty { margin-top: 8px; }
.rule-binding-chips { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
/* 「本策略排第 x 位」恒独占一行、与 chips 列表之间 8px，不紧贴最后一个 chip。 */
.rule-binding-landing { display: block; margin-top: 8px; font-size: var(--fs-note); color: var(--text-secondary); }
.rule-binding-preview.is-empty .rule-binding-landing { margin-top: 0; }
.rule-binding-limit { font-size: var(--fs-note); color: var(--warning); }

.rule-picker-toolbar { display: flex; align-items: center; gap: 8px; margin-bottom: 12px; }
.rule-picker-toolbar .rule-picker-search { flex: 1; margin-bottom: 0; }
.rule-picker-proto-filter { width: 104px; flex-shrink: 0; }

.rule-picker-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
  padding: 0 4px;
}
.rule-picker-header-meta { font-size: var(--fs-note); color: var(--text-muted); }

.rule-picker-list {
  min-height: 120px;
  max-height: 320px;
  overflow-y: auto;
  background: var(--surface-card);
}

.rule-picker-item {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  /* 缩进 16（2026-11-26 用户裁定）：徽标与下方描述共用本条目的同一左缘。 */
  padding: 8px 16px;
  border-bottom: 1px solid var(--surface-hover);
}
.rule-picker-item:last-child { border-bottom: none; }
/* 行首 = 协议徽标 + 复选框（徽标定宽，各行复选框左缘对齐）。 */
.rule-picker-main { display: flex; align-items: center; gap: 8px; min-width: 0; }
.rule-picker-item :deep(.el-checkbox) { flex: 1; min-width: 0; height: auto; padding: 0; }
.rule-picker-name { font-weight: 500; color: var(--text-primary); }
.rule-picker-item :deep(.el-checkbox__label) { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.rule-picker-proto { margin: 0; flex-shrink: 0; min-width: 48px; justify-content: center; }
.rule-picker-meta { margin-left: 8px; font-size: var(--fs-note); color: var(--text-muted); font-family: monospace; }


.picker-footer { display: flex; align-items: center; justify-content: space-between; }
.picker-count { font-size: var(--fs-body); color: var(--text-secondary); }
.picker-footer-buttons { display: flex; gap: 12px; }

/* ── 实体单职化：类型 tab / 阶段 chips / 生效投影 / 行内阶段页编辑 / 流水线预览 ── */
.policy-type-tabs { margin-bottom: 4px; }
.policy-type-tabs :deep(.el-tabs__header) { margin-bottom: 12px; }
.policy-summary-cell { display: flex; align-items: center; gap: 8px; min-width: 0; }
.policy-summary-text { font-size: var(--fs-body); color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.policy-trigger-tag { font-variant-numeric: tabular-nums; }
/* DS-TG-14 名称 + 失效标记同格：与规则表 .rule-name-cell 同一布局（行高不变，DS-TB-4）。 */
.policy-name-cell { display: flex; align-items: center; flex-wrap: nowrap; gap: 6px; white-space: nowrap; min-height: 24px; }
.policy-stale-tag { flex: 0 0 auto; }
/* 状态列启停开关：与规则列表状态开关同形（默认尺寸、开关核心无外边距） */
.policy-toggle-switch :deep(.el-switch__core) { margin: 0; }

/* 分区标题下的主决策单选组（WAF 检测模式）：行容器可换行，说明由 FormNote 实测决定
   行内右置还是下置；控件左缘 = 分区标题左缘（与 CC 步骤 .cc-choice-group 同一口径）。 */
.mode-choice-row { display: flex; flex-wrap: wrap; align-items: center; row-gap: 4px; margin-top: 4px; }
/* 关联规则行内：执行序上移/下移（暂存随保存提交）+ 归属紧凑标识 */
.bound-rule-order { display: inline-flex; align-items: center; gap: 6px; margin-left: auto; }
.bound-rule-order-tag { margin-right: 2px; }

/* 配置预览：三阶段投影（策略视角） */
.preview-response-card { margin: 0 20px; }
.preview-response-rule { display: block; overflow-wrap: anywhere; }
.binding-order-chip.response_headers { background: var(--primary-bg); color: var(--el-color-primary-dark-2); border-color: var(--el-color-primary-light-5); }
.preview-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 0 20px 12px; }
.preview-meta-name { font-size: var(--fs-base); font-weight: 600; color: var(--text-primary); }
.preview-meta-desc { font-size: var(--fs-note); color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 420px; }
.preview-pipeline { display: flex; flex-direction: column; gap: 12px; margin: 0 20px; }
.preview-bindings-card { margin: 12px 20px 0; }
.preview-stage-card.is-disabled > .dialog-panel { background: var(--surface-stripe); border-style: dashed; }
.preview-stage-empty { font-size: var(--fs-note); color: var(--text-muted); }
.preview-policy-rows { margin-top: 0; }
.preview-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; font-size: var(--fs-body); line-height: 1.8; }
.preview-row-label { color: var(--text-secondary); flex-shrink: 0; }
.preview-row-detail { color: var(--text-primary); text-align: right; overflow: hidden; text-overflow: ellipsis; }
.preview-stage-footnote { margin-top: 6px; font-size: var(--fs-note); color: var(--text-muted); }

.migrate-preview { display: flex; flex-direction: column; gap: 16px; }

.migrate-preview-tags { display: flex; flex-wrap: wrap; gap: 6px; }
.migrate-preview-rule { display: flex; align-items: baseline; gap: 8px; font-size: var(--fs-body); line-height: 1.8; }
.migrate-preview-rule-name { color: var(--text-primary); font-weight: 500; }

/* 策略类型：与 el-form-item 完全同构的纵向独立 radio 列表（首行 32px 与输入框基线对齐） */
.policy-type-radio-list { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; width: 100%; }
.policy-type-radio-list :deep(.el-radio) { margin-right: 0; height: 32px; }
.policy-type-radio-list :deep(.el-radio__label) { white-space: normal; }
.policy-type-tabs :deep(.el-tabs__item) { white-space: nowrap; }
.migrate-preview-rule-meta { color: var(--text-muted); font-size: var(--fs-note); }
.migrate-preview-empty { font-size: var(--fs-note); color: var(--text-muted); }

/* 混合策略只读查看（共享分区头 + 详情面板） */
/* 查看弹框正文不再自写限高（§26-2）：全局弹框体 max-height 单源滚动。 */
.view-policy-body { min-height: 120px; }
.view-policy-section { margin-bottom: 12px; }
.view-policy-row { display: flex; align-items: baseline; gap: 12px; font-size: var(--fs-body); line-height: 1.9; }
.view-policy-label { color: var(--text-secondary); flex: 0 0 96px; }
.view-policy-value { color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; }
.view-policy-empty { font-size: var(--fs-note); color: var(--text-muted); }
/* 排除规则下拉选项：名称 + 试点标记（DS-ST-9 StatusTag）同行——popper 挂 body，
 * scoped 命中不了，视觉在下方非 scoped 块（.rule-pack-rule-option）。 */
</style>

<!-- el-tooltip popper 挂载到 body， scoped 样式无法命中，单独非 scoped 块 -->
<style>

/* 兜底：关联规则多时 popper 可超视口——flip 回退之外由内部滚动承接*/
.policy-rules-popper { max-height: 60vh; overflow-y: auto; }
.policy-rules-popper .el-dropdown-menu { padding: 4px 0; }

/* 排除规则下拉选项（popper 挂 body）：名称 + 试点标记（DS-ST-9 StatusTag）同行两段 */
.rule-pack-rule-option { display: flex; align-items: center; gap: 8px; justify-content: space-between; width: 100%; }
.rule-pack-rule-option .el-tag { flex-shrink: 0; }

/* 策略向导弹框整体限高（flex 列）：弹框不超视口，唯一滚动容器=正文
 * （关联规则多时只出一条滚动条；header/步骤条/footer 固定）。 */
.policy-wizard-dialog.el-dialog {
  display: flex;
  flex-direction: column;
  max-height: calc(100vh - 60px);
  margin-top: 32px !important;
  margin-bottom: 32px !important;
  overflow: hidden;
}
.policy-wizard-dialog .el-dialog__header,
.policy-wizard-dialog .el-dialog__footer { flex-shrink: 0; }
.policy-wizard-dialog .el-dialog__body {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
}

/* 已关联规则行的协议徽标（TCP 青/HTTP 蓝全局单源 + 间距）。 */
.rule-proto-badge { margin-right: 8px; vertical-align: middle; flex-shrink: 0; }
.policy-rules-popper .el-dropdown-menu__item { font-size: var(--fs-note); line-height: 1.6; }
/* reference 是真按钮（原为无激活行为的 span）：清掉 UA 按钮外观，保留文本外观
   与焦点环；键盘激活交给 el-dropdown 的 click 触发 */
.policy-rule-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 24px;
  padding: 0 2px;
  border: 0;
  background: transparent;
  color: inherit;
  font: inherit;
  cursor: pointer;
}

/* el-cascader 懒加载面板（teleported 到 body）：菜单放宽，给两行规则叶与组 label 留足宽度 */
.crs-rule-popper .el-cascader-menu { min-width: 260px; }
/* 排除目标自动补全（el-autocomplete，面板 teleported 到 body）：两列建议——左列
   规则 ID 定宽等宽字体，右列「描述（文件名）」单行省略；item 内建 title 悬浮全文 */
.crs-rule-popper .crs-rule-suggestion { display: flex; align-items: baseline; gap: 12px; padding: 2px 0; }
.crs-rule-popper .crs-rule-suggestion-id { flex: 0 0 auto; min-width: 52px; font-family: monospace; font-size: var(--fs-body); color: var(--text-primary); }
.crs-rule-popper .crs-rule-suggestion-desc { flex: 1 1 auto; min-width: 0; font-size: var(--fs-note); color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
/* 两行规则叶节点：el-cascader-node 默认 34px 定高 / label 单行省略会裁切副行——
   含 .crs-rule-option 的节点覆写为高度自适应 + label 允许换行；单行组节点不受影响 */
.crs-rule-popper .el-cascader-node:has(.crs-rule-option) { height: auto; line-height: 1.4; padding-top: 4px; padding-bottom: 4px; }
.crs-rule-popper .el-cascader-node:has(.crs-rule-option) .el-cascader-node__label { white-space: normal; overflow: visible; text-overflow: clip; line-height: 1.4; }
.crs-rule-option { display: flex; flex-direction: column; line-height: 1.4; padding: 4px 0 4px; }
.crs-rule-option-label { font-size: var(--fs-body); }
.crs-rule-option-meta { font-size: var(--fs-note); color: var(--text-muted); }
</style>

<style scoped>
.placeholder-code { padding: 0 4px; background: var(--el-fill-color-light); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: var(--fs-note); }

/* 默认策略弹框（第六轮：折叠行交互）；正文限高走全局单源（§26-2）。 */
.defaults-dialog-body .dsh-head { margin-top: 16px; }
.defaults-dialog-body .dsh-head:first-of-type { margin-top: 0; }
.defaults-panel { padding: 4px 0; }
.defaults-row { padding: 0; cursor: pointer; transition: background-color 0.15s; }
.defaults-row:hover { background: var(--el-fill-color-light, var(--surface-head)); }
.defaults-row.is-open { background: var(--el-fill-color-lighter, var(--surface-stripe)); }
.defaults-row + .defaults-row { border-top: 1px solid var(--el-border-color-lighter, var(--border)); }
.defaults-row-head { display: flex; align-items: center; gap: 8px; padding: 4px 12px; min-height: 32px; }
.defaults-chevron { font-size: var(--fs-note); color: var(--el-text-color-secondary); transition: transform 0.2s; }
.defaults-row.is-open .defaults-chevron { transform: rotate(90deg); }
.defaults-row-name { flex: 1; min-width: 0; font-size: var(--fs-body); font-weight: 600; color: var(--el-text-color-primary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.defaults-row-detail { padding: 2px 12px 12px 32px; display: flex; flex-direction: column; gap: 6px; }
.defaults-detail-line { display: flex; align-items: flex-start; gap: 12px; }
.defaults-detail-label { flex: none; font-size: var(--fs-note); color: var(--el-text-color-secondary); }
.defaults-detail-text { font-size: var(--fs-note); color: var(--el-text-color-primary); line-height: 1.6; }
.defaults-detail-refs { display: flex; flex-wrap: wrap; gap: 4px; }
.defaults-done-tip { margin-top: 12px; }
.defaults-done-tip :deep(.el-link) { font-size: var(--fs-note); vertical-align: baseline; }
.defaults-failed-names { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
</style>
