<template>
  <div class="page">
    <PageHeader :title="t('common.app.views.secRules.page.title')" :desc="t('common.app.views.secRules.page.desc')">
      <template #icon><el-icon><Notebook /></el-icon></template>
    </PageHeader>

    <SectionCard class="crs-card" :title="t('common.app.views.secRules.lib.cardTitle')">
      <template #actions>
        <!-- 库健康标签组（2026-09-24 约定）：逐库彩色标签（正常=success/
             异常=danger），缺库时追加红色警示后缀；替换原统计文本摘要 -->
        <div class="lib-summary lib-summary-tags">
          <StatusTag v-for="t in libHealthTags" :key="t.label" :tone="t.tone" effect="light" disable-transitions class="lib-health-tag">{{ t.label }}</StatusTag>
          <span v-if="libSummaryWarn" class="lib-summary-warn-text">{{ t('common.app.views.secRules.lib.allPausedWarn') }}</span>
        </div>
      </template>
      <SecurityRuleSets
        :rows="libRows"
        :auto-update-saving="autoUpdateSaving"
        :schedule-tz="scheduleTz"
        @open-update="openLibDialog"
        @toggle-auto-update="toggleLibAutoUpdate"
        @configure-waf-exclusions="openManagedWafExclusions"
        @configure-ip-feed="openManagedIpFeed"
        @managed-health="lazyHealthTag = $event"
      />
    </SectionCard>

    <el-alert v-if="rulesLoadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ rules.length === 0 ? t('common.app.views.secRules.rulesTab.crsLoadFailEmpty') : t('common.app.views.secRules.rulesTab.crsLoadFailStale') }}</span>
          <el-button size="default" link type="danger" :loading="loadingRules" @click="fetchRules">{{ t('common.app.views.secRules.common.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <!-- 规则库 / 地址库更新后的失效引用对账：有失效才出现；点开抽屉逐条列出并给跳转。 -->
    <el-alert v-if="staleTotal > 0" type="warning" :closable="false" show-icon class="polling-error-alert stale-banner" data-testid="stale-reconcile-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.views.secRules.stale.title') }} · {{ staleCountText }}</span>
          <el-button size="default" link type="primary" @click="staleVisible = true">{{ t('common.app.views.secRules.stale.view') }}</el-button>
        </div>
      </template>
    </el-alert>

    <el-card class="ds-card">
      <!-- tab 头与工具同行（DS-FT-13 同款，2026-11-30 约定：搜索框/按钮放 tab 切换同行，
           节省页面高度；按钮小尺寸）；tab 内容按 activeTab 用 v-show 分块渲染在下一行。 -->
      <div class="rules-tabs-row">
        <el-tabs v-model="activeTab" class="rules-type-tabs">
          <el-tab-pane :label="t('common.app.views.secRules.rulesTab.tabCrs')" name="rules" />
          <el-tab-pane :label="t('common.app.views.secRules.customTab.tabCustom')" name="custom" />
          <el-tab-pane :label="t('common.app.views.secRules.ipTab.tabIpLists')" name="ip-lists" />
        </el-tabs>
        <div class="rules-tab-tools">
          <template v-if="activeTab === 'rules'">
            <el-input v-model="searchQuery" :placeholder="t('common.app.views.secRules.rulesTab.searchPlaceholder')" clearable :prefix-icon="Search" class="rules-tab-search" @clear="searchRules" @keyup.enter="searchRules" />
            <el-select v-model="crsCategoryFilter" clearable style="width: 160px" :placeholder="t('common.app.views.secRules.rulesTab.categoryFilter')" :aria-label="t('common.app.views.secRules.rulesTab.categoryFilter')">
              <el-option v-for="code in crsCategoryOptions" :key="code" :value="code" :label="crsCategoryLabel(code)" />
            </el-select>
            <el-input v-model="toolbarRuleQuery" clearable size="small" style="width: var(--form-control-w-short)" :placeholder="t('common.app.views.secRules.ruleLookup.ph')" :aria-label="t('common.app.views.secRules.ruleLookup.ph')" data-testid="rule-lookup-input" @keyup.enter="runToolbarRuleLookup" />
            <el-button size="small" :loading="toolbarRuleSearching" data-testid="rule-lookup-btn" @click="runToolbarRuleLookup">{{ t('common.app.views.secRules.ruleLookup.btn') }}</el-button>
          </template>
          <el-button v-else-if="activeTab === 'custom' && !isReadOnly" size="small" type="primary" :icon="Plus" @click="openRuleDialog()">{{ t('common.app.views.secRules.customTab.newRule') }}</el-button>
          <template v-else-if="activeTab === 'ip-lists'">
            <el-input v-model="ipListSearch" :placeholder="t('common.app.views.secRules.ipTab.ipSearchPlaceholder')" clearable :prefix-icon="Search" class="rules-tab-search" />
            <el-select v-model="ipListKindFilter" clearable style="width: 160px" :placeholder="t('common.app.views.secRules.ipTab.kindFilter')" :aria-label="t('common.app.views.secRules.ipTab.kindFilter')">
              <el-option v-for="opt in ipListKindOptions" :key="opt.value" :value="opt.value" :label="opt.label" />
            </el-select>
            <el-button v-if="!isReadOnly" size="small" type="primary" :icon="Plus" @click="openIpListDialog()">{{ t('common.app.views.secRules.ipTab.newList') }}</el-button>
          </template>
        </div>
      </div>
      <div v-show="activeTab === 'rules'" class="rules-tab-content">
          <div v-if="toolbarLookupError" class="rule-lookup-results" data-testid="rule-lookup-error">
            <FormNote hint-layout="below" tone="error" :text="t('common.app.views.secRules.ruleLookup.loadFailed')" />
            <el-button size="small" @click="runToolbarRuleLookup">{{ t('common.app.views.secRules.ruleLookup.retry') }}</el-button>
          </div>
          <div v-if="toolbarLookupDone" class="rule-lookup-results" data-testid="rule-lookup-results">
            <div class="rule-lookup-results-head">
              <span class="rule-lookup-results-title">{{ t('common.app.views.secRules.ruleLookup.resultTitle') }}</span>
              <el-button link size="small" @click="toolbarLookupDone = false">{{ t('common.app.views.secRules.common.close') }}</el-button>
            </div>
            <div v-if="toolbarLookupResults.length === 0" class="rule-lookup-empty">{{ t('common.app.views.secRules.ruleLookup.empty') }}</div>
            <div v-else class="rule-lookup-list">
              <div v-for="opt in toolbarLookupResults" :key="opt.id" class="rule-lookup-row">
                <el-button link type="primary" size="small" class="rule-lookup-item" @click="openToolbarLookupRule(opt.id)">
                  <span class="rule-lookup-id">{{ opt.id }}</span>
                  <span class="rule-lookup-label">{{ opt.label }}</span>
                  <span class="rule-lookup-file">{{ opt.file }}</span>
                </el-button>
              </div>
            </div>
          </div>
          <el-table class="ds-table" :data="rules" v-loading="loadingRules" stripe @row-click="openRuleContent" style="cursor: pointer">
            <template #empty><EmptyState :description="rulesLoadError ? t('common.app.views.secRules.rulesTab.loadFailRetry') : t('common.app.views.secRules.rulesTab.emptyRules')" :image-size="60" /></template>
            <el-table-column prop="filename" :label="t('common.app.views.secRules.rulesTab.colFilename')" min-width="320" show-overflow-tooltip />
            <el-table-column prop="category" :label="t('common.app.views.secRules.common.category')" min-width="210">
              <template #default="{ row }"><StatusTag tone="info">{{ crsCategoryLabel(row.category) }}</StatusTag></template>
            </el-table-column>
            <el-table-column class-name="is-num" :label="t('common.app.views.secRules.rulesTab.colSize')" width="100">
              <template #default="{ row }">{{ formatSize(row.size) }}</template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.updateTime')" class-name="is-time" width="176">
              <template #default="{ row }">{{ formatDate(row.updated_at) || '-' }}</template>
            </el-table-column>
            <el-table-column label="" width="80">
              <template #default><div class="row-actions"><el-button link type="primary" size="small">{{ t('common.app.views.secRules.common.view') }}</el-button></div></template>
            </el-table-column>
          </el-table>
          <div>
            <TablePager v-model:current-page="page" v-model:page-size="pageSize" :total="total" @current-change="fetchRules" @size-change="onRulesSizeChange" />
          </div>
      </div>
      <div v-show="activeTab === 'custom'" class="rules-tab-content">
            <el-alert v-if="customRulesError || usersError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
              <template #title>
                <div class="polling-error-title">
                  <span>{{ customRulesError ? t('common.app.views.secRules.customTab.customLoadFailEmpty') : t('common.app.views.secRules.customTab.rosterLoadFailNote') }}</span>
                  <el-button size="default" link type="danger" :loading="loadingCustom" @click="retryCustomRules">{{ t('common.app.views.secRules.common.retryNow') }}</el-button>
                </div>
              </template>
            </el-alert>
            <el-table class="ds-table" :data="customRulesPaged" v-loading="loadingCustom" stripe>
            <template #empty>
              <EmptyState v-if="!customRulesError" :description="t('common.app.views.secRules.customTab.emptyCustomRules')" :image-size="60" />
              <span v-else class="text-secondary">{{ t('common.app.views.secRules.common.loadFailed') }}</span>
            </template>
            <el-table-column prop="name" :label="t('common.app.views.secRules.customTab.colRuleName')" :min-width="isEn ? 300 : 290">
              <template #default="{ row }">
                <div class="custom-rule-name-cell">
                  <AccessibleLink type="primary" class="custom-rule-name-link" @click="openRuleDialog(row as CustomRule)">{{ customRuleDisplayName(row as CustomRule) }}</AccessibleLink>
                  <el-tooltip v-if="row.scenario_key" :content="scenarioLabel(row.scenario_key)" placement="top" :offset="8" :show-after="200" :show-arrow="false">
                    <StatusTag class="custom-rule-scenario-tag" tone="primary">{{ t('common.app.views.secRules.ipTab.scenarioTag') }}</StatusTag>
                  </el-tooltip>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="description" :label="t('common.app.views.secRules.common.description')" :min-width="isEn ? 240 : 230">
                <template #default="{ row }">{{ customRuleDisplayDescription(row as CustomRule) }}</template>
              </el-table-column>
            <!-- 列宽按内容分配（2026-11-30 约定）：当前宽度下不得出现水平滚动条。
                 条件关系只写“同时满足 / 任一满足”，不带括注，把宽度让给条件列。 -->
            <el-table-column :label="t('common.app.views.secRules.customTab.colConditionLogic')" width="112">
              <template #default="{ row }">
                <StatusTag effect="light" :tone="logicTone(row.condition_logic)">{{ row.condition_logic === 'or' ? t('common.app.views.secRules.customTab.condOr') : t('common.app.views.secRules.customTab.condAnd') }}</StatusTag>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.customTab.colConditions')" min-width="220" class-name="rule-cond-cell">
              <template #default="{ row }">
                <!-- 单条摘要 chip 两段式（2026-12-01 约定）：目标 › 操作（如“User-Agent › 正则匹配”
                     “请求头 › 包含”），请求头条件不带具体头名；多条只显示第一条 + 条数；
                     头名与匹配内容的完整摘要进 tooltip（conditionSummary）。 -->
                <div v-if="row.conditions.length > 0" class="cond-chip-list">
                  <el-tooltip placement="top" :show-after="200">
                    <template #content>
                      <div v-for="(cond, idx) in row.conditions" :key="idx"><template v-if="cond.ref_target">{{ conditionRefSummary(cond) }}</template><template v-else>{{ conditionSummary(cond) }}：{{ cond.pattern }}</template></div>
                    </template>
                    <StatusTag class="cond-chip" tone="info"><span class="cond-target">{{ conditionChipParts(row.conditions[0]).target }}</span><span class="cond-sep" aria-hidden="true">›</span><span class="cond-op">{{ conditionChipParts(row.conditions[0]).operator }}</span><span v-if="row.conditions.length > 1" class="cond-more"> +{{ row.conditions.length - 1 }}</span></StatusTag>
                  </el-tooltip>
                </div>
                <span v-else class="text-secondary">—</span>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.customTab.colAction')" width="80">
              <template #default="{ row }">
                <!-- 三态映射与编辑器（拦截/仅记录/放行计分）语义对齐——
                     pass 会累加异常分参与 949 评分拦截，与 log（仅记录）不可混示 -->
                <StatusTag :tone="customActionView(row.action).tone" effect="light">{{ customActionView(row.action).label }}</StatusTag>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.status')" width="80">
              <template #default="{ row }">
                <StatusTag :tone="boolTone(row.enabled)" effect="light">{{ row.enabled ? t('common.app.views.secRules.common.enabled') : t('common.app.views.secRules.common.disabled') }}</StatusTag>
              </template>
            </el-table-column>
            <!-- 引用策略：计数含禁用策略（悬浮逐条标注启用态），与同页 IP 名单的引用列同形；
                 仅启用策略的引用会阻止删除（删除确认与后端 409 同口径）。 -->
            <el-table-column :label="t('common.app.views.secRules.customTab.colPolicyRefs')" width="104">
              <template #default="{ row }">
                <el-tooltip :show-after="200" v-if="row.ref_policies.length > 0" placement="top" popper-class="ip-list-refs-popper" :popper-options="popperViewportSafe">
                  <template #content>
                    <div v-for="p in row.ref_policies" :key="p.id">{{ presetName(p) }}<template v-if="!p.enabled">{{ t('common.app.views.secRules.ipTab.refDisabledNote') }}</template></div>
                  </template>
                  <span>{{ row.ref_count }}</span>
                </el-tooltip>
                <template v-else>{{ row.ref_count }}</template>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.updateTime')" class-name="is-time" width="176">
              <template #default="{ row }">{{ formatDate(row.updated_at) || '-' }}</template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.updater')" width="140" show-overflow-tooltip>
              <template #default="{ row }">{{ getUpdaterName(row.updated_by) }}</template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.actions')" width="140" fixed="right">
              <template #default="{ row }">
                <div class="row-actions">
                <el-button size="small" link type="primary" @click="openRuleDialog(row as CustomRule)">{{ isReadOnly || row.scenario_key ? t('common.app.views.secRules.common.view') : t('common.app.views.secRules.common.edit') }}</el-button>
                <el-button v-if="!row.scenario_key" size="small" link type="danger" :disabled="isReadOnly" @click="deleteCustomRule(row as CustomRule)">{{ t('common.app.views.secRules.common.delete') }}</el-button>
                </div>
              </template>
            </el-table-column>
          </el-table>
          <div>
            <TablePager v-model:current-page="customPage" v-model:page-size="customPageSize" :total="customRules.length" @size-change="customPage = 1" />
          </div>
      </div>
      <div v-show="activeTab === 'ip-lists'" class="rules-tab-content">
            <el-alert v-if="ipListsError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
              <template #title>
                <div class="polling-error-title">
                  <span>{{ t('common.app.views.secRules.ipTab.ipListsLoadFail') }}</span>
                  <el-button size="default" link type="danger" :loading="loadingIpLists" @click="retryIpLists">{{ t('common.app.views.secRules.common.retryNow') }}</el-button>
                </div>
              </template>
            </el-alert>
          <el-table class="ds-table" :data="ipListsPaged" v-loading="loadingIpLists" stripe :row-class-name="ipListRowClassName">
            <template #empty>
              <EmptyState v-if="!ipListsError" :description="t('common.app.views.secRules.ipTab.emptyIpLists')" :image-size="60" />
              <span v-else class="text-secondary">{{ t('common.app.views.secRules.common.loadFailed') }}</span>
            </template>
            <el-table-column prop="name" :label="t('common.app.views.secRules.common.name')" min-width="150">
              <template #default="{ row }">
                <AccessibleLink type="primary" @click="openIpListDialog(row as IPListRow)">{{ presetName(row as IPListRow) }}</AccessibleLink>
                <StatusTag v-if="row.preset_autoban" tone="danger" style="margin-left: 6px;">{{ t('common.app.views.secRules.ipTab.autoBanTag') }}</StatusTag>
                <StatusTag v-else-if="row.system" tone="warning" style="margin-left: 6px;">{{ t('common.app.views.secRules.ipTab.builtinTag') }}</StatusTag>
                <StatusTag v-if="row.scenario_key" tone="primary" style="margin-left: 6px;">{{ t('common.app.views.secRules.ipTab.scenarioTag') }}</StatusTag>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.category')" min-width="150">
              <template #default="{ row }">
                <StatusTag v-if="row.category" tone="info">{{ ipListCategoryLabel(row.category) }}</StatusTag>
                <template v-else>—</template>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.entryCount')" width="100">
              <template #default="{ row }">
                {{ row.entry_count }}
                <el-tooltip :show-after="200" v-if="row.preset_autoban" :content="t('common.app.views.secRules.ipTab.presetExpiryTip')" placement="top">
                  <el-icon class="count-tip"><InfoFilled /></el-icon>
                </el-tooltip>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.ipTab.colRef')" width="140">
              <template #default="{ row }">
                <el-tooltip :show-after="200" v-if="row.ref_policies.length > 0 || row.trusted_proxy_referenced || (row.ref_custom_rules && row.ref_custom_rules.length > 0)" placement="top" popper-class="ip-list-refs-popper" :popper-options="popperViewportSafe">
                  <template #content>
                    <div v-for="p in row.ref_policies" :key="p.id">{{ presetName(p) }}<template v-if="!p.enabled">{{ t('common.app.views.secRules.ipTab.refDisabledNote') }}</template></div>
                    <div v-for="r in row.ref_custom_rules || []" :key="`rule-${r.id}`">{{ r.name }}{{ t('common.app.views.secRules.ipTab.refByRuleSuffix') }}<template v-if="!r.enabled">{{ t('common.app.views.secRules.ipTab.refDisabledNote') }}</template></div>
                    <div v-if="row.trusted_proxy_referenced">{{ row.trusted_proxy_scope || t('common.app.views.secRules.ipTab.trustedProxyScope') }}</div>
                  </template>
                  <span>{{ row.ref_count }}</span>
                </el-tooltip>
                <template v-else>{{ row.ref_count }}</template>
              </template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.updateTime')" class-name="is-time" width="176">
              <template #default="{ row }">{{ formatDate(row.updated_at) || '-' }}</template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.updater')" width="110">
              <template #default="{ row }">{{ getUpdaterName(row.updated_by) }}</template>
            </el-table-column>
            <el-table-column :label="t('common.app.views.secRules.common.actions')" width="140" fixed="right">
              <template #default="{ row }">
                <div class="row-actions">
                <el-button size="small" link type="primary" @click="openIpListDialog(row as IPListRow)">{{ isReadOnly || (row.system && !row.preset_autoban) ? t('common.app.views.secRules.common.view') : t('common.app.views.secRules.common.edit') }}</el-button>
                <!-- 场景拥有的名单不可删除（裁定 2026-12-28）：与系统名单同口径，不提供删除入口；后端同样拒删。 -->
                <el-button v-if="!row.system && !row.scenario_key" size="small" link type="danger" :disabled="isReadOnly" @click="deleteIpList(row as IPListRow)">{{ t('common.app.views.secRules.common.delete') }}</el-button>
                </div>
              </template>
            </el-table-column>
          </el-table>
          <div>
            <TablePager v-model:current-page="ipListPage" v-model:page-size="ipListPageSize" :total="ipListsFiltered.length" @size-change="ipListPage = 1" />
          </div>
      </div>
    </el-card>

    <!-- 规则内容预览：代码高亮只读视图（复合编辑 → 960 档；顶边全局 6vh） -->
    <el-dialog v-model="contentDialogVisible" width="min(960px, 94vw)" class="dlg-form">
      <template #header>
        <DialogHeader :icon="Notebook" :title="t('common.app.views.secRules.ruleDialog.previewTitle')" :subtitle="currentFilename" />
      </template>
      <!-- 按规则 ID 查看该条原文（索引条目带 raw）；清空即回到整个文件视图。 -->
      <div class="rules-rule-lookup">
        <el-input v-model="ruleIdQuery" clearable style="width: var(--form-control-w-short)" :placeholder="t('common.app.views.secRules.ruleDialog.ruleIdPlaceholder')" :aria-label="t('common.app.views.secRules.ruleDialog.ruleIdPlaceholder')" @keyup.enter="ruleLookup" @clear="ruleLookup" />
        <el-button size="small" type="primary" plain @click="ruleLookup">{{ t('common.app.views.secRules.ruleDialog.ruleIdLookup') }}</el-button>
      </div>
      <FormNote v-if="ruleLookupState === 'notfound'" hint-layout="below" tone="warning" :text="t('common.app.views.secRules.ruleDialog.ruleIdNotFound', { id: ruleIdQuery.trim() })" />
      <FormNote v-if="ruleLookupState === 'error'" hint-layout="below" tone="error" :text="t('common.app.views.secRules.ruleDialog.ruleIdLookupFailed')" />
      <DialogSectionHeader :title="lookedUpRule ? t('common.app.views.secRules.ruleDialog.ruleIdSection', { id: lookedUpRule.id }) : t('common.app.views.secRules.ruleDialog.previewContentSection')" />
      <FormNote v-if="lookedUpRule" hint-layout="below" :text="`${crsRuleMsgDisplay(lookedUpRule.msg)} · ${lookedUpRule.file}`" />
      <div v-if="lookedUpRule" class="dialog-panel dialog-panel--flush"><SyntaxHighlight :content="lookedUpRule.raw" language="apacheconf" /></div>
      <div v-else v-loading="loadingContent" class="dialog-panel dialog-panel--flush"><SyntaxHighlight :content="currentContent" language="apacheconf" /></div>
    </el-dialog>

    <!-- 工具栏按规则 ID / 标题查到的单条规则原文 -->
    <el-dialog v-model="toolbarRuleDialogVisible" width="min(960px, 94vw)" class="dlg-form" append-to-body data-testid="rule-lookup-dialog">
      <template #header>
        <DialogHeader :icon="Notebook" :title="t('common.app.views.secRules.ruleLookup.resultTitle')" :subtitle="toolbarSelectedRule ? `${toolbarSelectedRule.id} · ${toolbarSelectedRule.file}` : ''" />
      </template>
      <template v-if="toolbarSelectedRule">
        <DialogSectionHeader :title="toolbarSelectedRule.id" />
        <FormNote hint-layout="below" :text="`${toolbarSelectedRule.title} · ${toolbarSelectedRule.file}`" />
        <div class="dialog-panel dialog-panel--flush"><SyntaxHighlight :content="toolbarSelectedRule.raw" language="apacheconf" /></div>
      </template>
    </el-dialog>

    <!-- 自定义规则编辑：条件行 + 动作（复合编辑 → 960 档；顶边全局 6vh） -->
    <el-dialog v-model="ruleDialogVisible" width="min(960px, 94vw)" class="custom-rule-dialog dlg-form" :close-on-click-modal="false" :close-on-press-escape="!savingRule" :show-close="!savingRule">
      <template #header>
        <DialogHeader :icon="Filter" :title="editingRuleId ? (isReadOnly || editingRuleScenarioManaged ? t('common.app.views.secRules.ruleDialog.viewCustomRule') : t('common.app.views.secRules.ruleDialog.editCustomRule')) : t('common.app.views.secRules.ruleDialog.newCustomRule')"
          :subtitle="t('common.app.views.secRules.ruleDialog.subtitle')" tone="danger" />
      </template>
      <el-form label-position="left" label-width="auto" :model="ruleForm" :disabled="isReadOnly || savingRule || editingRuleScenarioManaged">
        <!-- 值与后端写侧门同源（internal/handlers/security.go：名称 ≤100 rune、
             描述 ≤500 rune）——超长只能等 400 的旧形态没有字段级定位 -->
        <el-form-item :label="t('common.app.views.secRules.common.name')" required>
          <el-input v-model="ruleForm.name" :placeholder="t('common.app.views.secRules.customTab.colRuleName')" :maxlength="SECURITY_NAME_MAX_RUNES" show-word-limit />
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.common.description')">
          <el-input v-model="ruleForm.description" :placeholder="t('common.app.views.secRules.ruleDialog.descPlaceholder')" :maxlength="SECURITY_DESCRIPTION_MAX_RUNES" show-word-limit />
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.customTab.colConditionLogic')" for="radio---7">
          <input type="text" id="radio---7" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
          <el-radio-group v-model="ruleForm.condition_logic" :aria-label="t('common.app.views.secRules.customTab.colConditionLogic')">
            <el-radio value="and">{{ t('common.app.views.secRules.customTab.condAnd') }}</el-radio>
            <el-radio value="or">{{ t('common.app.views.secRules.customTab.condOr') }}</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.customTab.colConditions')">
          <div style="width: 100%">
            <div v-for="(cond, idx) in ruleForm.conditions" :key="idx" class="rule-condition-row">
              <div class="cond-grid-line">
                <span class="cond-line-label">{{ t('common.app.views.secRules.ruleDialog.matchTargetLabel') }}</span>
                <el-select v-model="cond.target" class="cond-target-select" size="small" :disabled="isReadOnly || editingRuleScenarioManaged" @change="onConditionTargetChange(cond)">
                  <el-option :label="t('common.app.views.secRules.ruleDialog.targetUri')" value="uri" />
                  <el-option :label="t('common.app.views.secRules.ruleDialog.targetArgs')" value="args" />
                  <el-option :label="t('common.app.views.secRules.ruleDialog.targetHeaders')" value="headers" />
                  <el-option :label="t('common.app.views.secRules.ruleDialog.targetBody')" value="body" />
                  <el-option label="User-Agent" value="user_agent" />
                  <el-option :label="t('common.app.views.secRules.ruleDialog.targetMethod')" value="method" />
                  <el-option :label="t('common.app.views.secRules.ruleDialog.targetClientIp')" value="client_ip" />
                </el-select>
                <el-select :model-value="operatorChoiceValue(cond)" class="cond-op-select" size="small" :disabled="isReadOnly || editingRuleScenarioManaged" @update:model-value="setConditionOperatorChoice(cond, $event)">
                  <el-option v-if="isSetConditionTarget(cond.target) && !cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opIn')" value="in" />
                  <el-option v-if="isSetConditionTarget(cond.target) && !cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opNotIn')" value="not_in" />
                  <el-option v-if="!isSetConditionTarget(cond.target) || cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opContains')" value="contains" />
                  <el-option v-if="!isSetConditionTarget(cond.target) && !cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opNotContains')" value="not:contains" />
                  <el-option v-if="!isSetConditionTarget(cond.target) || cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opEquals')" value="equals" />
                  <el-option v-if="!isSetConditionTarget(cond.target) && !cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opNotEquals')" value="not:equals" />
                  <el-option v-if="!isSetConditionTarget(cond.target) || cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opStartsWith')" value="starts_with" />
                  <el-option v-if="!isSetConditionTarget(cond.target) && !cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opNotStartsWith')" value="not:starts_with" />
                  <el-option v-if="!isSetConditionTarget(cond.target) && !cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opRegex')" value="regex" />
                  <el-option v-if="!isSetConditionTarget(cond.target) && !cond.ref_target" :label="t('common.app.views.secRules.ruleDialog.opNotRegex')" value="not:regex" />
                </el-select>
                <el-input
                  v-if="cond.target === 'headers'"
                  v-model="cond.header_name"
                  class="header-name-input"
                  :placeholder="t('common.app.views.secRules.ruleDialog.headerNamePlaceholder')"
                  size="small"
                  maxlength="64"
                  :disabled="isReadOnly || editingRuleScenarioManaged"
                  :class="{ 'is-error': !headerNameSaveAllowed(cond.header_name) }"
                />
                <el-button v-if="!isReadOnly && !editingRuleScenarioManaged" class="cond-remove-btn" link type="danger" size="small" :disabled="isReadOnly || savingRule || editingRuleScenarioManaged" @click="removeCondition(idx)">{{ t('common.app.views.secRules.common.delete') }}</el-button>
              </div>
              <div v-if="isCustomRuleRefLeftTargetAllowed(cond.target) || cond.ref_target" class="cond-grid-line">
                <span class="cond-line-label">{{ t('common.app.views.secRules.ruleDialog.valueSourceLabel') }}</span>
                <div class="cond-value-group">
                  <el-select :model-value="cond.ref_target ? 'field' : 'literal'" size="small" class="ref-source-select" :aria-label="t('common.app.views.secRules.ruleDialog.valueSourceLabel')" :disabled="isReadOnly || editingRuleScenarioManaged" @update:model-value="setConditionValueSource(cond, $event)">
                    <el-option :label="t('common.app.views.secRules.ruleDialog.valueSourceLiteral')" value="literal" />
                    <el-option v-if="isCustomRuleRefLeftTargetAllowed(cond.target)" :label="t('common.app.views.secRules.ruleDialog.valueSourceField')" value="field" />
                  </el-select>
                  <template v-if="cond.ref_target">
                    <el-select v-model="cond.ref_target" size="small" class="ref-target-select" :aria-label="t('common.app.views.secRules.ruleDialog.valueSourceField')" :disabled="isReadOnly || editingRuleScenarioManaged" @change="onConditionRefTargetChange(cond)">
                      <el-option v-for="opt in CONDITION_REF_TARGET_OPTIONS" :key="opt.value" :label="t(opt.labelKey)" :value="opt.value" />
                    </el-select>
                    <el-checkbox v-if="canRefHostOnly(cond)" :model-value="cond.ref_host_only === true" class="ref-host-only-check" size="small" :disabled="isReadOnly || editingRuleScenarioManaged" @update:model-value="cond.ref_host_only = $event === true ? true : undefined">{{ t('common.app.views.secRules.ruleDialog.refHostOnlyLabel') }}</el-checkbox>
                  </template>
                </div>
              </div>
              <div v-if="!cond.ref_target" class="cond-grid-line cond-value-line">
                <span class="cond-line-label">{{ t('common.app.views.secRules.ruleDialog.matchValueLabel') }}</span>
                <div class="pattern-col">
                <div v-show="!cond.ref_target" class="ref-literal-wrap">
                <template v-if="cond.target === 'method'">
                  <!-- 请求方法：固定选项多选（不提供自由输入） -->
                    <el-select
                      class="method-select"
                      :model-value="conditionMethods(cond.pattern)"
                      multiple
                      size="small"
                      :placeholder="t('common.app.views.secRules.ruleDialog.methodPlaceholder')"
                      @update:model-value="cond.pattern = patternFromMethods($event)"
                    >
                      <el-option v-for="m in HTTP_METHOD_OPTIONS" :key="m" :label="m" :value="m" />
                    </el-select>
                  <FormNote :text="t('common.app.views.secRules.ruleDialog.methodTip')" />
                </template>
                <!-- 来源 IP：引用名单（多选）∪ 直接填写（每行一个 IP 或网段） -->
                <div v-else-if="cond.target === 'client_ip'" class="client-ip-col">
                    <el-select
                      v-model="cond.ip_list_ids"
                      class="ip-lists-select"
                      multiple
                      filterable
                      collapse-tags
                      collapse-tags-tooltip
                      size="small"
                      :placeholder="t('common.app.views.secRules.ruleDialog.clientIpListsPlaceholder')"
                    >
                      <el-option v-for="l in ipLists" :key="l.id" :label="l.name" :value="l.id" />
                    </el-select>
                    <el-input
                      :model-value="inlineIpText(cond.pattern)"
                      class="client-ip-input"
                      type="textarea"
                      :rows="3"
                      :placeholder="t('common.app.views.secRules.ruleDialog.clientIpInlinePlaceholder')"
                      @update:model-value="cond.pattern = parseInlineIps($event).join(',')"
                    />
                    <FormNote :text="t('common.app.views.secRules.ruleDialog.clientIpTip')" />
                    <FormNote v-if="clientIpErrorText(cond)" :text="clientIpErrorText(cond)" tone="warning" />
                </div>
                <template v-else>
                <div class="pattern-input-row">
                  <el-input v-model="cond.pattern" :placeholder="patternPlaceholder(cond)" size="small" :class="{ 'is-error': (cond.operator === 'regex' && !isValidRegex(cond.pattern)) || patternOverLimit(cond.pattern) }" />
                  <el-icon v-if="cond.operator === 'regex' && !isValidRegex(cond.pattern)" class="regex-error-icon"><WarningFilled /></el-icon>
                  <el-icon v-else-if="patternOverLimit(cond.pattern)" class="regex-error-icon"><WarningFilled /></el-icon>
                </div>
                <!-- 与后端写侧门同口径：4KiB 按 UTF-8 字节计（中文字符 3 字节），
                     按字符数看不出超限，故给出实时字节数 -->
                <FormNote v-if="patternOverLimit(cond.pattern)" :text="t('common.app.views.secRules.ruleDialog.patternByteTip', { max: CUSTOM_RULE_MAX_PATTERN_BYTES, current: patternByteLength(cond.pattern) })" tone="warning" />
                <FormNote v-if="cond.target === 'body'" :text="t('common.app.views.secRules.ruleDialog.bodyArgsTip')" />
                  <FormNote v-else-if="cond.target === 'headers' && cond.header_name" :text="t('common.app.views.secRules.ruleDialog.headerValueTip', { name: cond.header_name })" />
                </template>
                </div>
                </div>
              </div>
                <template v-if="!(isReadOnly || editingRuleScenarioManaged)">
                <div v-if="cond.target === 'user_agent'" class="preset-section">
                  <button type="button" class="preset-header" :aria-expanded="!uaCollapsed[idx]" @click="uaCollapsed[idx] = !uaCollapsed[idx]">
                    <span class="preset-toggle">{{ uaCollapsed[idx] ? '▶' : '▼' }} {{ t('common.app.views.secRules.ruleDialog.quickTags') }}</span>
                  </button>
                  <div v-show="!uaCollapsed[idx]" class="preset-tags-block">
                    <div v-for="g in UA_PRESET_GROUPS" :key="g.label" class="preset-group">
                      <span class="preset-group-label">{{ g.label }}</span>
                      <div class="preset-group-tags">
                        <StatusTag v-for="t in g.values" :key="t.value" class="preset-tag" role="button" tabindex="0" @click="cond.pattern = t.value" @keydown.enter.prevent="activateOnce($event, () => { cond.pattern = t.value })" @keydown.space.prevent="activateOnce($event, () => { cond.pattern = t.value })" tone="info">{{ t.label }}</StatusTag>
                      </div>
                    </div>
                    <FormNote block scope="field">{{ t('common.app.views.secRules.ruleDialog.uaPresetNote') }}</FormNote>
                  </div>
                </div>
                </template>
                <template v-if="!(isReadOnly || editingRuleScenarioManaged)">
                <div v-if="cond.operator === 'regex'" class="preset-section">
                  <button type="button" class="preset-header" :aria-expanded="!regexCollapsed[idx]" @click="regexCollapsed[idx] = !regexCollapsed[idx]">
                    <span class="preset-toggle">{{ regexCollapsed[idx] ? '▶' : '▼' }} {{ t('common.app.views.secRules.ruleDialog.regexTemplatesTitle') }}</span>
                  </button>
                  <div v-show="!regexCollapsed[idx]" class="regex-extras">
                    <div class="regex-presets">
                      <el-button v-for="p in REGEX_PRESETS" :key="p.label" link type="primary" size="small" class="regex-preset-link" @click="cond.pattern = p.value">{{ p.label }}</el-button>
                    </div>
                    <div class="regex-tester">
                      <el-input v-model="regexTestStrings[idx]" :placeholder="t('common.app.views.secRules.ruleDialog.regexTestPlaceholder')" size="small" class="regex-test-input" />
                      <span class="regex-test-result" :class="regexResultClass(cond, idx)">{{ regexResultText(cond, idx) }}</span>
                    </div>
                  </div>
                </div>
                </template>
            </div>
            <div class="add-condition-row">
              <el-button v-if="!isReadOnly && !editingRuleScenarioManaged" size="small" type="primary" plain class="add-condition-btn" :disabled="!canAddCondition(ruleForm.conditions.length) || savingRule" @click="ruleForm.conditions.push({ target: 'uri', operator: 'contains', pattern: '' })">
                + {{ t('common.app.views.secRules.ruleDialog.addCondition') }}
              </el-button>
              <!-- 条件数上限与后端 customRuleMaxConditions 同源：超出只能提交后吃 400 -->
              <FormNote :text="`${ruleForm.conditions.length}/${CUSTOM_RULE_MAX_CONDITIONS}`" />
            </div>
          </div>
        </el-form-item>
        <!-- 原生表单行（2026-10-11 约定：对齐统一走 el-form-item；Firefox
             label-for 控制台告警为 EP 上游已知形态，非用户可见） -->
        <el-form-item :label="t('common.app.views.secRules.customTab.colAction')" for="radio---8">
          <input type="text" id="radio---8" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
          <el-radio-group v-model="ruleForm.action" :aria-label="t('common.app.views.secRules.customTab.colAction')">
            <el-radio value="block">{{ t('common.app.views.secRules.ruleDialog.actionBlock') }}</el-radio>
            <el-radio value="log">{{ t('common.app.views.secRules.ruleDialog.actionLog') }}</el-radio>
            <el-radio value="pass">{{ t('common.app.views.secRules.ruleDialog.actionPass') }}</el-radio>
          </el-radio-group>
          <FormNote :text="t('common.app.views.secRules.ruleDialog.actionHint')" />
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.ruleDialog.labelScore')">
          <el-select v-model="ruleForm.score" style="width: 160px">
            <el-option :value="1" :label="t('common.app.views.secRules.ruleDialog.score1')" />
            <el-option :value="3" :label="t('common.app.views.secRules.ruleDialog.score3')" />
            <el-option :value="5" :label="t('common.app.views.secRules.ruleDialog.score5')" />
            <el-option :value="10" :label="t('common.app.views.secRules.ruleDialog.score10')" />
            <el-option :value="20" :label="t('common.app.views.secRules.ruleDialog.score20')" />
          </el-select>
          <FormNote :text="t('common.app.views.secRules.ruleDialog.scoreHint')" />
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.common.enabled')">
          <el-switch v-model="ruleForm.enabled" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="default" :disabled="savingRule" @click="ruleDialogVisible = false">{{ t('common.app.views.secRules.common.cancel') }}</el-button>
        <el-button v-if="!editingRuleScenarioManaged" size="default" type="primary" :disabled="isReadOnly || savingRule" :loading="savingRule" @click="saveCustomRule">{{ t('common.app.views.secRules.common.save') }}</el-button>
      </template>
    </el-dialog>

    <!-- IP 名单编辑：表单 + 条目表格（复合编辑 → 960 档；顶边全局 6vh） -->
    <el-dialog v-model="ipListDialogVisible" width="min(960px, 94vw)" class="ip-list-dialog dlg-form" :close-on-click-modal="false" :close-on-press-escape="!savingIpList" :show-close="!savingIpList">
      <template #header>
        <DialogHeader :icon="List" :title="editingIpListId ? (ipListDialogReadOnly ? t('common.app.views.secRules.ipDialog.viewIpList') : t('common.app.views.secRules.ipDialog.editIpList')) : t('common.app.views.secRules.ipDialog.newIpList')"
          :subtitle="t('common.app.views.secRules.ipDialog.subtitle')" />
      </template>
      <div v-if="ipListDetailFailed" class="info-note-bar">
        <span class="info-note-desc">{{ t('common.app.views.secRules.ipDialog.entriesLoadFailBanner') }}</span>
        <el-button size="small" type="primary" plain @click="reloadIpListDetail">{{ t('common.app.views.secRules.common.reload') }}</el-button>
      </div>
      <el-form label-position="left" label-width="auto" :model="ipListForm" v-loading="loadingIpListDetail" :disabled="savingIpList">
        <!-- 自动封禁预置名单名称/分类/描述为内置字段（后端 400 守卫同口径），
             前端直接禁用灰态——禁止修改的字段不可输入，而非提交后报 400 -->
        <el-form-item :label="t('common.app.views.secRules.common.name')" required>
          <!-- 内置 system=1 名单的名称/描述是产品预置内容：按 name_key 渲染，
               不直出库内中文（表单内存值保持库存中文，保存原样回传后端校验）。 -->
          <div v-if="editingIpListSystem" class="ip-list-preset-value">{{ ipListPresetName }}</div>
          <el-input v-else v-model="ipListForm.name" :placeholder="t('common.app.views.secRules.ipDialog.listNamePlaceholder')" maxlength="50" show-word-limit :disabled="ipListDialogReadOnly || savingIpList" />
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.common.category')">
          <div v-if="editingIpListSystem" class="ip-list-preset-value">{{ ipListCategoryLabel(ipListForm.category) }}</div>
          <el-select v-else v-model="ipListForm.category" allow-create filterable default-first-option :placeholder="t('common.app.views.secRules.ipDialog.categoryPlaceholder')" style="width: 100%" :disabled="ipListDialogReadOnly || savingIpList">
            <el-option v-for="c in IP_LIST_CATEGORIES" :key="c" :label="ipListCategoryLabel(c)" :value="c" />
          </el-select>
          <FormNote :text="t('common.app.views.secRules.ipDialog.categoryTip')" />
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.common.description')">
          <div v-if="editingIpListSystem" class="ip-list-preset-value ip-list-preset-value--desc">{{ ipListPresetDescription }}</div>
          <el-input v-else v-model="ipListForm.description" :placeholder="t('common.app.views.secRules.ipDialog.usagePlaceholder')" maxlength="200" show-word-limit :disabled="ipListDialogReadOnly || savingIpList" />
        </el-form-item>
        <el-form-item :label="t('common.app.views.secRules.ipDialog.labelEntries')" required>
          <div class="entries-block">
            <div class="entries-head-bar">
              <DialogSectionHeader :title="t('common.app.views.secRules.ipDialog.entriesSection')" />
            <div v-if="ipListForm.entries.length > 0" class="ip-query-bar">
              <el-input v-model="ipListQueryInput" :placeholder="t('common.app.views.secRules.ipDialog.ipQueryPlaceholder')" clearable size="small" class="ip-query-input" @keyup.enter="applyIpListQuery" @clear="clearIpListQuery" />
              <el-radio-group v-model="ipListQueryMode" size="small">
                <el-radio-button value="cidr">{{ t('common.app.views.secRules.ipDialog.cidrMode') }}</el-radio-button>
                <el-radio-button value="fuzzy">{{ t('common.app.views.secRules.ipDialog.fuzzyMode') }}</el-radio-button>
              </el-radio-group>
              <el-button type="primary" size="small" :disabled="!ipListQueryInput.trim()" @click="applyIpListQuery">{{ t('common.app.views.secRules.common.search') }}</el-button>
            </div>
            </div>
            <div class="dialog-panel dialog-panel--flush">
              <el-table class="ds-table" :data="ipListEntriesPaged" size="small" max-height="360">
              <template #empty><EmptyState :description="t('common.app.views.secRules.ipDialog.emptyEntriesAdd')" :image-size="50" /></template>
              <el-table-column class-name="is-num" label="#" width="50">
                <template #default="{ $index }"><span class="ip-entry-index">{{ (ipListPagedIndexes[$index] ?? 0) + 1 }}</span></template>
              </el-table-column>
              <el-table-column label="IP / CIDR" min-width="230">
                <template #default="{ row }">
                  <span v-if="ipListDialogReadOnly" class="ip-entry-text">{{ row.value }}</span>
                  <el-input v-else v-model="row.value" :placeholder="t('common.app.views.secRules.ipDialog.cidrPlaceholder')" size="small" :class="{ 'is-error': !isValidCidr(row.value) }" />
                </template>
              </el-table-column>
              <el-table-column :label="t('common.app.views.secRules.ipDialog.colRemark')" min-width="140">
                <template #default="{ row }">
                  <span v-if="ipListDialogReadOnly" class="ip-entry-text">{{ row.remark }}</span>
                  <el-input v-else v-model="row.remark" :placeholder="t('common.app.views.secRules.ipDialog.remarkPlaceholder')" size="small" maxlength="100" />
                </template>
              </el-table-column>
              <!-- 自动封禁名单条目展示加入时间/剩余（到期时间由剩余列表达；删除条目即解封）-->
              <template v-if="editingIpListPreset">
                <el-table-column class-name="is-time" :label="t('common.app.views.secRules.ipDialog.colJoinedAt')" width="176">
                  <template #default="{ row }">{{ formatDate(row.created_at) || '—' }}</template>
                </el-table-column>
                <el-table-column :label="t('common.app.views.secRules.ipDialog.colRemaining')" width="90">
                  <template #default="{ row }">
                    <StatusTag v-if="!row.expires_at" tone="info">{{ t('common.app.views.secRules.ipDialog.permanent') }}</StatusTag>
                    <StatusTag v-else-if="autobanEntryExpired(row.expires_at)" tone="info">{{ t('common.app.views.secRules.ipDialog.expiredTag') }}</StatusTag>
                    <span v-else class="text-secondary">{{ autobanEntryRemaining(row.expires_at) }}</span>
                  </template>
                </el-table-column>
              </template>
              <el-table-column v-if="!ipListDialogReadOnly" label="" width="84">
                <template #default="{ $index }">
                  <div class="row-actions">
                    <el-button link type="danger" size="small" :disabled="savingIpList" @click="removeIpListEntry(ipListPagedIndexes[$index] ?? -1)">{{ t('common.app.views.secRules.common.delete') }}</el-button>
                  </div>
                </template>
              </el-table-column>
              </el-table>
            </div>
            <div v-if="ipListForm.entries.length > ipListEntryPageSize">
              <TablePager
                v-model:current-page="ipListEntryPage"
                :page-size="ipListEntryPageSize"
                :total="ipListForm.entries.length"
                size="small"
              />
            </div>
            <div class="entries-toolbar">
              <el-button v-if="!ipListDialogReadOnly" size="small" type="primary" plain :disabled="ipListDetailFailed || savingIpList" @click="addIpListEntry">
                + {{ t('common.app.views.secRules.ipDialog.addEntry') }}
              </el-button>
              <div class="entries-toolbar-right">
                <el-button v-if="!ipListDialogReadOnly" size="small" type="primary" plain :disabled="ipListDetailFailed || savingIpList" @click="triggerImportEntries">{{ t('common.app.views.secRules.ipDialog.importBtn') }}</el-button>
                <el-button size="small" type="primary" plain @click="exportIpListEntries">{{ t('common.app.views.secRules.ipDialog.exportBtn') }}</el-button>
              </div>
            </div>
            <input ref="importEntriesInput" type="file" accept=".txt,.csv" class="entries-import-input" @change="onImportEntriesFileChange" />
            <FormNote :text="t('common.app.views.secRules.ipDialog.entriesTip', { max: IP_LIST_MAX_ENTRIES })" />
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <template v-if="ipListDialogReadOnly">
          <el-button size="default" :disabled="savingIpList" @click="ipListDialogVisible = false">{{ t('common.app.views.secRules.common.close') }}</el-button>
        </template>
        <template v-else>
          <el-button size="default" :disabled="savingIpList" @click="ipListDialogVisible = false">{{ t('common.app.views.secRules.common.cancel') }}</el-button>
          <el-tooltip :show-after="200" v-if="ipListDetailFailed" :content="t('common.app.views.secRules.ipDialog.saveDisabledTip')" placement="top">
            <span>
              <el-button size="default" type="primary" disabled>{{ t('common.app.views.secRules.common.save') }}</el-button>
            </span>
          </el-tooltip>

          <el-button size="default" v-else type="primary" :loading="savingIpList" :disabled="!canSaveIpList(loadingIpListDetail, ipListDetailFailed)" @click="saveIpList">{{ t('common.app.views.secRules.common.save') }}</el-button>
        </template>
      </template>
    </el-dialog>

<!-- 导入重复条目弹窗（点导入即判定，不写表不执行导入）：标准弹框头 + 表格 + 说明条 -->
<el-dialog v-model="importDuplicateVisible" width="min(960px, 94vw)" append-to-body :close-on-click-modal="false" class="dlg-form">
  <template #header>
    <DialogHeader :icon="List" :title="t('common.app.views.secRules.importDup.title')" tone="warning" />
  </template>
  <el-table class="ds-table" :data="importDuplicates" size="small" max-height="240">
    <el-table-column class-name="is-num" :label="t('common.app.views.secRules.importDup.colLineNo')" width="70">
      <template #default="{ row }">{{ row.lineNo }}</template>
    </el-table-column>
    <el-table-column :label="t('common.app.views.secRules.importDup.colAddress')" min-width="180">
      <template #default="{ row }"><span class="ip-entry-mono">{{ row.value }}</span></template>
    </el-table-column>
    <el-table-column :label="t('common.app.views.secRules.importDup.colRemark')" min-width="160">
      <template #default="{ row }">{{ row.remark || '—' }}</template>
    </el-table-column>
  </el-table>
  <div class="info-note-bar"><span class="info-note-desc">{{ t('common.app.views.secRules.importDup.summary', { count: importDuplicates.length }) }}{{ pendingInvalidCount ? t('common.app.views.secRules.importDup.invalidSuffix', { count: pendingInvalidCount, lines: pendingInvalidLineNos }) : '' }}。</span></div>
  <template #footer>
    <el-button size="default" type="primary" @click="importDuplicateVisible = false">{{ t('common.app.views.secRules.common.gotIt') }}</el-button>
  </template>
</el-dialog>

    <RuleLibUpdateDialog
      v-model:visible="updateDialogVisible"
      :icon="Lock"
      :title="t('common.app.views.secRules.updateDialogs.crsTitle')"
      :subtitle="t('common.app.views.secRules.updateDialogs.crsSubtitle')"
      tone-class="lib-icon--crs"
      :days="crsInfo.schedule_days"
      :time="crsInfo.schedule_time"
      :schedule-disabled="isReadOnly || isSlaveNode"
      :schedule-unavailable-hint="crsScheduleHint"
      :schedule-saving="savingCRSSchedule"
      :tz="scheduleTz"
      :logs="updateLog"
      v-model:auto-refresh="crsAutoRefresh"
      log-key="crs_update"
      :running="crsUpdateRunning"
      :update-disabled="isReadOnly || isSlaveNode"
      :updating="startingUpdate"
      @opened="onUpdateDialogOpened"
      @closed="onUpdateDialogClosed"
      @save-schedule="saveCRSSchedule"
      @log-container="updateLogRef = $event"
      @update="confirmUpdate"
    />

    <RuleLibUpdateDialog
      v-model:visible="ip2regionUpdateDialogVisible"
      :icon="Location"
      :title="t('common.app.views.secRules.updateDialogs.ipTitle')"
      :subtitle="t('common.app.views.secRules.updateDialogs.ipSubtitle')"
      tone-class="lib-icon--ip"
      :sources-title="t('common.app.views.secRules.updateDialogs.dataSource')"
      :rows="ip2regionSourceRows"
      :days="ip2regionInfo.schedule_days"
      :time="ip2regionInfo.schedule_time"
      :schedule-disabled="isReadOnly || isSlaveNode"
      :schedule-unavailable-hint="ip2regionScheduleHint"
      :schedule-saving="savingIP2RegionSchedule"
      :tz="scheduleTz"
      :logs="ip2regionUpdateLog"
      v-model:auto-refresh="ip2regionAutoRefresh"
      log-key="ip2region_update"
      :running="ip2regionUpdateRunning"
      :update-disabled="isReadOnly || isSlaveNode"
      :updating="startingIP2RegionUpdate"
      @opened="onIP2RegionUpdateDialogOpened"
      @closed="onIP2RegionUpdateDialogClosed"
      @save-schedule="saveIP2RegionSchedule"
      @toggle-auto-update="toggleIP2RegionSourceAutoUpdate"
      @log-container="ip2regionUpdateLogRef = $event"
      @update="confirmIP2RegionUpdate"
    >
      <template v-if="ip2regionInfo.v6_enabled && ip2regionInfo.v6_message" #extra>
        <div class="dialog-panel ip2region-sources"><span class="info-note-bar"><span class="info-note-desc">{{ ip2regionInfo.v6_message }}</span></span></div>
      </template>
    </RuleLibUpdateDialog>

    <RuleLibUpdateDialog
      v-model:visible="threatUpdateDialogVisible"
      :icon="Aim"
      :title="t('common.app.views.secRules.updateDialogs.threatTitle')"
      :subtitle="t('common.app.views.secRules.updateDialogs.threatSubtitle')"
      tone-class="lib-icon--threat"
      :sources-title="t('common.app.views.secRules.updateDialogs.threatSourceSection')"
      :rows="threatSourceRows"
      :days="threatSchedule.days"
      :time="threatSchedule.time"
      :schedule-disabled="isReadOnly || isSlaveNode"
      :schedule-unavailable-hint="threatScheduleHint"
      :schedule-saving="savingThreatSchedule"
      :tz="scheduleTz"
      :logs="threatUpdateLog"
      :logs-error="threatLogsError"
      v-model:auto-refresh="threatAutoRefresh"
      log-key="threat_update"
      :running="threatUpdateRunning"
      :update-disabled="isReadOnly || isSlaveNode"
      :updating="startingThreatUpdate"
      @opened="onThreatUpdateDialogOpened"
      @closed="onThreatUpdateDialogClosed"
      @save-schedule="saveThreatSchedule"
      @toggle-auto-update="(row, value) => toggleThreatFlag(row.source as ThreatSource, value)"
      @log-container="threatUpdateLogRef = $event"
      @update="confirmThreatUpdate"
    />

    <RuleLibUpdateDialog
      v-model:visible="crawlerUpdateDialogVisible"
      :icon="Link"
      :title="t('common.app.views.secRules.updateDialogs.crawlerTitle')"
      :subtitle="t('common.app.views.secRules.updateDialogs.crawlerSubtitle')"
      tone-class="lib-icon--crawler"
      :sources-title="t('common.app.views.secRules.updateDialogs.crawlerSourceSection')"
      :rows="crawlerSourceRows"
      :days="crawlerSchedule.days"
      :time="crawlerSchedule.time"
      :schedule-disabled="isReadOnly || isSlaveNode"
      :schedule-unavailable-hint="crawlerScheduleHint"
      :schedule-saving="savingCrawlerSchedule"
      :tz="scheduleTz"
      :logs="crawlerUpdateLog"
      :logs-error="crawlerLogsError"
      v-model:auto-refresh="crawlerAutoRefresh"
      log-key="crawlerbot_update"
      :running="crawlerUpdateRunning"
      :update-disabled="isReadOnly || isSlaveNode"
      :updating="startingCrawlerUpdate"
      @opened="onCrawlerUpdateDialogOpened"
      @closed="onCrawlerUpdateDialogClosed"
      @save-schedule="saveCrawlerSchedule"
      @toggle-auto-update="(row, value) => toggleCrawlerFlag(row.source as CrawlerSource, value)"
      @log-container="crawlerUpdateLogRef = $event"
      @update="confirmCrawlerUpdate"
    />

  </div>
  <!-- 失效引用清单弹框：按来源分组（防护策略 / 场景 / 地域），每行引用方 + 条目 + 后果说明。 -->
  <el-dialog v-model="staleVisible" width="min(640px, 94vw)" class="dlg-form stale-dialog" append-to-body data-testid="stale-reconcile-dialog">
    <DialogHeader :icon="WarningFilled" :title="t('common.app.views.secRules.stale.title')" />
    <div v-if="staleTotal === 0" class="stale-empty">{{ t('common.app.views.secRules.stale.empty') }}</div>
    <template v-for="group in staleGroups" :key="group.key">
      <div v-if="group.rows.length > 0" class="stale-group">
        <div class="stale-group-title">{{ group.title }}</div>
        <div class="stale-group-effect">{{ group.effect }}</div>
        <div v-for="row in group.rows" :key="group.key + row.name" class="stale-row">
          <span class="stale-row-name">{{ row.name }}</span>
          <span class="stale-row-entries">{{ row.entries.join('、') }}</span>
        </div>
      </div>
    </template>
    <template #footer>
      <el-button size="default" @click="staleVisible = false">{{ t('common.app.views.secRules.common.close') }}</el-button>
      <el-button v-if="staleTotal > 0" size="default" type="primary" @click="authStore.setCurrentPage('security-policies')">{{ t('common.app.views.secRules.stale.goPolicies') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import TablePager from '@/components/common/TablePager.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import { ref, onMounted, onUnmounted, computed, watch, h } from 'vue'
import { ipListCategoryLabel } from '@/utils/ipListCategoryLabel'
import { scenarioLabel } from '@/utils/scenarioBinding.ts'
import { crsRuleMsgDisplay } from '@/utils/crsRuleMsg'
import FormNote from '@/components/common/FormNote.vue'
import { crsCategoryLabel } from '@/utils/crsCategories'
import { useI18n } from 'vue-i18n'
import { Aim, Filter, List, Location, Lock, Search, Notebook, Plus, WarningFilled, Link, InfoFilled } from '@element-plus/icons-vue'
import { formatDate } from '@/utils/date'
import { autobanEntryExpired, autobanEntryRemaining } from '@/utils/autobanEntry'
import { IP_LIST_CATEGORIES, invalidateSharedEntriesCache } from '@/utils/securityStages'

// 名单分类显示映射:后端/存储为 zh 分类码(有限集合),en 用户经词条显示;
// 未登记值(自定义名)回落原文。筛选/表单 value 保持 zh 原样不传译值。
// ipListCategoryLabel 迁移至 utils/ipListCategoryLabel.ts 单源
import { crsRuleCountLabel, libraryHealthTag, librarySourceHealthTag, libraryStatusLabel, restoreLibRow, summarizeLibrarySources, type LibraryHealthTag } from '@/utils/securityLibraries'
import { updaterName } from '@/utils/updaterName'
import { hasOwn } from '@/utils/hasOwn'
import { SECURITY_DESCRIPTION_MAX_RUNES, SECURITY_NAME_MAX_RUNES } from '@/utils/securityLimits'
import { DEEP_LINK_PARAMS, pageUrl } from '@/utils/deepLink'
import SyntaxHighlight from '@/components/SyntaxHighlight.vue'
import RuleLibUpdateDialog from '@/components/RuleLibUpdateDialog.vue'
import type { RuleLibSourceRow } from '@/types/ruleLibrary'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import { ElMessageBox } from 'element-plus'
import { request, mfaAwareSuccess } from '@/utils/api'
import { formatBytes } from '@/utils/formatBytes'
import { formatInt } from '@/utils/formatInt'
import { showSaveResult } from '@/utils/saveResult'
import { cidrContains, isValidCidr } from '@/utils/ipAddress'
import { IP_LIST_MAX_ENTRIES, canSaveIpList, mergeConcurrentBanEntries, needsEmptyListConfirm } from '@/utils/ipListSaveGuard'
import { CUSTOM_RULE_MAX_CONDITIONS, CUSTOM_RULE_MAX_PATTERN_BYTES, canAddCondition, headerNameSaveAllowed, patternByteLength, patternOverLimit } from '@/utils/customRuleLimits'
import {formatIpListEntryLine, parseIpListEntryLine} from '@/utils/ipListCsv'
import { computeImportOutcome, IP_LIST_IMPORT_MAX_BYTES } from '@/utils/ipListImport'
import { compileJSRegex } from '@/utils/regexPreview'
import { popperViewportSafe } from '@/utils/popper'
import { refDeleteDisclosure, type SecurityRefPolicy } from '@/utils/securityRefs'
import { defaultPresetLabel, defaultPresetRowLabel } from '@/utils/defaultPresets'
import { librarySourceLabel } from '@/utils/librarySources'
import { activateOnce } from '@/utils/keyboardActivate'
import {
  CUSTOM_RULE_REF_OPERATORS,
  HTTP_METHOD_OPTIONS,
  applyConditionTargetChange,
  canCustomRuleRefHostOnly,
  conditionMethods,
  inlineIpText,
  isCustomRuleRefLeftTargetAllowed,
  isSetConditionTarget,
  parseInlineIps,
  patternFromMethods,
  summarizeSetValue,
  validateCustomRuleRefCondition,
  validateSetCondition,
} from '@/utils/customRuleSetConditions'
import { saveBlob } from '@/utils/download'
import { useAuthStore } from '@/stores/auth'
import { scenarioNameLabel } from '@/views/security/scenarios/scenarioVocabulary'

import { useClampedPagination } from '@/composables/useClampedPagination'
import { useLibUpdateDialog } from '@/composables/useLibUpdateDialog'
import { issueCrsIndexSession, useCrsRuleIndex } from '@/composables/useCrsRuleIndex'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import type { APIResponse, UserListItem } from '@/types'
import PageHeader from '@/components/common/PageHeader.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import SecurityRuleSets, { type SecurityLibraryRow } from '@/views/SecurityRuleSets.vue'
import { ip2regionSourceTone, libraryTone, logicTone, boolTone, customActionTone, type Tone } from '@/utils/statusTone'
import { toast } from '@/utils/feedback'

const { t, tm, locale } = useI18n()
const isEn = computed(() => locale.value.startsWith('en'))
// —— 威胁情报库（v2.3.x 第二张规则来源卡）——
interface ThreatSource {
  id: number; name: string; display_name: string; name_key?: string; url: string; format: string
  update_enabled: boolean
  entry_count: number; version: string; update_status: string; message: string
  last_checked: string; next_update: string; list_id: number
}
const threatSources = ref<ThreatSource[]>([])
const threatAutoUpdate = ref(true)
const threatSchedule = ref({ days: [1, 2, 3, 4, 5, 6, 7] as number[], time: '04:00' })

const fetchThreatLib = async () => {
  const seq = ++threatLibInfoSeq
  try {
    // 回刷由 60s 定时与操作后补拉触发：失败态已由健康标签/排程提示承载，
    // 不再每次失败都弹全局 toast（后端抖动期每分钟四条）。
    const res = await request.get<APIResponse<{ sources: ThreatSource[]; total_entries: number; auto_update?: boolean; schedule_days?: number[]; schedule_time?: string }>>('/security/threat-lib', { silent: true })
    if (seq !== threatLibInfoSeq) return
    if (res.data) {
      threatSources.value = res.data.sources
      threatAutoUpdate.value = res.data.auto_update !== false
      if (res.data.schedule_days?.length) threatSchedule.value = { days: res.data.schedule_days, time: res.data.schedule_time || '04:00' }
    }
    threatLibError.value = false
    threatLibLoaded.value = true
  } catch {
    if (seq !== threatLibInfoSeq) return
    // 只读拉取失败：不打断页面，但健康标签必须显性为「加载失败」
    threatLibError.value = true
    threatLibLoaded.value = true
  }
}

type SourceFlagLibrary = 'threat' | 'crawler'
const sourceFlagSaving = ref(new Set<string>())
const sourceFlagRequestSeq = new Map<string, number>()
const sourceFlagKey = (library: SourceFlagLibrary, id: number): string => `${library}:${id}`
const sourceFlagPending = (library: SourceFlagLibrary, id: number): boolean => sourceFlagSaving.value.has(sourceFlagKey(library, id))

// 同一来源只允许一个在途写；序号保证过期失败不会回滚后续选择。
// 回拉也留在占位期内，避免旧详情响应覆盖下一次乐观置值。
const toggleSourceFlag = async (
  library: SourceFlagLibrary,
  row: ThreatSource,
  val: boolean,
  refresh: () => Promise<void>,
): Promise<void> => {
  if (writeBlocked()) return
  const key = sourceFlagKey(library, row.id)
  if (sourceFlagSaving.value.has(key)) return
  if (!val) {
    try {
      await ElMessageBox.confirm(t('common.app.views.secRules.lib.autoUpdateOffConfirmSource', { name: librarySourceLabel(row, t) }), t('common.app.views.secRules.lib.autoUpdateOffTitle'), {
        type: 'warning', confirmButtonText: t('common.app.views.secRules.lib.confirmOff'), cancelButtonText: t('common.app.views.secRules.common.cancel'),
      })
    } catch { row.update_enabled = !val; return }
  }
  const requestSeq = (sourceFlagRequestSeq.get(key) ?? 0) + 1
  sourceFlagRequestSeq.set(key, requestSeq)
  sourceFlagSaving.value.add(key)
  try {
    try {
      await request.put(`/security/${library}-lib/${row.id}/flags`, { update_enabled: val })
      mfaAwareSuccess(t('common.app.views.secRules.msgs.updated'))
    } catch {
      if (sourceFlagRequestSeq.get(key) === requestSeq) row.update_enabled = !val
    }
    await refresh()
  } finally {
    if (sourceFlagRequestSeq.get(key) === requestSeq) sourceFlagSaving.value.delete(key)
  }
}

const toggleThreatFlag = async (row: ThreatSource, val: boolean): Promise<void> => {
  await toggleSourceFlag('threat', row, val, fetchThreatLib)
}

// —— 爬虫地址库（独立源表/总闸/排程/日志，与威胁情报库完全分离）——
type CrawlerSource = ThreatSource
const crawlerSources = ref<CrawlerSource[]>([])
const crawlerAutoUpdate = ref(true)
const crawlerSchedule = ref({ days: [1, 2, 3, 4, 5, 6, 7] as number[], time: '04:00' })

const fetchCrawlerLib = async () => {
  const seq = ++crawlerLibInfoSeq
  try {
    const res = await request.get<APIResponse<{ sources: CrawlerSource[]; total_entries: number; auto_update?: boolean; schedule_days?: number[]; schedule_time?: string }>>('/security/crawler-lib', { silent: true })
    if (seq !== crawlerLibInfoSeq) return
    if (res.data) {
      crawlerSources.value = res.data.sources
      crawlerAutoUpdate.value = res.data.auto_update !== false
      if (res.data.schedule_days?.length) crawlerSchedule.value = { days: res.data.schedule_days, time: res.data.schedule_time || '04:00' }
    }
    crawlerLibError.value = false
    crawlerLibLoaded.value = true
  } catch {
    if (seq !== crawlerLibInfoSeq) return
    crawlerLibError.value = true
    crawlerLibLoaded.value = true
  }
}

const toggleCrawlerFlag = async (row: CrawlerSource, val: boolean): Promise<void> => {
  await toggleSourceFlag('crawler', row, val, fetchCrawlerLib)
}

// —— 规则库统一表：社区行由本页维护，Lazy 威胁库由共享组件聚合 ——
type LibRow = SecurityLibraryRow

const libRows = computed<LibRow[]>(() => {
  const rows: LibRow[] = [
    {
      key: 'crs', icon: Lock, iconClass: 'lib-icon--crs', name: t('common.app.views.secRules.lib.crsLibrary'), sub: 'OWASP Core Rule Set',
      // 读取失败时版本/条目显示 —（行保留，不冒充默认值）
      version: crsInfoError.value ? '—' : crsInfo.value.available === false ? t('common.app.views.secRules.lib.notInstalled') : (crsInfo.value.version || '—'),  // 缺失态文案与 IP 库统一「未安装」（2026-09-24 约定）
      // 库容量=GET /security/crs 的 rule_count（服务端全量）；分页 total 只反映
      // 当前搜索条件下的结果集，二者不可共用。
      // rule_count 是 SecRule 指令条数（后端 countSecRules 只数 SecRule 行），
      // 不是文件数——文案必须是「条规则」（单源 crsRuleCountLabel，有行为测试）。
      count: crsInfoError.value ? '—' : crsRuleCountLabel(crsInfo.value.rule_count),
      autoUpdateKnown: !crsInfoError.value && crsInfoLoaded.value,
      status: crsInfoError.value ? 'failed' : crsInfo.value.available === false ? 'missing' : crsInfo.value.update_status,
      autoUpdate: crsInfo.value.auto_update,
      lastChecked: formatDate(crsInfo.value.last_checked) || '—',
      nextUpdate: formatDate(crsInfo.value.next_update) || '—',
    },
    {
      key: 'ip2region', icon: Location, iconClass: 'lib-icon--ip', name: t('common.app.views.secRules.lib.ipLibrary'), sub: t('common.app.views.secRules.lib.ipDbSub'),
      version: ip2regionInfoError.value ? '—' : ip2regionInfo.value.available === false ? t('common.app.views.secRules.lib.notInstalled') : ip2regionVersionLabel.value,
      // db_size 是库文件字节数——必须带单位（B/KB/MB）呈现，不得让
      // 用户把字节数读成条目数（条目口径见「数量/大小」列名的「大小」段）。
      count: !ip2regionInfoError.value && ip2regionInfo.value.db_size && ip2regionInfo.value.version && ip2regionInfo.value.version !== 'unknown' ? formatSize(ip2regionInfo.value.db_size) : '—',
      autoUpdateKnown: !ip2regionInfoError.value && ip2regionInfoLoaded.value,
      status: ip2regionInfoError.value ? 'failed' : ip2regionInfo.value.available === false ? 'missing' : ip2regionStatusForTag.value,
      autoUpdate: ip2regionInfo.value.auto_update,
      lastChecked: formatDate(ip2regionInfo.value.last_checked) || '—',
      nextUpdate: formatDate(ip2regionInfo.value.next_update) || '—',
    },
  ]
  // 威胁情报库与爬虫地址库共用「多源聚合成一行」单源
  // 与安全总览同一实现（utils/securityLibraries），空源/无版本为 never（未更新），
  // 不再折叠为 idle「已最新」。
  // 零源也出占位行（状态「未配置」）：卡头健康标签已显示未配置，缺行会让用户
  // 找不到该库的更新详情/排程入口（行消失=入口消失）。首次响应未落地前不出行。
  const summarize = (srcs: ThreatSource[]) => summarizeLibrarySources(srcs, formatDate)
  if (threatLibError.value || threatLibLoaded.value) {
    const configured = threatSources.value.length > 0
    const summary = threatLibError.value
      ? { totalEntries: 0, latestVersion: '', status: 'failed', lastChecked: '—', nextUpdate: '—' }
      : summarize(threatSources.value)
    rows.push({
      key: 'threat', icon: Aim, iconClass: 'lib-icon--threat',
      name: t('common.app.views.secRules.lib.threatLibrary'),
      sub: t('common.app.views.secRules.lib.threatSub'),
      version: configured ? (summary.latestVersion || t('common.app.views.secRules.lib.notUpdated')) : '—',
      count: configured && summary.totalEntries > 0 ? formatInt(summary.totalEntries) + t('common.app.views.secRules.lib.entriesUnit') : '—',
      status: threatLibError.value ? 'failed' : configured ? summary.status : 'not-configured',
      autoUpdate: threatAutoUpdate.value,
      autoUpdateKnown: threatLibLoaded.value && !threatLibError.value,
      lastChecked: configured ? summary.lastChecked : '—',
      nextUpdate: configured ? summary.nextUpdate : '—',
    })
  }
  if (crawlerLibError.value || crawlerLibLoaded.value) {
    const configured = crawlerSources.value.length > 0
    const summary = crawlerLibError.value
      ? { totalEntries: 0, latestVersion: '', status: 'failed', lastChecked: '—', nextUpdate: '—' }
      : summarize(crawlerSources.value)
    rows.push({
      key: 'crawler', icon: Link, iconClass: 'lib-icon--crawler',
      name: t('common.app.views.secRules.lib.crawlerLibrary'),
      sub: t('common.app.views.secRules.lib.crawlerSub'),
      version: configured ? (summary.latestVersion || t('common.app.views.secRules.lib.notUpdated')) : '—',
      count: configured && summary.totalEntries > 0 ? formatInt(summary.totalEntries) + t('common.app.views.secRules.lib.entriesUnit') : '—',
      status: crawlerLibError.value ? 'failed' : configured ? summary.status : 'not-configured',
      autoUpdate: crawlerAutoUpdate.value,
      autoUpdateKnown: crawlerLibLoaded.value && !crawlerLibError.value,
      lastChecked: configured ? summary.lastChecked : '—',
      nextUpdate: configured ? summary.nextUpdate : '—',
    })
  }
  return rows
})

// IP 库 v4 源开关=全局自动更新开关的别位入口：必须传完整 LibRow（含
// autoUpdate）——合成半行 `{key,name}` 在失败回滚时会把 undefined 写进展示态。
const ipLibraryLibRow = computed<LibRow>(() => libRows.value.find(r => r.key === 'ip2region')!)

const lazyHealthTag = ref<LibraryHealthTag | null>(null)
// 卡头库健康标签组（2026-09-24 约定）：逐库彩色标签，异常 danger/
// 正常 success；缺库（后端渲染层已停用全部安全规则，见
// SecurityLibrariesAvailable）时模板追加红色警示后缀。
const libHealthTags = computed(() => [
  // 健康标签单源（utils/securityLibraries）——IP 库未安装时
  // 显示「未安装」警示，不再与版本列「未安装」/状态列「已最新」互相矛盾。
  libraryHealthTag(t('common.app.views.secRules.lib.crsLibrary'), {
    // 首次响应未落地不得冒充「正常」——loaded 三态
    loaded: crsInfoLoaded.value,
    loadError: crsInfoError.value,
    available: crsInfo.value.available,
    status: crsInfoError.value ? 'failed' : crsInfo.value.update_status,
  }),
  libraryHealthTag(t('common.app.views.secRules.lib.ipLibrary'), {
    loaded: ip2regionInfoLoaded.value,
    loadError: ip2regionInfoError.value,
    available: ip2regionInfo.value.available,
    status: ip2regionInfoError.value ? 'failed' : ip2regionStatusForTag.value,
  }),
  librarySourceHealthTag(t('common.app.views.secRules.lib.threatLibrary'), threatSources.value, threatLibError.value, threatLibLoaded.value),
  librarySourceHealthTag(t('common.app.views.secRules.lib.crawlerLibrary'), crawlerSources.value, crawlerLibError.value, crawlerLibLoaded.value),
  // Lazy 威胁库：标签由 SecurityRuleSets 按同一标签函数算好后上报（数据只在该组件读取）。
  ...(lazyHealthTag.value ? [lazyHealthTag.value] : []),
])
const libSummaryWarn = computed(() => crsInfo.value.available === false || ip2regionInfo.value.available === false)

// 自动更新开关：按行分发到四个库的既有端点。统一乐观置值 + 在途标记
// （此前威胁/爬虫要等响应才置值，点击后开关纹丝不动，用户会重复点击）。
const autoUpdateSaving = ref(new Set<string>())
const libAutoUpdateSavingKey = (row: LibRow): string => row.key
const libAutoUpdateDisabled = (row: LibRow): boolean => isReadOnly.value || isSlaveNode.value || autoUpdateSaving.value.has(libAutoUpdateSavingKey(row))
const applyLibAutoUpdate = async (key: string, val: boolean): Promise<void> => {
  if (key === 'crs') await request.put('/security/crs/auto-update', { auto_update: val })
  else if (key === 'ip2region') await request.put('/security/ip2region/auto-update', { auto_update: val })
  else if (key === 'threat') await request.put('/security/threat-lib/auto-update', { auto_update: val })
  else if (key === 'crawler') await request.put('/security/crawler-lib/auto-update', { auto_update: val })
}
const toggleLibAutoUpdate = async (row: LibRow, val: boolean): Promise<void> => {
  if (writeBlocked()) return
  if (libAutoUpdateDisabled(row)) return
  const savingKey = libAutoUpdateSavingKey(row)
  if (autoUpdateSaving.value.has(savingKey)) return
  if (!val) {
    const message = t('common.app.views.secRules.lib.autoUpdateOffConfirmIp', { name: row.name })
    try {
      await ElMessageBox.confirm(message, t('common.app.views.secRules.lib.autoUpdateOffTitle'), {
        type: 'warning', confirmButtonText: t('common.app.views.secRules.lib.confirmOff'), cancelButtonText: t('common.app.views.secRules.common.cancel'),
      })
    } catch { return }
  }
  autoUpdateSaving.value.add(savingKey)
  const previous = row.autoUpdate
  setLibAutoUpdateShown(row.key, val)
  try {
    await applyLibAutoUpdate(savingKey, val)
    mfaAwareSuccess(t('common.app.views.secRules.msgs.updated'))
  } catch {
    // 失败回滚显示值（完整行取原值；半行/缺列回落 false，不得写 undefined）
    const restored = restoreLibRow(row, previous)
    setLibAutoUpdateShown(restored.key, restored.autoUpdate)
  } finally {
    autoUpdateSaving.value.delete(savingKey)
  }
}
const setLibAutoUpdateShown = (key: string, val: boolean): void => {
  if (key === 'crs') crsInfo.value.auto_update = val
  else if (key === 'ip2region') ip2regionInfo.value.auto_update = val
  else if (key === 'threat') threatAutoUpdate.value = val
  else if (key === 'crawler') crawlerAutoUpdate.value = val
}

// 更新/日志按钮：打开对应库的更新弹框（autoStart=false 时仅查看日志）。
const openLibDialog = (row: LibRow) => {
  if (row.key === 'crs') {
    manualUpdate()
  } else if (row.key === 'ip2region') {
    manualIP2RegionUpdate()
  } else if (row.key === 'threat') {
    threatDialog.open()
  } else if (row.key === 'crawler') {
    crawlerDialog.open()
  }
}

const openManagedWafExclusions = (): void => {
  window.open(pageUrl('security-policies', { [DEEP_LINK_PARAMS.policyWafExclusions]: 1 }), '_blank', 'noopener')
}
const openManagedIpFeed = (): void => {
  window.open(pageUrl('security-policies', { [DEEP_LINK_PARAMS.policyIpFeed]: 1 }), '_blank', 'noopener')
}

// 威胁库更新弹框（useLibUpdateDialog 统一范式，；状态/日志拉取失败静默，与原实现一致）——
const threatUpdateLogRef = ref<HTMLDivElement | null>(null)
const threatDialog = useLibUpdateDialog<ThreatUpdateInfo>({
  apiPrefix: '/security/threat-lib',
  logContainer: threatUpdateLogRef,
  isRunning: (info) => info?.running === true,
  isFinished: (info) => info.running !== true,
  isSuccess: (info) => info.outcome === 'success',
  onSuccess: fetchThreatLib,
  onOpen: () => { ensureScheduleTz() },
})
const {
  visible: threatUpdateDialogVisible,
  logs: threatUpdateLog,
  logsError: threatLogsError,
  autoRefresh: threatAutoRefresh,
  updating: threatUpdateRunning,
  starting: startingThreatUpdate,
  onOpened: onThreatUpdateDialogOpened,
  onClosed: onThreatUpdateDialogClosed,
  confirmUpdate: confirmThreatUpdate,
} = threatDialog

// —— 爬虫地址库独立更新弹框（同一 composable，独立状态/日志/轮询会话）——
const crawlerUpdateLogRef = ref<HTMLDivElement | null>(null)
const crawlerDialog = useLibUpdateDialog<ThreatUpdateInfo>({
  apiPrefix: '/security/crawler-lib',
  logContainer: crawlerUpdateLogRef,
  isRunning: (info) => info?.running === true,
  isFinished: (info) => info.running !== true,
  isSuccess: (info) => info.outcome === 'success',
  onSuccess: fetchCrawlerLib,
  onOpen: () => { ensureScheduleTz() },
})
const {
  visible: crawlerUpdateDialogVisible,
  logs: crawlerUpdateLog,
  logsError: crawlerLogsError,
  autoRefresh: crawlerAutoRefresh,
  updating: crawlerUpdateRunning,
  starting: startingCrawlerUpdate,
  onOpened: onCrawlerUpdateDialogOpened,
  onClosed: onCrawlerUpdateDialogClosed,
  confirmUpdate: confirmCrawlerUpdate,
} = crawlerDialog

// 威胁情报库 / 爬虫地址库来源行（共享弹框的行形状）：关闭自动更新的来源状态固定显示
// 「已关闭」，开关位在保存途中不可再点；原始来源对象随行携带，供开关回调取回。
const threatSourceRowsOf = (sources: ThreatSource[], library: SourceFlagLibrary): RuleLibSourceRow[] => sources.map((row) => {
  const pending = sourceFlagPending(library, row.id)
  return {
    key: String(row.id),
    name: librarySourceLabel(row, t),
    sub: row.url,
    count: row.entry_count ? formatInt(row.entry_count) : '',
    version: row.version,
    ...sourceRowStatus(row.update_enabled, row.update_status, libraryTone, libraryStatusLabel),
    autoUpdate: row.update_enabled,
    autoUpdateDisabled: isReadOnly.value || isSlaveNode.value || pending,
    autoUpdateLoading: pending,
    source: row,
  }
})
const threatSourceRows = computed<RuleLibSourceRow[]>(() => threatSourceRowsOf(threatSources.value, 'threat'))
const crawlerSourceRows = computed<RuleLibSourceRow[]>(() => threatSourceRowsOf(crawlerSources.value, 'crawler'))
interface CrsRuleLookupEntry { id: string; msg: string; file: string; raw: string }
interface CRSRuleFile { filename: string; category: string; size: number; updated_at: string }
interface CustomRuleCondition { target: string; operator: string; pattern: string; ref_target?: string; ref_header_name?: string; ref_host_only?: boolean; header_name?: string; ip_list_ids?: number[]; negate?: boolean }
// 规则列表条件摘要（2026-11-30 约定）：列里只放「目标 + 匹配方式」（如“User-Agent 正则匹配”
// “请求头 Content-Encoding 包含”），具体匹配内容进 tooltip；多条件只显示第一条 + 条数。
// 词条与规则编辑器的目标/操作符下拉同源；未知 token（历史/带外写入）原样显示。
const CONDITION_TARGET_LABEL_KEYS: Readonly<Record<string, string>> = {
  uri: 'common.app.views.secRules.ruleDialog.targetUri',
  args: 'common.app.views.secRules.ruleDialog.targetArgs',
  headers: 'common.app.views.secRules.ruleDialog.targetHeaders',
  body: 'common.app.views.secRules.ruleDialog.targetBody',
  method: 'common.app.views.secRules.ruleDialog.targetMethod',
  client_ip: 'common.app.views.secRules.ruleDialog.targetClientIp',
}
const CONDITION_OPERATOR_LABEL_KEYS: Readonly<Record<string, string>> = {
  contains: 'common.app.views.secRules.ruleDialog.opContains',
  regex: 'common.app.views.secRules.ruleDialog.opRegex',
  equals: 'common.app.views.secRules.ruleDialog.opEquals',
  starts_with: 'common.app.views.secRules.ruleDialog.opStartsWith',
  in: 'common.app.views.secRules.ruleDialog.opIn',
  not_in: 'common.app.views.secRules.ruleDialog.opNotIn',
}
const conditionTargetText = (cond: CustomRuleCondition): string => {
  const targetKey = hasOwn(CONDITION_TARGET_LABEL_KEYS, cond.target) ? CONDITION_TARGET_LABEL_KEYS[cond.target] : undefined
  return cond.target === 'user_agent' ? 'User-Agent' : targetKey ? t(targetKey) : cond.target
}
const NEGATED_OPERATOR_LABEL_KEYS: Readonly<Record<string, string>> = {
  contains: 'common.app.views.secRules.ruleDialog.opNotContains',
  equals: 'common.app.views.secRules.ruleDialog.opNotEquals',
  starts_with: 'common.app.views.secRules.ruleDialog.opNotStartsWith',
  regex: 'common.app.views.secRules.ruleDialog.opNotRegex',
}
const conditionOperatorText = (cond: CustomRuleCondition): string => {
  // 集合目标自带「属于 / 不属于」；其它目标取反直接显示否定运算符词（如「不包含」），不拼「（不匹配）」后缀
  if (cond.operator === 'in') {
    return t(cond.negate ? 'common.app.views.secRules.ruleDialog.opNotIn' : 'common.app.views.secRules.ruleDialog.opIn')
  }
  if (cond.operator === 'not_in') {
    return t(cond.negate ? 'common.app.views.secRules.ruleDialog.opIn' : 'common.app.views.secRules.ruleDialog.opNotIn')
  }
  const operatorKey = hasOwn(CONDITION_OPERATOR_LABEL_KEYS, cond.operator) ? CONDITION_OPERATOR_LABEL_KEYS[cond.operator] : undefined
  const label = operatorKey ? t(operatorKey) : cond.operator
  if (!cond.negate) return label
  const negKey = hasOwn(NEGATED_OPERATOR_LABEL_KEYS, cond.operator) ? NEGATED_OPERATOR_LABEL_KEYS[cond.operator] : undefined
  return negKey ? t(negKey) : `${label}${t('common.app.views.secRules.ruleDialog.negateMark')}`
}
// 判定动作下拉的 UI 选中编码：普通项为 operator，否定项为 `not:<operator>`；集合项直接为 in / not_in。
const operatorChoiceValue = (cond: CustomRuleCondition): string => {
  if (cond.operator === 'in' || cond.operator === 'not_in') return cond.operator
  return cond.negate ? `not:${cond.operator}` : cond.operator
}
const setConditionOperatorChoice = (cond: CustomRuleCondition, val: unknown): void => {
  const s = String(val ?? '')
  if (s.startsWith('not:')) {
    cond.operator = s.slice(4)
    cond.negate = true
  } else {
    cond.operator = s
    cond.negate = false
  }
}
const conditionSummary = (cond: CustomRuleCondition): string => {
  const scope = cond.target === 'headers' && cond.header_name ? ` ${cond.header_name}` : ''
  const value = isSetConditionTarget(cond.target)
    ? ` ${summarizeSetValue(cond, { lists: (n) => t('common.app.views.secRules.ruleDialog.refListsCount', { n }), ips: (n) => t('common.app.views.secRules.ruleDialog.inlineIpCount', { n }) })}`
    : ''
  return `${conditionTargetText(cond)}${scope} ${conditionOperatorText(cond)}${value}`
}
// 列表 chip 的两段式摘要（2026-12-01 约定）：目标与操作分开呈现；请求头条件不带
// 具体头名——头名与匹配内容在悬停气泡里（conditionSummary 整句）。
const conditionChipParts = (cond: CustomRuleCondition): { target: string; operator: string } => ({
  target: conditionTargetText(cond),
  operator: conditionOperatorText(cond),
})
// 引用面与 IP 名单行同形：ref_count 含禁用策略的展示面引用；ref_count_enabled 与删除
// 409 门同口径（只计启用策略）——禁用策略的引用只作展示，不阻止删除。
interface CustomRule { id: number; name: string; description: string; conditions: CustomRuleCondition[]; condition_logic: 'and' | 'or'; action: string; score: number; enabled: boolean; ref_count: number; ref_count_enabled: number; ref_policies: SecurityRefPolicy[]; updated_at: string; updated_by: number; scenario_key?: string }
// 自动封禁名单条目携带加入时间/到期时间（UTC 墙钟串，formatDate 消费）
interface IPListEntry { value: string; remark: string; created_at?: string; expires_at?: string }
interface IPListRow { id: number; name: string; name_key?: string; description: string; category: string; entries: IPListEntry[]; entry_count: number; ref_count: number; ref_count_enabled?: number; ref_policies: SecurityRefPolicy[]; trusted_proxy_referenced?: boolean; trusted_proxy_scope?: string; created_by: number; created_at: string; updated_by: number; updated_at: string; system: boolean; /** 场景归属（场景拥有的名单非空）：显示「场景」标签、按类型筛选。 */ scenario_key?: string; preset_autoban?: boolean; ref_custom_rules?: { id: number; name: string; enabled: boolean }[] }
interface CRSUpdateInfo { readonly status: string; readonly trigger: string; readonly started_at: string; readonly finished_at: string; readonly message: string; readonly version: string }
interface IP2RegionUpdateInfo { readonly status: string; readonly trigger: string; readonly started_at: string; readonly finished_at: string; readonly message: string; readonly version: string }
interface ThreatUpdateInfo { running: boolean; trigger: string; started_at: string; finished_at: string; outcome: string }

const authStore = useAuthStore()
const isSlaveNode = computed(() => authStore.isSlaveNode)
const isReadOnly = computed(() => authStore.readOnlyReason !== null)
// 写函数函数级只读门单源：按钮 disabled 只挡交互层，键盘/程序化调用仍可达。
const writeBlocked = (): boolean => isReadOnly.value || isSlaveNode.value

const users = ref<UserListItem[]>([])
// 更新者显示名走 utils/updaterName 单源
const getUpdaterName = (userId?: number) => updaterName(users.value, userId)

const crsInfo = ref({ version: '', auto_update: true, updated_at: '', last_checked: '', next_update: '', update_status: '', message: '', available: true, rule_count: 0, schedule_days: [1, 2, 3, 4, 5, 6, 7] as number[], schedule_time: '04:00' })

const ip2regionInfo = ref({ version: '', db_size: 0, auto_update: true, updated_at: '', last_checked: '', next_update: '', update_status: '', message: '', available: true, schedule_days: [1, 2, 3, 4, 5, 6, 7] as number[], schedule_time: '04:00', v6_enabled: false, v6_version: '', v6_db_size: 0, v6_updated_at: '', v6_update_status: 'idle', v6_message: '' })

// —— IPv6 数据源（单任务双源：v6 源状态/版本/开关，关闭显示「未启用」）——
const savingIP2RegionV6 = ref(false)
// 三张来源表都归一成共享弹框的行形状（RuleLibUpdateDialog）：状态标签、开关位、
// 数量与版本占位由共享弹框统一渲染，各库只负责把真实状态映射进来。
const sourceRowStatus = (enabled: boolean, status: string, tone: (status: string) => Tone, label: (status: string) => string) => ({
  status: enabled ? status : 'closed',
  statusTone: enabled ? tone(status) : 'info',
  statusLabel: enabled ? label(status) : t('common.app.views.secRules.lib.closed'),
})
const ip2regionSourceRows = computed<RuleLibSourceRow[]>(() => [
  {
    key: 'v4',
    name: t('common.app.views.secRules.lib.v4Source'),
    count: ip2regionInfo.value.db_size ? formatSize(ip2regionInfo.value.db_size) : '',
    version: ip2regionSourceVersion(ip2regionInfo.value.version),
    ...sourceRowStatus(ip2regionInfo.value.auto_update, ip2regionInfo.value.update_status, ip2regionSourceTone, ip2regionSourceLabel),
    autoUpdate: ip2regionInfo.value.auto_update,
    autoUpdateDisabled: isReadOnly.value || isSlaveNode.value,
    source: 'v4',
  },
  {
    key: 'v6',
    name: t('common.app.views.secRules.lib.v6Source'),
    sub: ip2regionInfo.value.v6_enabled ? '' : t('common.app.views.secRules.lib.v6DisabledHint'),
    count: ip2regionInfo.value.v6_enabled && ip2regionInfo.value.v6_db_size ? formatSize(ip2regionInfo.value.v6_db_size) : '',
    version: ip2regionInfo.value.v6_enabled ? ip2regionSourceVersion(ip2regionInfo.value.v6_version) : '',
    ...sourceRowStatus(ip2regionInfo.value.v6_enabled, ip2regionInfo.value.v6_update_status, ip2regionSourceTone, ip2regionSourceLabel),
    autoUpdate: ip2regionInfo.value.v6_enabled,
    autoUpdateDisabled: isReadOnly.value || isSlaveNode.value || savingIP2RegionV6.value,
    autoUpdateLoading: savingIP2RegionV6.value,
    autoUpdateAria: t('common.app.views.secRules.lib.v6EnabledSwitchAria'),
    source: 'v6',
  },
])
const toggleIP2RegionSourceAutoUpdate = async (row: RuleLibSourceRow, value: boolean): Promise<void> => {
  if (row.source === 'v4') await toggleLibAutoUpdate(ipLibraryLibRow.value, value)
  else await toggleIP2RegionV6(value)
}

const ip2regionSourceVersion = (v: string) => {
  if (!v || v === 'unknown') return t('common.app.views.secRules.lib.notInstalled')
  if (v === 'bundled') return t('common.app.views.secRules.lib.bundledVersion')
  return v
}
const ip2regionSourceLabel = (status: string) => {
  switch (status) {
    case 'success': return t('common.app.views.secRules.lib.statusNormal')
    case 'failed': return t('common.app.views.secRules.lib.statusFailed')
    case 'cancelled': return t('common.app.views.secRules.lib.statusCancelled')
    case 'skipped': return t('common.app.views.secRules.lib.statusSkipped')
    default: return t('common.app.views.secRules.lib.statusPending')
  }
}

const toggleIP2RegionV6 = async (val: boolean | string | number) => {
  if (writeBlocked()) return
  if (ip2regionInfo.value.v6_enabled === val) return
  try {
    await ElMessageBox.confirm(t('common.app.views.secRules.lib.v6ToggleConfirm'), t('common.app.views.secRules.lib.v6EnabledSwitchAria'), {
      type: 'warning', confirmButtonText: t('common.app.views.secRules.common.confirm'), cancelButtonText: t('common.app.views.secRules.common.cancel'),
    })
  } catch { return }
  savingIP2RegionV6.value = true
  try {
    // 拦截器已解包：res 即响应信封（message/messageKey 在信封层，res.data 是载荷）——
    // 原读 res.data?.message 恒 undefined，退化 200 被吞成「成功」。
    const res = await request.put<APIResponse<{ message?: string }>>('/security/ip2region/v6-enabled', { enabled: !!val })
    // 退化 200（库开关已落库、Caddy 重载失败）判定走稳定语义键（语言无关）：
    // security.savedButCaddyReloadFailed=已保存但重载失败（需用户知晓「待下次重载生效」），
    // security.updated=已更新。不用 zh 字面量比较。
    if (res.messageKey === 'security.savedButCaddyReloadFailed') {
      toast.warning(res.message || t('common.app.views.secRules.lib.v6ReloadFailed'))
    } else {
      mfaAwareSuccess(t('common.app.views.secRules.lib.v6ToggleResult', { state: val ? t('common.app.views.secRules.lib.stateOn') : t('common.app.views.secRules.lib.stateOff') }))
    }
  } catch { /* request 层已提示；下方刷新回读权威值 */ } finally {
    savingIP2RegionV6.value = false
    fetchIP2RegionInfo()
  }
}
// 读取失败标记：读取失败≠库缺失，更≠正常——标签与表格行都要显性
// 表达「加载失败」，不能用默认值（available:true/空源列表）冒充正常态。
const crsInfoError = ref(false)
const ip2regionInfoError = ref(false)
const threatLibError = ref(false)
const crawlerLibError = ref(false)
// 加载三态——首次响应落地（成功或失败）前健康标签显示「加载中」，
// 初值 available:true/空源列表不得冒充「正常」。
const crsInfoLoaded = ref(false)
const ip2regionInfoLoaded = ref(false)
const threatLibLoaded = ref(false)
const crawlerLibLoaded = ref(false)
// 四库信息回刷的请求序号（按库各自一条）：60s 定时回刷与用户操作后的补拉会
// 并发，响应乱序落地会把新版本/新排程覆盖回旧值。每库只允许最新一代写回。
let crsInfoSeq = 0
let ip2regionInfoSeq = 0
let threatLibInfoSeq = 0
let crawlerLibInfoSeq = 0
// 库信息未落地/读取失败时排程未知：编辑器禁用并显性提示，
// 不得用默认值（周一–周日 04:00）冒充库内排程被保存覆盖。
const SCHEDULE_UNKNOWN_HINT = t('common.app.views.secRules.lib.scheduleUnknownHint')
const crsScheduleHint = computed(() => (!crsInfoLoaded.value || crsInfoError.value) ? SCHEDULE_UNKNOWN_HINT : '')
const ip2regionScheduleHint = computed(() => (!ip2regionInfoLoaded.value || ip2regionInfoError.value) ? SCHEDULE_UNKNOWN_HINT : '')
const threatScheduleHint = computed(() => (!threatLibLoaded.value || threatLibError.value) ? SCHEDULE_UNKNOWN_HINT : '')
const crawlerScheduleHint = computed(() => (!crawlerLibLoaded.value || crawlerLibError.value) ? SCHEDULE_UNKNOWN_HINT : '')
const ip2regionVersionLabel = computed(() => {
  if (ip2regionInfo.value.version === 'bundled') return t('common.app.views.secRules.lib.bundledNotUpdated')
  return (ip2regionInfo.value.version && ip2regionInfo.value.version !== 'unknown') ? ip2regionInfo.value.version : t('common.app.views.secRules.lib.notInstalled')
})// unknown/空版本统一显示「未安装」（灰），结构上与正常态同一 tag 元素。
const ip2regionStatusForTag = computed(() => {
  const v = ip2regionInfo.value.version
  if (!v || v === 'unknown') return 'not-installed'
  return ip2regionInfo.value.update_status
})

const activeTab = ref('rules')
const loadingRules = ref(false)
const rules = ref<CRSRuleFile[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(10)
const searchQuery = ref('')
// 防护规则的类型筛选：分类变化重置第 1 页并走服务端 category 过滤（全库过滤、分页总数同步）；
// 下拉候选取后端下发的全库 categories（不受当前页限制），未返回时以已登记分类词条的稳定码全集兜底。
const crsCategoryFilter = ref('')
const crsCategories = ref<string[]>([])
const crsCategoryOptions = computed(() => {
  void locale.value
  const registered = Object.keys((tm('common.app.crsCategory') as unknown as Record<string, unknown>) || {}).map((k) => `ruleset.${k}`)
  const source = crsCategories.value.length ? crsCategories.value : registered
  return [...new Set(source)].sort((a, b) => crsCategoryLabel(a).localeCompare(crsCategoryLabel(b)))
})
const contentDialogVisible = ref(false)
const loadingContent = ref(false)
const currentFilename = ref('')
const currentContent = ref('')

const customRules = ref<CustomRule[]>([])
// 列表加载失败显性化（原空 catch，失败与「暂无自定义规则」不可区分）
const customRulesError = ref(false)
const customPage = ref(1)
const customPageSize = ref(10)
// 分页夹紧+切片：useClampedPagination 单一范式——删除末页
// 末条后自动回夹，不再空页。
const { pagedItems: customRulesPaged } = useClampedPagination(customRules, customPage, customPageSize)
const loadingCustom = ref(false)
const ruleDialogVisible = ref(false)
const editingRuleId = ref<number | null>(null)
const savingRule = ref(false)
const editingRuleScenarioKey = ref('')
const editingRuleScenarioManaged = computed(() => editingRuleScenarioKey.value !== '')
// 场景托管规则区分（DS-SN-48）：siteRule 物化的防盗链/CSRF 规则 description 落纯站点域名，
// 列表名显示「场景名 · 域名」消除多站全叫「防盗链」的重名；描述列按词条渲染多语言用途说明，不把域名原文或内部键裸露给用户。
const customRuleSiteDomain = (row: CustomRule): string => {
  if (!row.scenario_key) return ''
  const d = (row.description || '').trim()
  return d !== '' && !/\s/.test(d) && !/[\u4e00-\u9fff]/.test(d) ? d : ''
}
const customRuleDisplayName = (row: CustomRule): string => {
  if (!row.scenario_key) return row.name
  const domain = customRuleSiteDomain(row)
  return domain ? `${scenarioLabel(row.scenario_key)} · ${domain}` : scenarioLabel(row.scenario_key)
}
const customRuleDisplayDescription = (row: CustomRule): string => {
  if (!row.scenario_key) return row.description || ''
  const map: Record<string, string> = {
    hotlink: t('common.app.views.secRules.customTab.scenarioDescHotlink'),
    csrf: t('common.app.views.secRules.customTab.scenarioDescCsrf'),
    sensitiveFiles: t('common.app.views.secRules.customTab.scenarioDescSensitive'),
    adminProtect: t('common.app.views.secRules.customTab.scenarioDescDefault'),
  }
  // 描述专注用途说明（精炼短句，域名归属已由名称与策略体现），不重复拼域名造成省略截断。
  return hasOwn(map, row.scenario_key) ? map[row.scenario_key] : t('common.app.views.secRules.customTab.scenarioDescDefault')
}
const ruleForm = ref({ name: '', description: '', conditions: [] as CustomRuleCondition[], condition_logic: 'and' as 'and' | 'or', action: 'block', score: 5, enabled: true })

const CUSTOM_ACTION_LABELS: Record<string, string> = {
  block: t('common.app.views.secRules.ruleDialog.actionBlock'),
  log: t('common.app.views.secRules.ruleDialog.actionLog'),
  pass: t('common.app.views.secRules.ruleDialog.actionPass'),
}
// 自定义规则动作三态视图：block=拦截 / log=仅记录 / pass=放行计分，
// 与编辑器 radio 及后端发射语义（pass 累加异常分、log 不累分）一一对应；
// 未知动作兜底原样展示（info），不与任何已知语义混淆。查表过 hasOwn：
// action 来自库值，命中原型键时裸下标会把 Object.prototype 上的函数当标签渲染。
const customActionView = (action: string): { label: string; tone: Tone } =>
  ({ label: (hasOwn(CUSTOM_ACTION_LABELS, action) ? CUSTOM_ACTION_LABELS[action] : action) || '—', tone: customActionTone(action) })

// —— 可复用 IP 地址列表（第三个标签页）——
// 分类预设：与安全策略「提取为列表」共用同一组选项

// 预置内容的显示名：预置名单/默认策略由服务端按身份下发 name_key（语言无关
// 稳定码，单源 internal/models/default_presets.go），界面按词条渲染；用户自建
// 名单/策略（无键）显示原文。未知键 fail-visible（见 utils/defaultPresets）。
const presetName = (row: { name: string; name_key?: string }): string => defaultPresetRowLabel(row, 'name', t)
const ipLists = ref<IPListRow[]>([])
const loadingIpLists = ref(false)
const ipListSearch = ref('')
const ipListPage = ref(1)
const ipListPageSize = ref(10)
// 类型筛选（裁定 2026-12-28：地址列表越来越多，按类型筛选）：场景 / 系统 / 自建。
type IpListKind = 'scenario' | 'system' | 'custom'
const ipListKindOf = (l: IPListRow): IpListKind => (l.scenario_key ? 'scenario' : l.system ? 'system' : 'custom')
const ipListKindFilter = ref<IpListKind | ''>('')
const ipListKindOptions = computed<{ value: IpListKind; label: string }[]>(() => [
  { value: 'scenario', label: t('common.app.views.secRules.ipTab.scenarioTag') },
  { value: 'system', label: t('common.app.views.secRules.ipTab.builtinTag') },
  { value: 'custom', label: t('common.app.views.secRules.ipTab.customTag') },
])
const ipListsFiltered = computed(() => {
  const query = ipListSearch.value.trim().toLowerCase()
  const kind = ipListKindFilter.value
  if (!query && !kind) return ipLists.value
  return ipLists.value.filter((l) => {
    if (kind && ipListKindOf(l) !== kind) return false
    if (!query) return true
    return l.name.toLowerCase().includes(query) || presetName(l).toLowerCase().includes(query) || (l.category || '').toLowerCase().includes(query)
  })
})
// IP 地址列表同款：删除末页末条后自动回夹——此前仅搜索有
// 复位 watch，删除路径无收敛，越界 slice 返回空数组呈空白表格。
const { pagedItems: ipListsPaged } = useClampedPagination(ipListsFiltered, ipListPage, ipListPageSize)
// 搜索收窄后高页码会落在空页，回到第 1 页
watch([ipListSearch, ipListKindFilter], () => { ipListPage.value = 1 })
const ipListDialogVisible = ref(false)
// 内置名单（威胁情报库 system=1）弹框恒只读（管理员同）——内容只读查看/导出。
// 例外：自动封禁预置名单条目可改（手动封禁/删除条目——删除即解封，
// 2026-10-15 约定：无抑制窗口，IP 重新达标会被再次封禁）。
const editingIpListPreset = ref(false)
const ipListDialogReadOnly = computed(() => isReadOnly.value || (editingIpListSystem.value && !editingIpListPreset.value))
const editingIpListId = ref<number | null>(null)
const savingIpList = ref(false)
// 打开弹框时服务端已有的条目值快照：保存前的最终复核据此区分「任务并发新增」
// 与「用户在弹框里主动删除」——前者必须保留（否则提前解封），后者按用户意图移除。
const ipListOpenSnapshot = ref<string[]>([])
const ipListForm = ref<{ name: string; description: string; category: string; entries: IPListEntry[] }>({ name: '', description: '', category: '', entries: [] })
// 打开的内置名单行（system=1）的预置显示码：名称/描述/分类在弹框里按码渲染。
// 表单内存值仍是库内中文——自动封禁名单保存时原样回传（后端按内置字段校验）。
const editingIpListNameKey = ref('')
const ipListPresetName = computed(() => defaultPresetLabel(editingIpListNameKey.value, 'name', t, ipListForm.value.name))
const ipListPresetDescription = computed(() => defaultPresetLabel(editingIpListNameKey.value, 'desc', t, ipListForm.value.description))
// 用户可见的名单名：内置行用本地化名（确认框不再直出库内中文）。
const ipListDisplayName = computed(() => editingIpListSystem.value ? ipListPresetName.value : ipListForm.value.name.trim())
// 表格行稳定类：内置行/自动封禁行（sweep 英文残留探针按类定位要打开的弹框）。
const ipListRowClassName = ({ row }: { row: IPListRow }): string => {
  if (!row.system) return ''
  return row.preset_autoban ? 'ip-list-row--system ip-list-row--autoban' : 'ip-list-row--system'
}

const ipListsError = ref(false)
// 乱序响应守卫（镜像本文件 ruleContentSeq / ipListDetailSeq 范式）：保存/删除后的
// 快速重取与在途响应并发时，慢响应晚到不得把列表短暂覆盖回旧数据。
let ipListsRequestSeq = 0
const fetchIpLists = async () => {
  const requestSeq = ++ipListsRequestSeq
  loadingIpLists.value = true
  try {
    const res = await request.get<APIResponse<IPListRow[]>>('/security/ip-lists')
    if (requestSeq !== ipListsRequestSeq) return
    ipLists.value = res.data || []
    ipListsError.value = false
  } catch {
    if (requestSeq !== ipListsRequestSeq) return
    ipListsError.value = true
  } finally {
    if (requestSeq === ipListsRequestSeq) loadingIpLists.value = false
  }
}
const retryIpLists = (): void => { void fetchIpLists() }

const editingIpListSystem = ref(false)
const loadingIpListDetail = ref(false)
// 详情加载失败：entries 为空且保存可用 → 全量 PUT 会清空名单
const ipListDetailFailed = ref(false)
const ipListDetailRowId = ref<number | null>(null)
const ipListEntryPage = ref(1)
const ipListEntryPageSize = 200
// ── 条目查询与导入流（2026-11-02 交互重设计）──
// 查询：CIDR 匹配与模糊搜索共用输入框+模式单选+搜索按钮（点按钮才出结果，
// 不实时），搜索区靠右对齐；弹框打开时重置，切换列表不残留。
const importDuplicateVisible = ref(false)
const importDuplicates = ref<Array<{ lineNo: number; value: string; remark: string }>>([])
const pendingInvalidCount = ref(0)
const pendingInvalidLineNos = ref('')
const ipListQueryInput = ref('')
const ipListQueryMode = ref<'cidr' | 'fuzzy'>('cidr')
const ipListQueryApplied = ref('')
const ipListQueryAppliedMode = ref<'cidr' | 'fuzzy'>('cidr')

const ipEntrySearchHit = (row: IPListEntry): boolean => {
  if (ipListQueryApplied.value.trim() === '') return true
  const q = ipListQueryApplied.value.trim()
  if (ipListQueryAppliedMode.value === 'cidr') return cidrContains(row.value.trim(), q)
  const ql = q.toLowerCase()
  return row.value.toLowerCase().includes(ql) || row.remark.toLowerCase().includes(ql)
}

const ipListEntriesFiltered = computed(() => {
  const rows = ipListForm.value.entries
    .map((entry, index) => ({ entry, index }))
    .filter(({ entry }) => ipEntrySearchHit(entry))
  return rows
})

// 过滤后行对应的 entries 本体索引：删除与序号列必须映射回原位置
const ipListPagedIndexes = computed(() =>
  ipListEntriesFiltered.value.slice((ipListEntryPage.value - 1) * ipListEntryPageSize, ipListEntryPage.value * ipListEntryPageSize).map(({ index }) => index))

// 分页只切窗口（映射回 entries 本体引用——编辑直接写回 ipListForm.entries）
const ipListEntriesPaged = computed(() =>
  ipListPagedIndexes.value.map((index) => ipListForm.value.entries[index]))


const applyIpListQuery = (): void => {
  const applied = ipListQueryInput.value.trim()
  ipListQueryApplied.value = applied
  ipListQueryAppliedMode.value = ipListQueryMode.value
  ipListEntryPage.value = 1
  const label = ipListQueryMode.value === 'cidr' ? t('common.app.views.secRules.ipDialog.cidrMode') : t('common.app.views.secRules.ipDialog.fuzzyMode')
  const hits = ipListEntriesFiltered.value.length
  if (hits === 0) {
    toast.warning(t('common.app.views.secRules.msgs.searchNotFound', { mode: label }))
  } else {
    // 查询是只读操作：不走 MFA 宽限提示（mfaAwareSuccess 的宽限前缀只属于写操作）。
    toast.success(t('common.app.views.secRules.msgs.searchHits', { mode: label, hits }))
  }
}

const clearIpListQuery = (): void => {
  ipListQueryInput.value = ''
  ipListQueryApplied.value = ''
  ipListQueryAppliedMode.value = 'cidr'
  ipListEntryPage.value = 1
}

const resetIpListQueryState = (): void => {
  clearIpListQuery()
  importDuplicateVisible.value = false
  importDuplicates.value = []
}

const addIpListEntry = (): void => {
  ipListForm.value.entries.push({ value: '', remark: '' })
  ipListEntryPage.value = Math.ceil(ipListForm.value.entries.length / ipListEntryPageSize)
}

// 删除末页末条后页码越界会落在空页（空白表格）——splice 后回夹最大页

//（同 useClampedPagination 的 maxPage 夹紧口径，entries 切片另有共享数组注释见上）
const removeIpListEntry = (index: number): void => {
  // 过滤态下分页映射可能缺失（$index 越界传 -1）：splice(-1) 会误删末条。
  if (index < 0) return
  ipListForm.value.entries.splice(index, 1)
  const maxPage = Math.max(1, Math.ceil(ipListForm.value.entries.length / ipListEntryPageSize))
  if (ipListEntryPage.value > maxPage) ipListEntryPage.value = maxPage
}

// 自动封禁名单弹框的到期展示 ——

// 到期判定/剩余时长口径单源 utils/autobanEntry（与 IP 快捷处置弹框共用）。


// 乱序响应守卫（镜像同文件 openRuleContent 的 ruleContentSeq 范式）——
// 快速关开/切换名单时在途详情响应晚到，不再覆盖当前弹框（含「新建」空表单被
// 旧名单条目覆盖的形态）
let ipListDetailSeq = 0
const openIpListDialog = async (row?: IPListRow) => {
  const requestSeq = ++ipListDetailSeq
  editingIpListSystem.value = row?.system === true
  editingIpListPreset.value = row?.preset_autoban === true
  editingIpListNameKey.value = row?.name_key ?? ''
  ipListEntryPage.value = 1
  // 弹框切换/重开必须重置查询与导入暂存（2026-11-02 用户反馈：残留上一弹框输入）
  resetIpListQueryState()
  editingIpListId.value = row?.id ?? null
  if (!row) {
    // seq 已自增：在途详情响应作废且其 finally 不再清 loading——新建表单自身
    // 复位，否则继承上一会话的 v-loading 转圈
    loadingIpListDetail.value = false
    ipListDetailFailed.value = false
    ipListDetailRowId.value = null
    ipListForm.value = { name: '', description: '', category: '', entries: [] }
    ipListOpenSnapshot.value = []
    ipListDialogVisible.value = true
    return
  }
  // 列表载荷不再内联 entries（大名单瘦身）——弹框按需拉详情。
  ipListForm.value = { name: row.name, description: row.description, category: row.category, entries: [] }
  ipListDetailRowId.value = row.id
  ipListDetailFailed.value = false
  ipListDialogVisible.value = true
  loadingIpListDetail.value = true
  try {
    // 全局拦截器已 toast——本请求 silent，失败提示只用本地那条带
    // 「已禁用保存」动作信息的文案（否则同一次失败弹两条 error）。
    const res = await request.get<APIResponse<IPListRow>>(`/security/ip-lists/${row.id}`, { silent: true })
    if (requestSeq !== ipListDetailSeq) return
    if (res.data && ipListDialogVisible.value) {
      // 自动封禁名单条目保留 created_at/expires_at（保存随全量写回，
      // 任务 merge 的到期语义与弹框到期列依赖这两字段）
      ipListForm.value.entries = (res.data.entries || []).map((e) => ({ value: e.value, remark: e.remark, created_at: e.created_at, expires_at: e.expires_at }))
      ipListOpenSnapshot.value = ipListForm.value.entries.map((e) => e.value)
    }
  } catch {
    if (requestSeq !== ipListDetailSeq) return
    // 失败态显性化并禁用保存：空 entries 下保存=全量清空名单
    ipListDetailFailed.value = true
    toast.error(t('common.app.views.secRules.msgs.loadEntriesFailReload'))
  } finally {
    if (requestSeq === ipListDetailSeq) loadingIpListDetail.value = false
  }
}

/** 详情重试（仅重拉条目，不回填名称/分类等已在表单中的字段）。 */
const reloadIpListDetail = async (): Promise<void> => {
  const id = ipListDetailRowId.value
  if (id == null) return
  // 重试会用服务端条目整表替换：已有未保存条目（含加载成功后又失败、用户继续
  // 补录的形态）必须先确认，不得静默丢弃。
  if (ipListForm.value.entries.length > 0) {
    try {
      await ElMessageBox.confirm(
        t('common.app.views.secRules.msgs.reloadConfirmBody', { count: ipListForm.value.entries.length }),
        t('common.app.views.secRules.msgs.reloadConfirmTitle'),
        { type: 'warning', confirmButtonText: t('common.app.views.secRules.common.reload'), cancelButtonText: t('common.app.views.secRules.common.cancel') },
      )
    } catch { return }
  }
  const requestSeq = ++ipListDetailSeq
  loadingIpListDetail.value = true
  try {
    // 同 openIpListDialog——silent + 本地文案，避免双 toast。
    const res = await request.get<APIResponse<IPListRow>>(`/security/ip-lists/${id}`, { silent: true })
    if (requestSeq !== ipListDetailSeq) return
    ipListForm.value.entries = (res.data?.entries || []).map((e) => ({ value: e.value, remark: e.remark, created_at: e.created_at, expires_at: e.expires_at }))
    ipListOpenSnapshot.value = ipListForm.value.entries.map((e) => e.value)
    ipListDetailFailed.value = false
    ipListEntryPage.value = 1
    toast.success(t('common.app.views.secRules.msgs.loadedLatest'))
  } catch {
    if (requestSeq !== ipListDetailSeq) return
    ipListDetailFailed.value = true
    toast.error(t('common.app.views.secRules.msgs.loadEntriesFailLater'))
  } finally {
    if (requestSeq === ipListDetailSeq) loadingIpListDetail.value = false
  }
}

/**
 * 内置名单保存前的最终复核（保存流程里最后一个异步步骤，紧邻 PUT）：
 * 重取详情，把「打开弹框后由任务新增、本次载荷又没有」的封禁条目原样并入载荷。
 *
 * 旧实现的差集发生在最后一次确认框之前——用户在该确认框停留期间新封禁的 IP 仍会
 * 被整表替换掉（提前解封），故差集必须落到确认之后。无法核对时中止保存
 * （fail-closed：不能拿未知状态做全表覆盖）。打开快照里的条目不计入「并发新增」，
 * 用户主动删除的封禁仍可移除。
 */
const mergeFreshAutobanEntries = async (id: number, entries: IPListEntry[]): Promise<IPListEntry[] | null> => {
  let serverEntries: IPListEntry[] = []
  try {
    const res = await request.get<APIResponse<IPListRow>>(`/security/ip-lists/${id}`, { silent: true })
    serverEntries = res.data?.entries || []
  } catch {
    toast.error(t('common.app.views.secRules.msgs.concurrentBanAbort'))
    return null
  }
  const merged = mergeConcurrentBanEntries(serverEntries, entries, ipListOpenSnapshot.value)
  if (merged.preserved.length > 0) {
    const preview = merged.preserved.slice(0, 5).join('、') + (merged.preserved.length > 5 ? t('common.app.views.secRules.msgs.etcSuffix') : '')
    toast.warning(t('common.app.views.secRules.msgs.preservedKept', { count: merged.preserved.length, preview }))
  }
  return merged.entries
}

const saveIpList = async () => {
  if (writeBlocked()) return
  if (savingIpList.value) return
  const name = ipListForm.value.name.trim()
  if (!name) { toast.warning(t('common.app.views.secRules.msgs.nameRequired')); return }
  if (name.length > 50) { toast.warning(t('common.app.views.secRules.msgs.nameTooLong')); return }
  if (ipListForm.value.category.length > 32) { toast.warning(t('common.app.views.secRules.msgs.categoryTooLong')); return }
  if (ipListForm.value.description.length > 200) { toast.warning(t('common.app.views.secRules.msgs.descTooLong')); return }

  // 值与备注均为空的行视为未填写的占位行，保存时静默丢弃
  const entries = ipListForm.value.entries
    .map((e) => ({ value: e.value.trim(), remark: e.remark.trim(), created_at: e.created_at || undefined, expires_at: e.expires_at || undefined }))
    .filter((e) => e.value !== '' || e.remark !== '')
  const invalidEntry = entries.find((e) => e.value === '' || !isValidCidr(e.value))
  if (invalidEntry) {
    toast.error(invalidEntry.value
      ? t('common.app.views.secRules.msgs.entryInvalid', { entry: invalidEntry.value })
      : t('common.app.views.secRules.msgs.emptyEntryRows'))
    return
  }
  // 允许空列表保存（约定）：后端 validateIPListShape 不要求非空；
  // allow 模式策略引用的清空由后端守卫 409 拦截（fail-closed 防护）
  // 上限按**生效**条目计（与后端 validateIPListShape 及手动追加上限同口径）：
  // 已到期条目不渲染、保存时由后端剔除，若按原始条数计，自动封禁关闭后滞留
  // 的到期条目会把整表保存顶到上限（用户只能逐行删除）。
  const expiredEntryCount = entries.filter((e) => !!e.expires_at && autobanEntryExpired(e.expires_at)).length
  const activeEntryCount = entries.length - expiredEntryCount
  if (activeEntryCount > IP_LIST_MAX_ENTRIES) { toast.warning(t('common.app.views.secRules.msgs.maxEntriesExceeded', { max: IP_LIST_MAX_ENTRIES, current: activeEntryCount })); return }
  // 已有名单 + 0 条：全量 PUT 会清空——必须二次确认且文案明示
  if (needsEmptyListConfirm(editingIpListId.value, entries.length)) {
    try {
      await ElMessageBox.confirm(t('common.app.views.secRules.msgs.clearConfirmBody', { name: ipListDisplayName.value }), t('common.app.views.secRules.msgs.clearConfirmTitle'), { type: 'warning', confirmButtonText: t('common.app.views.secRules.msgs.clearSaveBtn') })
    } catch { return }
  }
  const action = editingIpListId.value ? t('common.app.views.secRules.common.save') : t('common.app.views.secRules.common.create')
  const expiredNote = expiredEntryCount > 0 ? t('common.app.views.secRules.msgs.expiredNote', { count: expiredEntryCount }) : ''
  try {
    await ElMessageBox.confirm(t('common.app.views.secRules.msgs.ipListSaveConfirm', { action, name: ipListDisplayName.value, count: entries.length, note: expiredNote }), t('common.app.views.secRules.common.confirm'), { type: 'warning' })
  } catch { return }
  // 并发新增核对必须落在最后一次确认之后。保存占位先于复核取得，
  // 使核对 GET 与 PUT 在途期间表单均保持冻结。
  savingIpList.value = true
  try {
    let payloadEntries: IPListEntry[] = entries
    if (editingIpListPreset.value && editingIpListId.value) {
      const merged = await mergeFreshAutobanEntries(editingIpListId.value, entries)
      if (merged === null) return
      payloadEntries = merged
    }
    // entries 与其余名单字段同口径：JSON 数组文本（后端 CreateIPListRequest.Entries 为 string）
    const body = { name, description: ipListForm.value.description.trim(), category: ipListForm.value.category.trim(), entries: JSON.stringify(payloadEntries) }
    const res = editingIpListId.value
      ? await request.put(`/security/ip-lists/${editingIpListId.value}`, body)
      : await request.post('/security/ip-lists', body)
    // 名单直编是共享条目缓存的另一写入口（此前仅 IPLocationAction
    // 失效缓存）——不失效时策略向导/处置弹层会继续读旧条目。
    invalidateSharedEntriesCache()
    showSaveResult(res, t('common.app.views.secRules.common.saveOk')); ipListDialogVisible.value = false; fetchIpLists()
  } catch (error: unknown) {
    // 409 重名 / 400 条目非法等已由全局拦截器 toast，这里仅记录避免 unhandled rejection
    console.error('Failed to save IP list:', error)
  } finally { savingIpList.value = false }
}

// 删除确认的引用披露（只写数量，不列策略名）：列表行已带引用面，其中启用中的策略与后端
// 删除 409 门同口径——被启用策略引用时后端拒绝删除，确认框先写明条数，不等用户点完才吃 409。
// 条数只数策略：受信代理网段的引用不是策略（由 409 文案另行说明）。确认后照常发 DELETE，
// 以服务端裁决为准（列表可能过期）。
const ipListDeleteMessage = (row: IPListRow) => {
  const confirm = t('common.app.views.secRules.msgs.ipListDeleteConfirm', { name: presetName(row) })
  // 启用中的引用阻止删除：安全策略与自定义规则（来源 IP 条件）都算——确认框必须
  // 先说清，不等用户点完才吃 409。
  const enabledCount = row.ref_policies.filter((p) => p.enabled).length + (row.ref_custom_rules ?? []).filter((r) => r.enabled).length
  return enabledCount === 0 ? confirm : h('div', [h('div', confirm), h('p', { class: 'confirm-scope-lead' }, t('common.app.views.secRules.msgs.ipListDeleteRefLead', { n: enabledCount }))])
}
const deletingIpListId = ref<number | null>(null)
const deleteIpList = (row: IPListRow) => {
  if (writeBlocked()) return
  // 重入守卫（同 SecurityPolicies deletingPolicyId 范式）：快速双击
  // 不再叠加双确认框→双 DELETE 误报
  if (deletingIpListId.value !== null) return
  deletingIpListId.value = row.id
  ElMessageBox.confirm(ipListDeleteMessage(row), t('common.app.views.secRules.common.confirm'), { type: 'warning' })
    .then(async () => {
      // 被策略引用时后端返回 409（含引用策略名的 message 由全局拦截器 toast）
      const del = await request.delete(`/security/ip-lists/${row.id}`)
      // 删除同样使条目缓存失效。
      invalidateSharedEntriesCache()
      showSaveResult(del, t('common.app.views.secRules.common.deleted')); fetchIpLists()
    }).catch(() => { /* 用户取消:不动列表;HTTP 失败已由全局拦截器 toast */ })
    .finally(() => { deletingIpListId.value = null })
}

// —— 条目纯前端导入/导出：只修改弹框内条目表，点保存前不落库 ——
const importEntriesInput = ref<HTMLInputElement | null>(null)

const triggerImportEntries = (): void => {
  importEntriesInput.value?.click()
}

// 行格式：第一列 IP/CIDR，第二列备注（可空）；支持 CSV 双引号字段与 `""`
// 反转义（与导出单源：utils/ipListCsv，往返一致）
const parseEntryLine = (line: string): { value: string; remark: string } | { error: 'remark_too_long' } | null =>
  parseIpListEntryLine(line, isValidCidr)

const onImportEntriesFileChange = (event: Event): void => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = '' // 复位以支持再次选择同一文件
  if (!file) return
  if (file.size > IP_LIST_IMPORT_MAX_BYTES) {
    toast.error(t('common.app.views.secRules.msgs.importFileTooLarge', { maxMb: Math.round(IP_LIST_IMPORT_MAX_BYTES / (1024 * 1024)) }))
    return
  }
  const reader = new FileReader()
  reader.onload = () => {
    const text = typeof reader.result === 'string' ? reader.result : ''
    const importLines = text.split(/\r?\n/)
      .map((l, i) => ({ no: i + 1, text: l.trim() }))
      .filter((l) => l.text !== '')
    const existingValues = new Set(ipListForm.value.entries.map((e) => e.value.trim()).filter((v) => v !== ''))
    const outcome = computeImportOutcome(existingValues, importLines, (t) => parseEntryLine(t))
    // 新条目直接渲染进条目表（跳到首个新增条目所在页）；重复条目弹窗点名
    ipListForm.value.entries.push(...outcome.newEntries)
    // 跳页落地（原注释声称跳页但未执行）：新增恒追加到末尾，末页即首个新增条目
    // 所在页；与 addIpListEntry 同式（ceil(条目数/页大小)）。
    ipListEntryPage.value = Math.max(1, Math.ceil(ipListForm.value.entries.length / ipListEntryPageSize))
    pendingInvalidCount.value = outcome.invalidLines.length
    pendingInvalidLineNos.value = outcome.invalidLines.slice(0, 10).join('、') + (outcome.invalidLines.length > 10 ? t('common.app.views.secRules.msgs.etcSuffix') : '')
    if (outcome.duplicates.length > 0) {
      importDuplicates.value = outcome.duplicates
      importDuplicateVisible.value = true
    } else if (outcome.invalidLines.length > 0) {
      // 无重复但存在非法行：只报「成功 N 条」会让用户误以为整份文件都已导入
      // （非法行被静默跳过）。成功数与非法行号必须同一条提示里点名。
      toast.warning(t('common.app.views.secRules.msgs.importDoneWithInvalid', {
        count: outcome.newEntries.length,
        invalid: outcome.invalidLines.length,
        lines: pendingInvalidLineNos.value,
      }))
    } else {
      mfaAwareSuccess(t('common.app.views.secRules.msgs.importDone', { count: outcome.newEntries.length }))
      return
    }
  }
  reader.onerror = () => { toast.error(t('common.app.views.secRules.msgs.readFileFail')) }
  reader.readAsText(file)
}


const exportIpListEntries = (): void => {
  const entries = ipListForm.value.entries
    .map((e) => ({ value: e.value.trim(), remark: e.remark.trim() }))
    .filter((e) => e.value !== '' || e.remark !== '')
  if (entries.length === 0) {
    toast.warning(t('common.app.views.secRules.msgs.nothingToExport'))
    return
  }
  // 首字符写入 UTF-8 BOM，避免 Excel 直接打开中文备注乱码；字段级 CSV
  // 转义与导入解析同源（utils/ipListCsv）
  const csv = `\uFEFF${entries.map((e) => formatIpListEntryLine(e.value, e.remark)).join('\r\n')}`
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
  saveBlob(blob, 'ip-list.csv')
}

const PATTERN_PLACEHOLDERS: Record<string, string> = {
  uri: t('common.app.views.secRules.patterns.uri'),
  args: t('common.app.views.secRules.patterns.args'),
  headers: t('common.app.views.secRules.patterns.headers'),
  body: t('common.app.views.secRules.patterns.body'),
  user_agent: t('common.app.views.secRules.patterns.ua'),
}
const patternPlaceholder = (cond: CustomRuleCondition): string => {
  if (cond.operator === 'regex') return t('common.app.views.secRules.patterns.regex')
  // 同表查表过 hasOwn（target 来自库值，原型键不得渲染函数源码）
  return hasOwn(PATTERN_PLACEHOLDERS, cond.target) ? PATTERN_PLACEHOLDERS[cond.target] : t('common.app.views.secRules.patterns.fallback')
}

// 快捷预设：标签为用户友好文案，value 为真实 UA 中的准确片段
// （@contains 大小写敏感，value 必须与线上 UA 实际大小写一致才能命中）
const UA_PRESET_GROUPS: ReadonlyArray<{ label: string; values: ReadonlyArray<{ label: string; value: string }> }> = [
  { label: t('common.app.views.secRules.presets.uaGroupAttack'), values: [
    { label: 'sqlmap', value: 'sqlmap/' },
    { label: 'Nikto', value: 'Nikto/' },
    { label: 'Nmap NSE', value: 'Nmap Scripting Engine' },
    { label: 'masscan', value: 'masscan/' },
    { label: 'hydra', value: 'Hydra' },
  ] },
  { label: t('common.app.views.secRules.presets.uaGroupCrawler'), values: [
    { label: t('common.app.views.secRules.presets.uaBot'), value: 'bot' },
    { label: t('common.app.views.secRules.presets.uaSpider'), value: 'spider' },
    { label: t('common.app.views.secRules.presets.uaPython'), value: 'python-requests' },
    { label: t('common.app.views.secRules.presets.uaGo'), value: 'Go-http-client' },
    { label: 'curl', value: 'curl/' },
    { label: 'Wget', value: 'Wget/' },
  ] },
  { label: t('common.app.views.secRules.presets.uaGroupBrowser'), values: [
    { label: 'Chromium', value: 'Chrome/' },
    { label: 'Firefox', value: 'Firefox/' },
    { label: 'Safari', value: 'Safari/' },
    { label: 'Edge', value: 'Edg' },
  ] },
  { label: t('common.app.views.secRules.presets.uaGroupSystem'), values: [
    { label: 'Windows', value: 'Windows NT' },
    { label: t('common.app.views.secRules.presets.uaLinuxDesktop'), value: 'X11; Linux' },
    { label: 'macOS', value: 'Macintosh' },
    { label: 'iPhone', value: 'iPhone' },
    { label: 'Android', value: 'Android' },
  ] },
]

// 正则模板：点击即填充
const REGEX_PRESETS: ReadonlyArray<{ label: string; value: string }> = [
  { label: t('common.app.views.secRules.presets.rxSqlInjection'), value: '(?i)(union|select|insert|drop)' },
  { label: 'XSS', value: '(?i)(<script|javascript:|onerror=)' },
  { label: t('common.app.views.secRules.presets.rxPathTraversal'), value: '\\.\\.[\\\\/]' },
  { label: t('common.app.views.secRules.presets.rxCmdInjection'), value: '(?i)(;|\\|\\||&&|\\$\\()' },
  { label: t('common.app.views.secRules.presets.rxSensitiveFiles'), value: '(?i)(\\.(env|git|svn|htaccess))' },
  { label: t('common.app.views.secRules.presets.rxLinuxServer'), value: '(?i)linux (x86_64|aarch64|armv7l|armv6l|armv8l|i686|riscv64)' },
  { label: t('common.app.views.secRules.presets.rxMobileBrowser'), value: '(?i)(iphone|android)' },
]

// 每条 regex 条件的临时测试字符串（按 idx 索引；条件删除时同步重排避免错位）
const regexTestStrings = ref<Record<number, string>>({})
const uaCollapsed = ref<Record<number, boolean>>({})
const regexCollapsed = ref<Record<number, boolean>>({})

// 三个按条件下标索引的会话态必须在每次打开弹框时清空——原实现跨
// 规则复用，先编辑规则 A 输入测试串再打开规则 B，同下标条件会显示 A 的测试串
// 与「匹配/不匹配」结果，误导正则调试。
const resetRuleDialogSession = (): void => {
  regexTestStrings.value = {}
  uaCollapsed.value = {}
  regexCollapsed.value = {}
}

const regexResultClass = (cond: CustomRuleCondition, idx: number): string => {
  if (!cond.pattern) return ''
  const { re, valid } = buildJSRegex(cond.pattern)
  if (!valid) return 'regex-invalid'
  const ts = regexTestStrings.value[idx] || ''
  if (!ts) return ''
  return re!.test(ts) ? 'regex-match' : 'regex-nomatch'
}

const regexResultText = (cond: CustomRuleCondition, idx: number): string => {
  if (!cond.pattern) return ''
  const { re, valid } = buildJSRegex(cond.pattern)
  if (!valid) return t('common.app.views.secRules.msgs.regexSyntaxErrorShort')
  const ts = regexTestStrings.value[idx] || ''
  if (!ts) return ''
  return re!.test(ts) ? t('common.app.views.secRules.msgs.regexMatch') : t('common.app.views.secRules.msgs.regexNoMatch')
}

const isValidRegex = (pattern: string): boolean => {
  if (!pattern) return true
  return buildJSRegex(pattern).valid
}

// 正则预览编译结果按 pattern 记忆化：模板对同一条件同时求 class/text/isValid
// （输入事件触发高频重渲染），原实现每次都做三段试编译。上限 50 条防长会话
// 无界增长；编译只产出 i/m/s flag（无 g/y），RegExp 复用无 lastIndex 状态。
const REGEX_PREVIEW_CACHE_LIMIT = 50
const regexPreviewCache = new Map<string, { re: RegExp | null; valid: boolean }>()

function buildJSRegex(pattern: string): { re: RegExp | null; valid: boolean } {
  const cached = regexPreviewCache.get(pattern)
  if (cached) return cached
  const compiled = compileJSRegex(pattern)
  if (regexPreviewCache.size >= REGEX_PREVIEW_CACHE_LIMIT) {
    const oldest = regexPreviewCache.keys().next().value
    if (oldest !== undefined) regexPreviewCache.delete(oldest)
  }
  regexPreviewCache.set(pattern, compiled)
  return compiled
}

// 编译实现单源见 utils/regexPreview.ts（RE2 合法形态/中置 flag 剥离/取反语义
// 与测试钉在一处）；本组件只保留按 pattern 的记忆化包装，避免双源漂移。
const fetchCRS = async () => {
  const seq = ++crsInfoSeq
  try {
    const res = await request.get<APIResponse<typeof crsInfo.value>>('/security/crs', { silent: true })
    if (seq !== crsInfoSeq) return
    if (res.data) crsInfo.value = res.data
    crsInfoError.value = false
    crsInfoLoaded.value = true
  } catch {
    if (seq !== crsInfoSeq) return
    // 读取失败：标签/行状态显性化，不沿用默认值伪装正常
    crsInfoError.value = true
    crsInfoLoaded.value = true
  }
}

// 切走「请求头」后残留 header_name 会被后端拒收（header_name 仅 target=headers
// 时支持），且 400 文案指向用户已不可见的字段——切换即清。
const onConditionTargetChange = (cond: CustomRuleCondition): void => {
  // 白名单外目标（如 args/body）自动清 ref_target 回退固定值并提示；白名单内（含 method/client_ip）保留引用模式。
  const res = applyConditionTargetChange(cond)
  if (res.refFallback) toast.info(t('app.security.policies.refTargetFallback'))
}

// 匹配值来源 = 引用字段时的可选右值请求字段（与后端 customRuleRefTargets 白名单一致，词条映射多语言标签）。
const CONDITION_REF_TARGET_OPTIONS: ReadonlyArray<{ value: string; labelKey: string }> = [
  { value: 'request_host', labelKey: 'common.app.views.secRules.ruleDialog.refTargetRequestHost' },
  { value: 'referer', labelKey: 'common.app.views.secRules.ruleDialog.refTargetReferer' },
  { value: 'origin', labelKey: 'common.app.views.secRules.ruleDialog.refTargetOrigin' },
  { value: 'method', labelKey: 'common.app.views.secRules.ruleDialog.refTargetMethod' },
  { value: 'client_ip', labelKey: 'common.app.views.secRules.ruleDialog.refTargetClientIp' },
  { value: 'uri', labelKey: 'common.app.views.secRules.ruleDialog.refTargetUri' },
  { value: 'user_agent', labelKey: 'common.app.views.secRules.ruleDialog.refTargetUserAgent' },
]
const canRefHostOnly = (cond: CustomRuleCondition): boolean =>
  canCustomRuleRefHostOnly(cond.target, cond.ref_target)
const onConditionRefTargetChange = (cond: CustomRuleCondition): void => {
  if (!canRefHostOnly(cond)) cond.ref_host_only = undefined
}
const setConditionValueSource = (cond: CustomRuleCondition, mode: unknown): void => {
  if (mode === 'field') {
    if (!isCustomRuleRefLeftTargetAllowed(cond.target)) return
    cond.ref_target = cond.ref_target || 'request_host'
    cond.pattern = ''
    cond.ip_list_ids = undefined
    cond.negate = false
    if (!(CUSTOM_RULE_REF_OPERATORS as readonly string[]).includes(cond.operator)) cond.operator = 'equals'
    if (!canRefHostOnly(cond)) cond.ref_host_only = undefined
  } else {
    cond.ref_target = undefined
    cond.ref_header_name = undefined
    cond.ref_host_only = undefined
    if (isSetConditionTarget(cond.target) && cond.operator !== 'in' && cond.operator !== 'not_in') { cond.operator = 'in'; cond.negate = false }
  }
}
const conditionRefTargetText = (cond: CustomRuleCondition): string => {
  const found = CONDITION_REF_TARGET_OPTIONS.find((o) => o.value === cond.ref_target)
  return found ? t(found.labelKey) : (cond.ref_target || '')
}
const conditionRefSummary = (cond: CustomRuleCondition): string => {
  const scope = cond.target === 'headers' && cond.header_name ? ` ${cond.header_name}` : ''
  return `${conditionTargetText(cond)}${scope} ${conditionOperatorText(cond)} ${conditionRefTargetText(cond)}`
}

// 来源 IP 直接填写的实时校验（与保存门同口径）；无问题返回空串，模板据此不渲染提示。
const clientIpErrorText = (cond: CustomRuleCondition): string => {
  const invalid = validateSetCondition(cond)
  if (!invalid) return ''
  if (invalid.error === 'ipInvalid') return t('common.app.views.secRules.msgs.ipInvalid', { ip: invalid.detail })
  if (invalid.error === 'ipRequired') return t('common.app.views.secRules.msgs.ipRequired')
  return ''
}

const removeCondition = (idx: number) => {
  if (isReadOnly.value || editingRuleScenarioManaged.value) return
  ruleForm.value.conditions.splice(idx, 1)
  // 同步重排 regex 测试字符串的 idx 键，避免错位显示
  const prev = regexTestStrings.value
  const next: Record<number, string> = {}
  for (const k of Object.keys(prev)) {
    const n = Number(k)
    if (n < idx) next[n] = prev[n]
    else if (n > idx) next[n - 1] = prev[n]
  }
  regexTestStrings.value = next
  // 折叠态键同步重排（同 regexTestStrings 口径，否则删除后整体错位）
  for (const src of [uaCollapsed, regexCollapsed]) {
    const p = src.value
    const n2: Record<number, boolean> = {}
    for (const k of Object.keys(p)) {
      const n = Number(k)
      if (n < idx) n2[n] = p[n]
      else if (n > idx) n2[n - 1] = p[n]
    }
    src.value = n2
  }
}
// 搜索提交先回到第 1 页:高页码叠加收窄后的结果集会落在空页上
const searchRules = () => { page.value = 1; fetchRules() }
// CRS 标签服务端分页 size-change 不复位 page——高页码叠加放大 pageSize
// 会请求越界 offset(空表停留在空页);对齐本文件自定义规则/IP 列表「size-change 回第 1 页」口径
const onRulesSizeChange = () => { page.value = 1; fetchRules() }
// 乱序响应守卫：翻页/搜索快速切换时，慢响应晚到不得覆盖当前页
let rulesRequestSeq = 0
const rulesLoadError = ref(false)
// 规则库 / 地址库失效引用（结构化对账，只读）：{ crs: [{source,name,stale}], geo: [{entry,policies}], lists: [{source,name,stale}] }。
interface StaleRef { source: string; name: string; stale: string[] }
interface StaleGeoRef { entry: string; policies: string[] }
interface StaleData { crs: StaleRef[]; geo: StaleGeoRef[]; lists: StaleRef[] }
const stale = ref<StaleData>({ crs: [], geo: [], lists: [] })
const staleVisible = ref(false)
// 总处数口径：crs 各项 stale.length 之和 + geo 行数（保持原地域计数含义）+ lists 各项 stale.length 之和。
const staleReferenceCount = (s: StaleData): number => {
  return s.crs.reduce((sum, r) => sum + r.stale.length, 0) + s.geo.length + s.lists.reduce((sum, r) => sum + r.stale.length, 0)
}
const staleTotal = computed(() => staleReferenceCount(stale.value))
const staleCountText = computed(() => t('common.app.views.secRules.stale.countTotal', { n: staleTotal.value }))
const fetchStaleReconcile = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<{ crs?: StaleRef[]; geo?: StaleGeoRef[]; lists?: StaleRef[] }>>('/security/reconcile/stale', { silent: true })
    stale.value = { crs: res.data?.crs ?? [], geo: res.data?.geo ?? [], lists: res.data?.lists ?? [] }
  } catch {
    stale.value = { crs: [], geo: [], lists: [] }
  }
}
// 弹框按来源分组：防护策略（crs policy）/ 场景（crs scenario，名经词条）/ 地域（geo）/ 地址列表引用（lists）。
const staleGroups = computed(() => {
  const s = 'common.app.views.secRules.stale.'
  return [
    { key: 'policy', title: t(`${s}crsPolicy`), effect: t(`${s}effectPolicy`), rows: stale.value.crs.filter((r) => r.source === 'policy').map((r) => ({ name: r.name, entries: r.stale })) },
    { key: 'scenario', title: t(`${s}crsScenario`), effect: t(`${s}effectScenario`), rows: stale.value.crs.filter((r) => r.source === 'scenario').map((r) => ({ name: scenarioNameLabel(r.name), entries: r.stale })) },
    { key: 'geo', title: t(`${s}geo`), effect: t(`${s}effectGeo`), rows: stale.value.geo.map((r) => ({ name: r.policies.join('、'), entries: [r.entry] })) },
    { key: 'list', title: t(`${s}listGroup`), effect: t(`${s}listEffect`), rows: stale.value.lists.map((r) => ({ name: r.source === 'scenario' ? scenarioNameLabel(r.name) : r.name, entries: r.stale.map((id) => t(`${s}listEntry`, { id })) })) },
  ]
})
const fetchRules = async () => {
  const requestSeq = ++rulesRequestSeq
  loadingRules.value = true
  try {
    const p = new URLSearchParams({ page: String(page.value), page_size: String(pageSize.value) })
    if (searchQuery.value) p.set('search', searchQuery.value)
    if (crsCategoryFilter.value) p.set('category', crsCategoryFilter.value)
    const res = await request.get<APIResponse<{ rules: CRSRuleFile[]; total: number; categories?: string[] }>>(`/security/crs/rules?${p}`)
    if (requestSeq !== rulesRequestSeq) return
    rules.value = res.data?.rules || []
    total.value = res.data?.total || 0
    if (Array.isArray(res.data?.categories)) crsCategories.value = res.data.categories
    rulesLoadError.value = false
  } catch {
    // 失败一律进入可见错误态（全局拦截器只 toast 一次）：已有数据时保留上一页
    // 结果，但横幅明示「当前显示的是上次成功结果」——分页器/搜索框已切到新
    // 条件而内容仍是旧页时，不再无提示地错配。过期请求的失败不污染当前态。
    if (requestSeq !== rulesRequestSeq) return
    rulesLoadError.value = true
  } finally {
    if (requestSeq === rulesRequestSeq) loadingRules.value = false
  }
}
watch(crsCategoryFilter, () => { page.value = 1; fetchRules() })
// 乱序响应守卫（同 fetchIpLists）：保存/删除后的快速重取不得被慢响应覆盖回旧数据。
let customRulesRequestSeq = 0
const fetchCustomRules = async () => {
  const requestSeq = ++customRulesRequestSeq
  loadingCustom.value = true
  try {
    const res = await request.get<APIResponse<CustomRule[]>>('/security/custom-rules')
    if (requestSeq !== customRulesRequestSeq) return
    customRules.value = res.data || []
    customRulesError.value = false
  } catch {
    if (requestSeq !== customRulesRequestSeq) return
    customRulesError.value = true
  } finally {
    if (requestSeq === customRulesRequestSeq) loadingCustom.value = false
  }
}
const retryCustomRules = (): void => {
  void fetchCustomRules()
  if (usersError.value) void fetchUsers()
}
// 用户名册失败只影响「更新者」列（显示 '-'），不冒充规则数据空态——
// 与自定义规则错误共用横幅但文案区分。乱序守卫同上（保存/删除触发的重取与在途响应并发）。
const usersError = ref(false)
let usersRequestSeq = 0
const fetchUsers = async () => {
  const requestSeq = ++usersRequestSeq
  try {
    const res = await request.get<APIResponse<UserListItem[]>>('/users')
    if (requestSeq !== usersRequestSeq) return
    users.value = res.data || []
    usersError.value = false
  } catch {
    if (requestSeq !== usersRequestSeq) return
    usersError.value = true
  }
}

let ruleContentSeq = 0
/** 按规则 ID 查看原文：输入 ID 回车 → 取索引（已带 raw）显示该条；清空回到文件视图。 */
const ruleIdQuery = ref('')
const ruleLookupState = ref<'' | 'notfound' | 'error'>('')
const lookedUpRule = ref<CrsRuleLookupEntry | null>(null)
const { byId: crsIndexById, options: crsIndexOptions, ensureForDialog: ensureCrsIndex, loaded: crsIndexLoaded } = useCrsRuleIndex()

interface RuleLookupOption { id: string; label: string; fullLabel: string; file: string }
/** 工具栏规则查找：精确 ID 排最前，再按 ID 或标题（含未截断 fullLabel）子串匹配，最多 limit 条。 */
const filterRuleLookupOptions = (options: readonly RuleLookupOption[], query: string, limit = 20): RuleLookupOption[] => {
  const q = query.trim().toLowerCase()
  if (!q) return []
  const exact: RuleLookupOption[] = []
  const partial: RuleLookupOption[] = []
  for (const opt of options) {
    if (opt.id.toLowerCase() === q) exact.push(opt)
    else if (opt.id.toLowerCase().includes(q) || opt.label.toLowerCase().includes(q) || opt.fullLabel.toLowerCase().includes(q)) partial.push(opt)
  }
  return [...exact, ...partial].slice(0, limit)
}
const toolbarRuleQuery = ref('')
const toolbarRuleSearching = ref(false)
const toolbarLookupDone = ref(false)
const toolbarLookupError = ref(false)
const toolbarLookupResults = ref<RuleLookupOption[]>([])
const toolbarRuleDialogVisible = ref(false)
const toolbarSelectedRule = ref<{ id: string; title: string; file: string; raw: string } | null>(null)
// 页级固定会话号：重复查询复用同一份索引缓存，不在每次回车时重拉全量索引。
const toolbarRuleIndexSession = issueCrsIndexSession()
const runToolbarRuleLookup = async (): Promise<void> => {
  const q = toolbarRuleQuery.value.trim()
  if (!q) {
    toolbarLookupDone.value = false
    toolbarLookupError.value = false
    toolbarLookupResults.value = []
    return
  }
  toolbarRuleSearching.value = true
  try {
    await ensureCrsIndex(toolbarRuleIndexSession)
    if (!crsIndexLoaded.value) {
      toolbarLookupError.value = true
      toolbarLookupDone.value = false
      toolbarLookupResults.value = []
      return
    }
    toolbarLookupError.value = false
    toolbarLookupResults.value = filterRuleLookupOptions(crsIndexOptions.value, q, 20)
    toolbarLookupDone.value = true
  } finally {
    toolbarRuleSearching.value = false
  }
}
const openToolbarLookupRule = (id: string): void => {
  const entry = crsIndexById.value.get(id)
  if (!entry) return
  toolbarSelectedRule.value = { id: entry.id, title: crsRuleMsgDisplay(entry.msg) || entry.file, file: entry.file, raw: entry.raw ?? '' }
  toolbarRuleDialogVisible.value = true
}
// 弹框会话号：同一次弹框内连续按 ID 查找复用同一份索引缓存；失败不落 loadedSession 可重试。
let ruleLookupSession = issueCrsIndexSession()
const ruleLookup = async (): Promise<void> => {
  const id = ruleIdQuery.value.trim()
  if (id === '') {
    lookedUpRule.value = null
    ruleLookupState.value = ''
    return
  }
  await ensureCrsIndex(ruleLookupSession)
  if (!crsIndexLoaded.value) {
    ruleLookupState.value = 'error'
    lookedUpRule.value = null
    return
  }
  const entry = crsIndexById.value.get(id)
  if (!entry) {
    ruleLookupState.value = 'notfound'
    lookedUpRule.value = null
    return
  }
  ruleLookupState.value = ''
  lookedUpRule.value = { id: entry.id, msg: entry.msg, file: entry.file, raw: entry.raw ?? '' }
}

const openRuleContent = async (row: CRSRuleFile) => {
  // 乱序响应守卫：只有最新一次打开的文件才允许写入标题与内容，避免旧响应覆盖新文件
  const requestSeq = ++ruleContentSeq
  ruleIdQuery.value = ''
  lookedUpRule.value = null
  ruleLookupState.value = ''
  ruleLookupSession = issueCrsIndexSession()
  currentFilename.value = row.filename
  contentDialogVisible.value = true
  loadingContent.value = true
  currentContent.value = ''
  try {
    const res = await request.get<APIResponse<{ content: string; size: number }>>(`/security/crs/rules/${encodeURIComponent(row.filename)}`)
    if (requestSeq !== ruleContentSeq) return
    currentContent.value = res.data?.content || t('common.app.views.secRules.ruleDialog.previewEmpty')
  } catch {
    if (requestSeq !== ruleContentSeq) return
    currentContent.value = t('common.app.views.secRules.common.loadFailed')
  } finally {
    if (requestSeq === ruleContentSeq) loadingContent.value = false
  }
}
const fetchIP2RegionInfo = async () => {
  const seq = ++ip2regionInfoSeq
  try {
    const res = await request.get<APIResponse<typeof ip2regionInfo.value>>('/security/ip2region', { silent: true })
    if (seq !== ip2regionInfoSeq) return
    if (res.data) ip2regionInfo.value = res.data
    ip2regionInfoError.value = false
    ip2regionInfoLoaded.value = true
  } catch {
    if (seq !== ip2regionInfoSeq) return
    ip2regionInfoError.value = true
    ip2regionInfoLoaded.value = true
  }
}

// —— 定时更新排程（三库同构：星期多选 + 时间；保存即重排下次更新，时区遵循基础设置）——
const scheduleTz = ref('')
let scheduleTzLoaded = false
let scheduleTzLoading = false
const ensureScheduleTz = async () => {
  if (scheduleTzLoaded || scheduleTzLoading) return
  scheduleTzLoading = true
  try {
    const res = await request.get<APIResponse<{ timezone?: string }>>('/config', { silent: true })
    scheduleTz.value = res.data?.timezone || ''
    scheduleTzLoaded = true
  } catch { /* 失败不闩死：下次打开弹框重试 */ } finally {
    scheduleTzLoading = false
  }
}

const savingCRSSchedule = ref(false)
const saveCRSSchedule = async ({ days, time }: { days: number[]; time: string }) => {
  if (writeBlocked()) return
  if (crsScheduleHint.value) { toast.warning(crsScheduleHint.value); return }
  savingCRSSchedule.value = true
  try {
    await request.put('/security/crs/schedule', { days, time })
    mfaAwareSuccess(t('common.app.views.secRules.lib.scheduleSaved'))
    await fetchCRS()
  } catch { /* 全局拦截器已 toast */ } finally { savingCRSSchedule.value = false }
}

const savingIP2RegionSchedule = ref(false)
const saveIP2RegionSchedule = async ({ days, time }: { days: number[]; time: string }) => {
  if (writeBlocked()) return
  if (ip2regionScheduleHint.value) { toast.warning(ip2regionScheduleHint.value); return }
  savingIP2RegionSchedule.value = true
  try {
    await request.put('/security/ip2region/schedule', { days, time })
    mfaAwareSuccess(t('common.app.views.secRules.lib.scheduleSaved'))
    await fetchIP2RegionInfo()
  } catch { /* 全局拦截器已 toast */ } finally { savingIP2RegionSchedule.value = false }
}

const savingThreatSchedule = ref(false)
const saveThreatSchedule = async ({ days, time }: { days: number[]; time: string }) => {
  if (writeBlocked()) return
  if (threatScheduleHint.value) { toast.warning(threatScheduleHint.value); return }
  savingThreatSchedule.value = true
  try {
    await request.put('/security/threat-lib/schedule', { days, time })
    mfaAwareSuccess(t('common.app.views.secRules.lib.scheduleSaved'))
    await fetchThreatLib()
  } catch { /* 全局拦截器已 toast */ } finally { savingThreatSchedule.value = false }
}

const savingCrawlerSchedule = ref(false)
const saveCrawlerSchedule = async ({ days, time }: { days: number[]; time: string }) => {
  if (writeBlocked()) return
  if (crawlerScheduleHint.value) { toast.warning(crawlerScheduleHint.value); return }
  savingCrawlerSchedule.value = true
  try {
    await request.put('/security/crawler-lib/schedule', { days, time })
    mfaAwareSuccess(t('common.app.views.secRules.lib.scheduleSaved'))
    await fetchCrawlerLib()
  } catch { /* 全局拦截器已 toast */ } finally { savingCrawlerSchedule.value = false }
}

// CRS 规则库更新弹框（useLibUpdateDialog 统一范式）——
const updateLogRef = ref<HTMLDivElement | null>(null)
const crsDialog = useLibUpdateDialog<CRSUpdateInfo>({
  apiPrefix: '/security/crs',
  logContainer: updateLogRef,
  errorLabel: 'CRS',
  isRunning: (info) => ['checking', 'downloading', 'installing', 'reloading'].includes(info?.status || ''),
  isFinished: (info) => info.status === 'success' || info.status === 'failed',
  isSuccess: (info) => info.status === 'success',
  onSuccess: () => { fetchCRS(); fetchRules() },
  onOpen: () => { ensureScheduleTz() },
})
const {
  visible: updateDialogVisible,
  logs: updateLog,
  autoRefresh: crsAutoRefresh,
  updating: crsUpdateRunning,
  starting: startingUpdate,
  open: manualUpdate,
  onOpened: onUpdateDialogOpened,
  onClosed: onUpdateDialogClosed,
  confirmUpdate,
} = crsDialog

// IP2Region 库更新弹框（useLibUpdateDialog 统一范式）——
const ip2regionUpdateLogRef = ref<HTMLDivElement | null>(null)
const ip2regionDialog = useLibUpdateDialog<IP2RegionUpdateInfo>({
  apiPrefix: '/security/ip2region',
  logContainer: ip2regionUpdateLogRef,
  errorLabel: 'IP2Region',
  isRunning: (info) => ['checking', 'downloading', 'installing', 'reloading'].includes(info?.status || ''),
  isFinished: (info) => info.status === 'success' || info.status === 'failed',
  isSuccess: (info) => info.status === 'success',
  onSuccess: fetchIP2RegionInfo,
  onOpen: () => { ensureScheduleTz() },
})
const {
  visible: ip2regionUpdateDialogVisible,
  logs: ip2regionUpdateLog,
  autoRefresh: ip2regionAutoRefresh,
  updating: ip2regionUpdateRunning,
  starting: startingIP2RegionUpdate,
  open: manualIP2RegionUpdate,
  onOpened: onIP2RegionUpdateDialogOpened,
  onClosed: onIP2RegionUpdateDialogClosed,
  confirmUpdate: confirmIP2RegionUpdate,
} = ip2regionDialog

const openRuleDialog = (row?: CustomRule) => {
  resetRuleDialogSession()
  editingRuleId.value = row?.id ?? null
  editingRuleScenarioKey.value = row?.scenario_key ?? ''
  if (row) {
    // 存量空条件规则：自动补一条空条件行，让用户可见地修正而非卡在无法保存的死角
    // 逐条深拷贝——浅拷贝数组会让弹框 v-model 直接改写
    // 列表行对象（取消/保存失败后表格展示未落库的修改态）。
    const conditions: CustomRuleCondition[] = row.conditions.length ? row.conditions.map((c) => ({ ...c })) : [{ target: 'uri', operator: 'contains', pattern: '' }]
    // 来源 IP 条件的名单引用在编辑器里是多选框：缺省成空数组，避免 el-select 绑定 undefined
    for (const c of conditions) if (c.target === 'client_ip' && !c.ip_list_ids) c.ip_list_ids = []
    ruleForm.value = { name: customRuleDisplayName(row), description: customRuleDisplayDescription(row), conditions, condition_logic: row.condition_logic ?? 'and', action: row.action, score: row.score, enabled: row.enabled }
  } else {
    ruleForm.value = { name: '', description: '', conditions: [{ target: 'uri', operator: 'contains', pattern: '' }], condition_logic: 'and', action: 'block', score: 5, enabled: true }
  }
  // 来源 IP 条件要选名单：名单未加载过（首次直接打开规则弹框）时补一次。
  if (!ipLists.value.length) void fetchIpLists()
  ruleDialogVisible.value = true
}

const saveCustomRule = async () => {
  if (writeBlocked() || editingRuleScenarioManaged.value || savingRule.value) return
  if (!ruleForm.value.name.trim()) { toast.warning(t('common.app.views.secRules.msgs.ruleNameRequired')); return }
  if (!ruleForm.value.conditions.length) { toast.warning(t('common.app.views.secRules.msgs.needCondition')); return }
  // 上限与后端写侧门同源（条件数/pattern 字节）：不前置拦截只能等 400，且无字段定位。
  if (ruleForm.value.conditions.length > CUSTOM_RULE_MAX_CONDITIONS) {
    toast.error(t('common.app.views.secRules.msgs.maxConditionsExceeded', { max: CUSTOM_RULE_MAX_CONDITIONS, current: ruleForm.value.conditions.length }))
    return
  }
  for (const cond of ruleForm.value.conditions) {
    // 引用字段模式优先于集合目标判定：后端 validateConditions 对 ref 先走白名单/引用算子校验后 continue，
    // 不走集合 pattern 校验；前端必须同序，否则 method/client_ip 引用条件被 validateSetCondition 恒拦。
    if (cond.ref_target) {
      const refInvalid = validateCustomRuleRefCondition(cond)
      if (refInvalid) {
        toast.error(t(refInvalid.error === 'refTargetUnsupported' ? 'app.security.policies.refTargetUnsupported' : 'app.security.policies.refOperatorInvalid'))
        return
      }
      if (cond.target === 'headers' && !headerNameSaveAllowed(cond.header_name)) {
        toast.error(t('common.app.views.secRules.msgs.headerNameInvalid'))
        return
      }
      continue
    }
    // 集合类条件（请求方法 / 来源 IP）：方法至少选一项；来源 IP 至少一项且每项合法。
    if (isSetConditionTarget(cond.target)) {
      const invalid = validateSetCondition(cond)
      if (!invalid) continue
      toast.error(invalid.error === 'ipInvalid'
        ? t('common.app.views.secRules.msgs.ipInvalid', { ip: invalid.detail })
        : t(`common.app.views.secRules.msgs.${invalid.error}`))
      return
    }
    if (!cond.ref_target && !cond.pattern.trim()) { toast.error(t('common.app.views.secRules.msgs.patternRequired')); return }
    if (patternOverLimit(cond.pattern)) {
      toast.error(t('common.app.views.secRules.msgs.patternOverLimitErr', { max: CUSTOM_RULE_MAX_PATTERN_BYTES, preview: cond.pattern.slice(0, 20), bytes: patternByteLength(cond.pattern) }))
      return
    }
    if (cond.pattern.endsWith('\\')) {
      toast.error(cond.operator === 'regex'
        ? t('common.app.views.secRules.msgs.regexBackslashTail')
        : t('common.app.views.secRules.msgs.opBackslashTail'))
      return
    }
    if (cond.operator === 'regex' && !isValidRegex(cond.pattern)) { toast.error(t('common.app.views.secRules.msgs.regexSyntaxErr', { pattern: cond.pattern })); return }
    // 空串放行=匹配全部头的值（与模板提示文案/后端契约一致）；非空必须合法 token。
    if (cond.target === 'headers' && !headerNameSaveAllowed(cond.header_name)) {
      toast.error(t('common.app.views.secRules.msgs.headerNameInvalid'));
      return
    }
  }
  savingRule.value = true
  try {
    const res = editingRuleId.value
      ? await request.put(`/security/custom-rules/${editingRuleId.value}`, ruleForm.value)
      : await request.post('/security/custom-rules', ruleForm.value)
    showSaveResult(res, t('common.app.views.secRules.common.saveOk')); ruleDialogVisible.value = false; fetchCustomRules()
  } catch (error: unknown) {
    // 全局拦截器已弹 toast，这里仅记录避免 unhandled rejection
    console.error('Failed to save custom rule:', error)
  } finally { savingRule.value = false }
}

// 删除确认的引用披露：列表行已带引用面（ref_count / ref_count_enabled / ref_policies），
// 被启用策略引用时后端拒绝删除（409）——确认框必须先说清「被 N 条启用策略引用、
// 需先解除」，不得只问「确定删除」、等用户点完才吃 409。仅禁用策略引用时不阻止
// 删除，但会在这些策略里留下失效引用（重新启用/保存前须先移除），同样写明。
// 判定走 utils/securityRefs（纯函数）：只写条数，不逐条列策略名（与安全策略
// 删除确认同口径）。不在前端拦截请求：列表可能过期，以服务端裁决为准
// （确认后照常发 DELETE）。
const customRuleDeleteMessage = (row: CustomRule) => {
  const scope = refDeleteDisclosure(row)
  return h('div', [
    h('div', t('common.app.views.secRules.msgs.ruleDeleteConfirm', { name: row.name })),
    ...(scope.state === 'blocked'
      ? [h('p', { class: 'confirm-scope-lead' }, t('common.app.views.secRules.msgs.ruleDeleteRefBlockedLead', { n: scope.enabledCount }))]
      : []),
    ...(scope.disabledCount > 0
      ? [h('p', { class: 'confirm-scope-lead' }, t('common.app.views.secRules.msgs.ruleDeleteRefDisabledLead', { n: scope.disabledCount }))]
      : []),
  ])
}

const deletingCustomRuleId = ref<number | null>(null)
const deleteCustomRule = (row: CustomRule) => {
  if (writeBlocked() || row.scenario_key) return
  // 重入守卫（同 SecurityPolicies deletingPolicyId 范式）：快速双击
  // 不再叠加双确认框→双 DELETE 误报
  if (deletingCustomRuleId.value !== null) return
  deletingCustomRuleId.value = row.id
  ElMessageBox.confirm(customRuleDeleteMessage(row), t('common.app.views.secRules.common.confirm'), { type: 'warning' })
    .then(async () => { const del = await request.delete(`/security/custom-rules/${row.id}`); showSaveResult(del, t('common.app.views.secRules.common.deleted')); fetchCustomRules() })
    .catch((reason: unknown) => {
      // 取消与失败分离：ElMessageBox 取消/close 以字符串 reject；其余为真失败
      // （toast 已由全局拦截器弹出），留痕避免吞错
      if (reason === 'cancel' || reason === 'close') return
      console.error('Failed to delete custom rule:', reason)
    })
    .finally(() => { deletingCustomRuleId.value = null })
}

// WAF 文件大小：formatBytes 单一事实源
const formatSize = (b: number) => formatBytes(b)

// 四库信息低频回刷（60s）：后台定时更新完成后卡片不再停留旧版本/旧「已最新」，
// 更新失败也能自行浮出；隐藏页停表、恢复可见立即补一轮（全站轮询同口径）。
const refreshLibraryInfo = (): void => {
  void fetchCRS(); void fetchIP2RegionInfo(); void fetchThreatLib(); void fetchCrawlerLib()
}
let libraryRefreshTimer: ReturnType<typeof createVisibilityIntervals> | null = null

onMounted(() => {
  // 消费?tab= 后剥离(与 sp 口径一致,SecurityPolicies.vue
  // 先例)——视图切换走 authStore.currentPage 而非 hash 路由,replaceState 仅留
  // pathname 不破坏页面基座;仅当 URL 实际携带 tab 参数时才剥离。
  const query = new URLSearchParams(location.search)
  const urlTab = query.get(DEEP_LINK_PARAMS.securityRulesTab)
  if (urlTab && ['rules', 'custom', 'ip-lists'].includes(urlTab)) {
    activeTab.value = urlTab
  }
  if (query.has(DEEP_LINK_PARAMS.securityRulesTab)) window.history.replaceState(null, '', window.location.pathname)
  fetchStaleReconcile(); fetchCRS(); fetchIP2RegionInfo(); fetchRules(); fetchCustomRules(); fetchUsers(); fetchIpLists(); fetchThreatLib(); fetchCrawlerLib()
  void ensureScheduleTz() // Lazy 威胁库弹框常驻本页：排程编辑器需要时区
  libraryRefreshTimer = createVisibilityIntervals({ intervals: [{ tick: refreshLibraryInfo, ms: 60_000 }] })
  libraryRefreshTimer.start()
})

onUnmounted(() => {
  // 作废在途响应并暂停轮询（轮询终态清理由 usePollingTask 内置 onUnmounted 兜底）
  libraryRefreshTimer?.stop()
  libraryRefreshTimer = null
  crsDialog.dispose()
  ip2regionDialog.dispose()
  threatDialog.dispose() // 与两兄弟对齐（曾缺席）
  crawlerDialog.dispose()
})
</script>

<style scoped>
/* 来源 IP 值区：名单多选在上、直接填写多行框在下，纵向排列 */
.client-ip-col { display: flex; flex-direction: column; gap: 6px; }
.method-select { width: 100%; }
.count-tip { font-size: var(--fs-note); vertical-align: -1px; margin-left: 2px; color: var(--text-secondary); cursor: help; }
/* 条件列（rule-cond-cell）的多条件布局已收敛到 styles/main.css
   （.rule-cond-cell/.cond-chip-list/.cond-chip 与其他表格全局规则同源），
   本页不再保留本地覆盖。 */

.rule-condition-row {
  display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px;
  padding: 12px; background: var(--surface-head); border: 1px solid var(--border);
  position: relative; transition: border-color 0.2s;
}
.rule-condition-row:hover { border-color: var(--border-strong); }
/* 删除按钮与左侧输入框垂直对齐：link 按钮默认 height:auto（约 22px）与 small
 * 输入框 24px 错位——显式 24px 高度+零垂直内边距，内容在框内居中。 */
.rule-condition-row .cond-remove-btn { margin: 0 0 0 auto; flex: none; height: 28px; padding: 0 2px; align-self: flex-start; }
/* 条件行网格统一 28px 顶部对齐：控件壳高均为 28px，label 行高固定 28px，
 * 下方 FormNote 说明再高也不会把 label 往下拉偏，保证标题与输入框中线严格一致。 */
.cond-grid-line { display: flex; align-items: flex-start; gap: 8px; min-width: 0; }
.cond-line-label { width: 88px; flex: none; height: 28px; font-size: var(--fs-body); color: var(--text-regular); line-height: 28px; }
.cond-target-select { width: 160px; flex: none; }
.cond-op-select { width: 168px; flex: none; }
.cond-value-group { display: flex; align-items: flex-start; gap: 8px; flex-wrap: nowrap; min-width: 0; }
/* 「仅主机」覆盖 Element Plus 默认 500 字重 / 14px 字号 / 32px 行高，与同排 13px/400 文本一致 */
.cond-value-group .ref-host-only-check { height: 28px; margin-right: 0; font-weight: 400; }
.cond-value-group .ref-host-only-check :deep(.el-checkbox__label) { font-size: var(--fs-body); font-weight: 400; color: var(--text-regular); line-height: 28px; }
.cond-value-line .pattern-col { margin-top: 0; max-width: 520px; }

.add-condition-row { display: flex; align-items: center; gap: 8px; }
.add-condition-row .form-hint-inline { margin-left: 0; flex: none; line-height: 1; }
.add-condition-btn { margin-top: 0; }
.pattern-col { flex: 1; min-width: 220px; display: flex; flex-direction: column; gap: 6px; }
.pattern-input-row { display: flex; align-items: center; gap: 6px; }
.ref-source-select { width: 128px; }
.ref-target-select { width: 160px; }
.ref-literal-wrap { display: contents; }
.custom-rule-name-cell { display: flex; align-items: center; gap: 6px; min-width: 0; }
.custom-rule-name-link { white-space: nowrap; }
.custom-rule-scenario-tag { flex-shrink: 0; white-space: nowrap; }
/* 头名输入宽度（原内联样式收敛）；类名兼作 securityRuleHeaderName 钉测的语义锚 */
.header-name-input { width: 180px; flex: none; }
/* 正则语法错误/超限警示图标：警示黄（与 regex-test-result.regex-invalid 同色） */
.regex-error-icon { color: var(--warning); flex: none; }
.preset-section { flex: 1 1 100%; min-width: 0; width: 100%; margin-top: 4px; }
.preset-header {
  cursor: pointer; padding: 2px 0; user-select: none;
  display: inline-flex; align-items: center; width: 100%;
  background: none; border: 0; font: inherit; text-align: left;
}
/* 焦点环走 main.css 全局单源（DS-ST-2）。 */
.preset-toggle { font-size: var(--fs-note); color: var(--text-secondary); }
.preset-tags-block { display: flex; flex-direction: column; gap: 4px; padding: 6px 8px; background: var(--surface-card); border: 1px dashed var(--border); margin-left: 0; }
.preset-group { display: flex; align-items: baseline; gap: 8px; margin-bottom: 4px; }
.preset-group-label { font-size: var(--fs-note); color: var(--text-secondary); flex: 0 0 56px; text-align: right; line-height: 1; }
.preset-group-tags { display: inline-flex; flex-wrap: wrap; gap: 4px; flex: 1; align-items: center; }
.preset-group-tags .el-tag { margin: 0; }
.preset-group-tags .preset-tag { cursor: pointer; }
.regex-extras { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; width: 100%; padding: 6px 8px; background: var(--surface-card); border: 1px dashed var(--border); box-sizing: border-box; }
.regex-presets { display: flex; flex-wrap: wrap; align-items: center; column-gap: 12px; row-gap: 4px; }
.regex-preset-link { font-size: var(--fs-note); }
.regex-tester { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.regex-test-input { width: 240px; }
.regex-test-result { font-size: var(--fs-note); font-weight: 500; white-space: nowrap; }
.regex-test-result.regex-match { color: var(--success); }
.regex-test-result.regex-nomatch { color: var(--danger); }
.regex-test-result.regex-invalid { color: var(--warning); }
/* tab 头与工具同行（DS-FT-13 同款）：tab 头 40 高，工具列 40 高按中线对齐（搜索框 28 → 上偏 6，
   小按钮 24 → 上偏 8）；搜索框中档 320。窄屏工具列换行占满一行。 */
.rules-tabs-row { display: flex; align-items: flex-start; gap: 16px; }
.rules-tabs-row .rules-type-tabs { flex: 1 1 auto; min-width: 0; }
.rules-tab-tools { display: flex; align-items: center; gap: 8px; height: 40px; flex: 0 0 auto; }
.rules-tab-tools .rules-tab-search { width: var(--form-control-w-mid); }
@media (max-width: 1100px) {
  .rules-tabs-row { flex-wrap: wrap; }
  .rules-tab-tools { flex: 1 1 auto; height: auto; }
}
.entries-block { width: 100%; }
.entries-toolbar { display: flex; align-items: center; margin-top: 8px; }
.entries-toolbar-right { margin-left: auto; }
.entries-import-input { display: none; }
.ip-entry-text { font-family: 'SF Mono', 'Monaco', 'Menlo', monospace; font-size: var(--fs-body); }
/* 内置名单弹框的预置名称/描述/分类：只读展示（按 name_key 渲染），与表单
   输入行同视觉基线 */
.ip-list-preset-value { min-height: 32px; line-height: 32px; color: var(--el-text-color-regular); overflow-wrap: anywhere; }
.ip-list-preset-value--desc { line-height: 1.6; padding: 4px 0; }
.entries-head-bar { display: flex; align-items: center; gap: 12px; margin: 0 0 8px; }
.entries-head-bar :deep(.dsh-head) { margin: 0; flex: none; }
.entries-head-bar :deep(.dsh-head h3) { white-space: nowrap; }
.ip-query-bar { display: flex; align-items: center; justify-content: flex-end; gap: 12px; margin: 0; margin-left: auto; min-width: 0; }
.ip-query-bar .ip-query-input { width: 260px; flex: none; }
.ip-query-bar .el-radio-group, .ip-query-bar .el-button { flex: none; }
.ip-entry-index { color: var(--text-muted); font-variant-numeric: tabular-nums; }
/* 名单条目非法红框由 main.css 全局 .el-input.is-error 规则承担 */
/* .rules-pagination 已收敛 styles/main.css（四处逐字重复单源化） */
.ip2region-sources { display: flex; flex-direction: column; gap: 8px; padding: 12px 16px; }
.lib-summary-tags { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.lib-health-tag { margin: 0; }
.lib-summary-warn-text { color: var(--el-color-danger-dark-2); font-weight: 600; font-size: var(--fs-note); margin-left: 4px; }

.lib-summary { color: var(--text-secondary); font-size: var(--fs-note); font-weight: 400; }
/* 规则 ID 查找行（弹框顶部）：输入 + 按钮 + 未找到提示同行。 */
.rules-rule-lookup { display: flex; align-items: center; gap: var(--sp-8); margin-bottom: var(--sp-12); }
.stale-dialog { --el-dialog-padding-primary: var(--sp-20); }
.stale-banner .polling-error-title { display: flex; align-items: center; justify-content: space-between; gap: var(--sp-12); }
.stale-group { margin-bottom: var(--sp-16); }
.stale-group-title { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); }
.stale-group-effect { font-size: var(--fs-caption); color: var(--text-secondary); margin: var(--sp-4) 0 var(--sp-8); }
.stale-row { display: flex; gap: var(--sp-8); padding: var(--sp-6) 0; border-top: 1px solid var(--border-subtle); font-size: var(--fs-caption); }
.stale-row-name { flex: none; max-width: 45%; color: var(--text-primary); overflow-wrap: anywhere; }
.stale-row-entries { flex: 1; min-width: 0; color: var(--warning); overflow-wrap: anywhere; }
.stale-empty { color: var(--text-secondary); font-size: var(--fs-caption); }
.rule-lookup-results { margin-bottom: var(--sp-12); border: 1px solid var(--border-subtle); padding: var(--sp-8) var(--sp-12); }
.rule-lookup-results-head { display: flex; align-items: center; justify-content: space-between; }
.rule-lookup-results-title { font-weight: 600; color: var(--text-primary); }
.rule-lookup-empty { color: var(--text-secondary); font-size: var(--fs-caption); padding: var(--sp-4) 0; }
.rule-lookup-row { border-top: 1px solid var(--border-subtle); }
.rule-lookup-item { width: 100%; justify-content: flex-start; gap: var(--sp-8); height: auto; padding-top: var(--sp-4); padding-bottom: var(--sp-4); }
.rule-lookup-id { flex: none; font-family: 'SF Mono', 'Monaco', 'Menlo', monospace; }
.rule-lookup-label { flex: 1; min-width: 0; overflow-wrap: anywhere; text-align: left; white-space: normal; }
.rule-lookup-file { flex: none; color: var(--text-secondary); font-size: var(--fs-caption); }
</style>

<!-- el-tooltip popper 挂载到 body，scoped 样式无法命中，单独非 scoped 块 -->
<style>
/* .rules-pagination 已收敛 styles/main.css（四处逐字重复单源化） */
.ip-list-refs-popper { line-height: 1.6; max-width: var(--tooltip-max-w); }
/* 自动封禁名单「加入时间」单元格不换行：formatDate 输出 "YYYY-MM-DD HH:mm:ss"，
   列宽不足时 el-table 单元格会折成两行（2026-10-28 用户反馈）。单元格 td 由
   el-table 内部渲染、dialog class 又经 attrs 绑定，scoped 选择器命不中，故放
   非 scoped 块（与本块其余弹框/popper 规则同因）。 */
</style>
