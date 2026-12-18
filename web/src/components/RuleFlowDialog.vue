<template>
  <el-dialog
    :model-value="modelValue"
    width="min(960px, 94vw)"
    destroy-on-close
    class="rule-flow-dialog dlg-form"
    @update:model-value="emit('update:modelValue', $event)"
    @open="onDialogOpen"
  >
    <template #header>
      <div class="flow-header">
        <DialogHeader :icon="Connection" :title="t('common.app.rules.flow.title')" :subtitle="target?.name" />
        <!-- 协议徽标：HTTP 蓝 / TCP 青（全局 proto-tcp-tag 单源） -->
        <StatusTag v-if="isTcp" class="proto-tcp-tag flow-proto-badge" tone="info">TCP</StatusTag>
        <StatusTag v-else tone="primary" class="flow-proto-badge">{{ protocolLabel }}</StatusTag>
      </div>
    </template>

    <div v-if="target" class="flow-body">
      <div v-if="model?.ruleDisabled" class="info-note-bar">
        <span class="info-note-desc">{{ t('common.app.rules.flow.ruleDisabledNote') }}</span>
        <span class="info-note-sub">{{ t('common.app.rules.flow.disabledKeptConfigNote') }}</span>
      </div>

      <!-- 纵向时间线：接入 → 阶段 0 → 阶段 1 → 阶段 2 → 阶段 3 → 上游 -->
      <template v-for="(node, index) in flowNodes" :key="node.key">
        <div class="tl-row" :class="{ 'is-off': node.disabled }" :style="{ animationDelay: `${index * 90}ms` }">
          <div class="tl-rail">
            <span class="tl-dot" :class="`tl-dot--${node.tone}`"><el-icon style="font-size: var(--icon-sm)"><component :is="node.icon" /></el-icon></span>
            <span v-if="index < flowNodes.length - 1" class="tl-line" aria-hidden="true" />
          </div>
          <div class="tl-main">
          <!-- 连线=流量路径（2026-09-21 用户裁定）：流量恒从接入到上游，连线无灰态，
               恒为流动主线；阶段启用与否由节点灰态（is-off）承载 -->
          <button
            type="button"
            class="tl-card"
            :class="{ 'is-active': activeNode === node.key }"
            :aria-expanded="activeNode === node.key"
            @click="toggleNode(node.key)"
          >
            <span class="tl-card-head">
              <span class="tl-title">{{ node.title }}</span>
              <span v-if="node.chip" class="tl-chip">{{ node.chip }}<em v-if="node.chipCaption" class="tl-chip-caption">{{ node.chipCaption }}</em></span>
              <span v-if="node.timing" class="tl-chip tl-chip--timing">{{ node.timing }}</span>
            </span>
            <span class="tl-sub">{{ node.subtitle }}</span>
          </button>

        <!-- 接入信息（选中节点下方展开）：我们收到什么样的请求 -->
        <el-collapse-transition v-if="node.key === 'access'">
          <div v-if="activeNode === 'access'" class="flow-panel dialog-panel tl-panel">
            <DialogSectionHeader :title="t('common.app.rules.flow.intake')" />
            <div class="flow-kv-grid">
              <div class="flow-kv flow-kv--wide">
                <span class="flow-kv-label">{{ t('common.app.rules.common.domain') }}</span>
                <span class="flow-kv-value">
                  <template v-if="target.domains && target.domains.length > 0">
                    <StatusTag v-for="domain in target.domains" :key="domain" class="flow-domain-chip" tone="info">{{ domain }}</StatusTag>
                  </template>
                  <template v-else>-</template>
                </span>
              </div>
              <div class="flow-kv"><span class="flow-kv-label">{{ t('common.app.rules.common.protocol') }}</span><span class="flow-kv-value">{{ protocolLabel }}</span></div>
              <div class="flow-kv"><span class="flow-kv-label">{{ t('common.app.rules.wizard.listenPort') }}</span><span class="flow-kv-value">{{ target.listenPort }}</span></div>
              <div class="flow-kv">
                <span class="flow-kv-label">TLS</span>
                <span class="flow-kv-value">{{ target.enableTls ? t('common.app.rules.flow.tlsEnabled', { source: target.tlsSource === 'acme_dns' ? t('common.app.rules.wizard.acmeAuto') : t('common.app.rules.wizard.manualUpload') }) : t('common.app.rules.common.off') }}</span>
              </div>
              <div v-if="!isTcp" class="flow-kv">
                <span class="flow-kv-label">{{ t('common.app.rules.wizard.backendDomain') }}</span>
                <span class="flow-kv-value">{{ target.hostHeader || t('common.app.rules.wizard.passthroughHost') }}</span>
              </div>
            </div>
            <template v-if="target.enableTls && !isTcp">
              <div v-if="certLoading" class="flow-cert-loading"><el-skeleton :rows="2" animated /></div>
              <div v-else-if="certFailed" class="flow-detail-line">
                {{ t('common.app.rules.flow.certInfoLoadFail') }}
                <el-button link type="warning" size="small" @click="retryCertInfo">{{ t('common.app.rules.common.retry') }}</el-button>
              </div>
              <template v-else-if="certInfo">
                <div class="flow-cert-section"><DialogSectionHeader :title="t('common.app.rules.wizard.tlsCertificate')" /></div>
                <div class="flow-kv-grid">
                  <div class="flow-kv"><span class="flow-kv-label">{{ t('common.app.rules.flow.certIssuer') }}</span><span class="flow-kv-value" :title="certInfo.issuer">{{ certInfo.issuer || '-' }}</span></div>
                  <div class="flow-kv"><span class="flow-kv-label">{{ t('common.app.rules.flow.certDomains') }}</span><span class="flow-kv-value" :title="certInfo.domains">{{ certInfo.domains || '-' }}</span></div>
                  <!-- 到期时间与规则列表同口径（formatDate=配置时区换算）：后端 not_after 是
                       UTC 墙钟串，直出会让弹框与列表相差一个时区偏移。 -->
                  <div class="flow-kv"><span class="flow-kv-label">{{ t('common.app.rules.flow.expireTimeLabel') }}</span><span class="flow-kv-value">{{ formatDate(certInfo.not_after) || '-' }}</span></div>
                  <div class="flow-kv">
                    <span class="flow-kv-label">{{ t('common.app.rules.wizard.daysRemaining') }}</span>
                    <span class="flow-kv-value" :class="certExpiryConclusion(certInfo.days_remaining, certInfo.status === 'expired').tone">
                      {{ certExpiryConclusion(certInfo.days_remaining, certInfo.status === 'expired').text }}
                    </span>
                  </div>
                  <div v-if="certInfo.source === 'acme_dns' && target.acmeConfigName" class="flow-kv">
                    <span class="flow-kv-label">{{ t('common.app.rules.wizard.acmeConfig') }}</span>
                    <span class="flow-kv-value">{{ target.acmeConfigName }}</span>
                  </div>
                  <div v-if="certInfo.error" class="flow-kv">
                    <span class="flow-kv-label">{{ t('common.app.rules.flow.parseErrorLabel') }}</span>
                    <span class="flow-kv-value is-expired" :title="certInfo.error">{{ certInfo.error }}</span>
                  </div>
                </div>
              </template>
              <div v-else class="flow-detail-line">{{ t('common.app.rules.flow.certInfoUnavailable') }}</div>
            </template>
          </div>
        </el-collapse-transition>

        <!-- 阶段 0 · 信任名单面板 -->
        <el-collapse-transition v-if="node.key === 'stage0'">
          <div v-if="activeNode === 'stage0'" class="flow-panel dialog-panel tl-panel">
            <template v-if="stageZero">
            <DialogSectionHeader :title="stageZero.title" />
            <div v-if="detailFailedSources.length > 0" class="flow-detail-line">
              {{ t('common.app.rules.flow.detailPartialFail', { names: detailFailedSources.join('、') }) }}
              <el-button link type="warning" size="small" @click="ensureDetails(true)">{{ t('common.app.rules.common.retry') }}</el-button>
            </div>
            <div
              v-for="group in stageZero.groups"
              :key="group.key"
              class="flow-policy-block"
              :class="{ 'is-disabled': !group.enabled }"
            >
              <div class="flow-policy-head">
                <span class="flow-policy-order">#{{ group.order }}</span>
                <span class="flow-policy-name" :title="group.name">{{ group.name }}</span>
                <StatusTag v-if="!group.enabled" tone="info">{{ t('common.app.rules.list.disabled') }}</StatusTag>
                <el-button
                  v-if="groupHasDetails(group) || detailFailedSources.length > 0"
                  link
                  type="primary"
                  size="small"
                  class="flow-detail-toggle"
                  @click="togglePolicyDetail(0, group.key)"
                >{{ expandedPolicyKey === `0:${group.key}` ? t('common.app.rules.flow.collapseDetails') : t('common.app.rules.flow.details') }}</el-button>
              </div>
              <div v-for="row in group.rows" :key="row.label" class="flow-row">
                <span class="flow-row-label">{{ row.label }}</span>
                <span class="flow-row-detail" :title="row.detail">{{ row.detail }}</span>
              </div>
              <div v-if="group.preview" class="flow-row">
                <span class="flow-row-label">{{ t('common.app.rules.flow.entryPreview') }}</span>
                <span class="flow-row-detail" :title="group.preview">{{ group.preview }}</span>
              </div>
              <el-collapse-transition>
                <div v-if="expandedPolicyKey === `0:${group.key}`" class="flow-policy-details">
                  <template v-if="group.details?.trustEntries">
                    <div class="flow-detail-block-title">{{ t('common.app.rules.flow.trustListTitle', { n: group.details.trustEntries.length, s: group.details.trustEntries.length > 200 ? t('common.app.rules.flow.showFirst200') : '' }) }}</div>
                    <div v-for="entry in group.details.trustEntries.slice(0, 200)" :key="`trust:${entry.value}`" class="flow-detail-entry">
                      <span class="flow-detail-value">{{ entry.value }}</span>
                      <span class="flow-detail-meta">{{ entry.source }}<template v-if="entry.remark"> · {{ entry.remark }}</template></span>
                    </div>
                  </template>
                  <div v-else class="flow-detail-line">{{ t('common.app.rules.flow.policyNoMoreDetails') }}</div>
                </div>
              </el-collapse-transition>
            </div>
            <FormNote block><p>{{ isTcp ? t('common.app.rules.flow.trustModeTcpNote') : t('app.security.policies.responseHeaders.flowTrustRequestNote') }}</p></FormNote>
            </template>
            <div v-else class="flow-detail-line">{{ t('common.app.rules.flow.trustNotEnabled') }}</div>
          </div>
        </el-collapse-transition>

        <!-- 阶段 1/2/3 面板 -->
        <el-collapse-transition v-if="node.key.startsWith('stage') && node.key !== 'stage0'">
          <div v-if="activeNode === node.key && typedStageByKey(node.key)" class="flow-panel dialog-panel tl-panel">
              <!-- TCP 规则阶段 2/3 整组灰态：无 429/WAF 引擎面，面板只出不适用说明
                   （无策略组/明细/计数——绑定侧已拒绝此类策略） -->
              <div v-if="isTcp && typedStageByKey(node.key)!.stage >= 2" class="flow-stage-empty">{{ t('common.app.rules.flow.tcpStagesNote') }}</div>
              <template v-else>
              <div class="flow-panel-head">
                <DialogSectionHeader :title="typedStageByKey(node.key)!.title" />
                <div class="flow-panel-meta">
                  <!-- TCP（L4）拒绝=断连无拦截页：跟随策略措辞仅 HTTP 渲染面成立。
                       规则级阶段页覆盖徽标已随触发归因裁定退役。 -->
                  <StatusTag v-if="typedStageByKey(node.key)!.stage !== 2" tone="info">{{ isTcp ? t('common.app.rules.flow.interceptUnsupported') : t('common.app.rules.flow.interceptFollowsPolicy') }}</StatusTag>
                  <StatusTag v-if="!typedStageByKey(node.key)!.enabled" tone="info">{{ t('common.app.rules.common.notEnabled') }}</StatusTag>
                </div>
              </div>
              <div v-if="detailFailedSources.length > 0" class="flow-detail-line">
                {{ t('common.app.rules.flow.detailPartialFail', { names: detailFailedSources.join('、') }) }}
                <el-button link type="warning" size="small" @click="ensureDetails(true)">{{ t('common.app.rules.common.retry') }}</el-button>
              </div>
              <div v-if="statsFailed" class="flow-detail-line">
                {{ t('common.app.rules.flow.stageStatsLoadFail') }}
                <el-button link type="warning" size="small" @click="retryStageStats">{{ t('common.app.rules.common.retry') }}</el-button>
              </div>
              <div v-if="stageStatsText(typedStageByKey(node.key)!.stage)" class="flow-panel-stats">{{ stageStatsText(typedStageByKey(node.key)!.stage) }}</div>
              <!-- 阶段 2（CC 防护）没有规则级拦截计数（挑战统计为全局口径，见阶段脚注）：
                   点名本规则绑定的策略数，不让「没有数字」被读成「零拦截」 -->
              <div v-else-if="typedStageByKey(node.key)!.stage === 2" class="flow-panel-stats">{{ stagePolicyCountText(typedStageByKey(node.key)!.stage, typedStageByKey(node.key)!.groups.length) }}</div>
              <template v-if="typedStageByKey(node.key)!.enabled">
                <div
                  v-for="group in typedStageByKey(node.key)!.groups"
                  :key="group.key"
                  class="flow-policy-block"
                  :class="{ 'is-disabled': !group.enabled }"
                >
                  <div class="flow-policy-head">
                    <span class="flow-policy-order">#{{ group.order }}</span>
                    <span class="flow-policy-name" :title="group.name">{{ group.name }}</span>
                    <StatusTag v-if="policyTypeOf(group.key) === 'mixed'" tone="warning">{{ t('common.app.rules.flow.policyMixed') }}</StatusTag>
                    <StatusTag v-if="!group.enabled" tone="info">{{ t('common.app.rules.list.disabled') }}</StatusTag>
                    <el-button
                      v-if="groupHasDetails(group) || detailFailedSources.length > 0"
                      link
                      type="primary"
                      size="small"
                      class="flow-detail-toggle"
                      @click="togglePolicyDetail(typedStageByKey(node.key)!.stage, group.key)"
                    >{{ expandedPolicyKey === `${typedStageByKey(node.key)!.stage}:${group.key}` ? t('common.app.rules.flow.collapseDetails') : t('common.app.rules.flow.details') }}</el-button>
                  </div>
                  <div v-for="row in group.rows" :key="row.label" class="flow-row">
                    <span class="flow-row-label">{{ row.label }}</span>
                    <span class="flow-row-detail" :title="row.detail">{{ row.detail }}</span>
                  </div>
                  <!-- 二级明细区（懒加载附着；max-height 滚动） -->
                  <el-collapse-transition>
                    <div v-if="expandedPolicyKey === `${typedStageByKey(node.key)!.stage}:${group.key}`" class="flow-policy-details">
                      <template v-if="group.details">
                        <!-- ACL 明细=列表级汇总（2026-09-24 用户裁定）：不逐条列 IP，
                             只列内联条数+各引用名单的名称/条数（威胁库上万条逐条渲染不可行） -->
                        <template v-if="group.details.aclInlineCount || (group.details.aclLists && group.details.aclLists.length > 0)">
                          <div class="flow-detail-block-title">{{ t('common.app.rules.flow.aclListTitle', { n: (group.details.aclInlineCount ?? 0) + (group.details.aclLists ?? []).reduce((sum, l) => sum + l.count, 0) }) }}</div>
                          <div v-if="group.details.aclInlineCount" class="flow-detail-entry">
                            <span class="flow-detail-value">{{ t('common.app.rules.flow.enteredInline') }}</span>
                            <span class="flow-detail-meta">{{ t('common.app.rules.flow.countEntries', { n: group.details.aclInlineCount }) }}</span>
                          </div>
                          <div v-for="list in group.details.aclLists" :key="`acl-list:${list.name}`" class="flow-detail-entry">
                            <span class="flow-detail-value">{{ list.name }}</span>
                            <span class="flow-detail-meta">{{ t('common.app.rules.flow.countEntries', { n: list.count }) }}</span>
                          </div>
                        </template>
                        <template v-if="group.details.blacklistEntries && group.details.blacklistEntries.length > 0">
                          <!-- 遗留独立黑名单：摘要对非 deny 模式明示「N 条仍生效」，
                               明细逐条对账（不受 ACL 开关门控） -->
                          <div class="flow-detail-block-title">{{ t('common.app.rules.flow.blacklistTitle', { n: group.details.blacklistEntries.length, s: group.details.blacklistEntries.length > 200 ? t('common.app.rules.flow.showFirst200') : '' }) }}</div>
                          <div v-for="entry in group.details.blacklistEntries.slice(0, 200)" :key="`bl:${entry}`" class="flow-detail-entry">
                            <span class="flow-detail-value">{{ entry }}</span>
                          </div>
                        </template>
                        <template v-if="group.details.trustEntries">
                          <div class="flow-detail-block-title">{{ t('common.app.rules.flow.trustListTitle', { n: group.details.trustEntries.length, s: group.details.trustEntries.length > 200 ? t('common.app.rules.flow.showFirst200') : '' }) }}</div>
                          <div v-for="entry in group.details.trustEntries.slice(0, 200)" :key="`trust:${entry.value}`" class="flow-detail-entry">
                            <span class="flow-detail-value">{{ entry.value }}</span>
                            <span class="flow-detail-meta">{{ entry.source }}<template v-if="entry.remark"> · {{ entry.remark }}</template></span>
                          </div>
                        </template>
                        <template v-if="group.details.geoipRegions && group.details.geoipRegions.length > 0">
                          <div class="flow-detail-block-title">{{ t('common.app.rules.flow.geoRegionTitle', { n: group.details.geoipRegions.length }) }}</div>
                          <!-- 国家条目展示层翻译（country_names_cn 单源），
                               省份/省市联值/海外哨兵未命中回退原文；geoipRegions 值零改动 -->
                          <div class="flow-detail-chips">
                            <StatusTag v-for="region in group.details.geoipRegions" :key="region" class="flow-detail-chip" tone="info">{{ countryLabel(countryZh, region) }}</StatusTag>
                          </div>
                        </template>
                        <template v-if="group.details.customRules">
                          <div class="flow-detail-block-title">{{ t('common.app.rules.flow.customRuleTitle', { n: group.details.customRules.length }) }}</div>
                          <div v-for="rule in group.details.customRules" :key="rule.id" class="flow-detail-entry" :class="{ 'is-disabled': !rule.enabled }">
                            <span class="flow-detail-value">{{ rule.name }}<span class="flow-detail-score">{{ t('common.app.rules.flow.score', { score: rule.score }) }}</span></span>
                            <span class="flow-detail-meta">{{ rule.action === 'pass' ? t('common.app.rules.flow.actionPass') : rule.action === 'log' ? t('common.app.rules.flow.actionLog') : t('common.app.rules.flow.actionBlock') }}<template v-if="rule.targets"> · {{ rule.targets }}</template></span>
                          </div>
                        </template>
                        <template v-if="group.details.crsGroups && group.details.crsGroups.length > 0">
                          <div class="flow-detail-block-title">{{ t('common.app.rules.flow.crsGroupTitle', { n: group.details.crsGroups.length }) }}</div>
                          <div class="flow-detail-chips">
                            <StatusTag v-for="groupLabel in group.details.crsGroups" :key="groupLabel" class="flow-detail-chip" tone="info">{{ groupLabel }}</StatusTag>
                          </div>
                        </template>
                      </template>
                      <div v-else class="flow-detail-line">{{ t('common.app.rules.flow.stagePolicyNoMoreDetails') }}</div>
                    </div>
                  </el-collapse-transition>
                </div>
              </template>
              <div v-else class="flow-stage-empty">{{ t('common.app.rules.flow.stageNotEnabled') }}</div>
              <FormNote block>
                <p>{{ typedStageByKey(node.key)!.stage === 1 ? (isTcp ? TCP_STAGE1_FOOTNOTE : stage1Footnote) : t('common.app.rules.flow.stageFailStopHint', { footnote: typedStageByKey(node.key)!.footnote ? `；${typedStageByKey(node.key)!.footnote}` : '' }) }}</p>
              </FormNote>
              </template>
          </div>
        </el-collapse-transition>

        <!-- 上游信息（发给什么样的上游） -->
        <el-collapse-transition v-if="node.key === 'response-source'">
          <div v-if="activeNode === 'response-source'" class="flow-panel dialog-panel tl-panel">
            <div class="flow-panel-head">
              <DialogSectionHeader :title="t('common.app.rules.flow.upstreamTarget')" />
              <StatusTag v-if="target.health" :tone="ruleHealthSummaryTone(target.health)" class="flow-panel-meta">
                {{ t('common.app.rules.flow.healthRatio', { a: target.health.healthy, b: target.health.total }) }}
              </StatusTag>
            </div>
            <FormNote block>
              <p>{{ responseSourceLabels.join(' · ') }}</p>
              <p>{{ t('app.security.policies.responseHeaders.flowSourceNote') }}</p>
            </FormNote>
            <div v-if="!isTcp" class="flow-kv" style="margin-bottom: var(--form-row-gap);">
              <span class="flow-kv-label">{{ t('common.app.rules.wizard.backendDomain') }}</span>
              <span class="flow-kv-value">{{ target.hostHeader || t('common.app.rules.wizard.passthroughHost') }}</span>
            </div>
            <el-table v-if="target.upstreams && target.upstreams.length > 0" :data="target.upstreams" size="small" class="ds-table flow-upstream-table">
              <el-table-column :label="t('common.app.rules.common.upstream')" min-width="170">
                <template #default="{ row }"><span class="flow-upstream-addr">{{ row.host }}:{{ row.port }}</span></template>
              </el-table-column>
              <el-table-column :label="t('common.app.rules.common.protocol')" width="70">
                <template #default="{ row }"><StatusTag :tone="upstreamProtocolTone(row.protocol)">{{ (row.protocol || 'http').toUpperCase() }}</StatusTag></template>
              </el-table-column>
              <el-table-column class-name="is-num" :label="t('common.app.rules.paths.weightPercent')" width="86">
                <template #default="{ row }">{{ weightPercent(target.upstreams ?? [], row) }}</template>
              </el-table-column>
              <el-table-column class-name="is-num" prop="max_connections" :label="isTcp ? t('common.app.rules.wizard.maxConnections') : t('common.app.rules.wizard.maxRequests')" width="118">
                <template #default="{ row }">{{ row.max_connections > 0 ? row.max_connections : t('common.app.rules.flow.unlimited') }}</template>
              </el-table-column>
              <el-table-column :label="t('common.app.rules.common.status')" width="110">
                <template #default="{ row }">
                  <StatusTag :tone="upstreamStateTone(row.enabled, props.target?.upstreamHealth?.[hostPortKey(row.host, row.port)])">{{ upstreamStateText(row as Pick<RuleFlowUpstream, 'host' | 'port' | 'enabled'>) }}</StatusTag>
                </template>
              </el-table-column>
            </el-table>
            <div v-else class="flow-detail-line">{{ target.upstreamSummary }}</div>
            <!-- 路由分发明细分组：主路由+逐条路径行的健康明细（自定义路由信息唯一呈现处，
                 不再设独立流程节点）；主路由行含禁用位（主上游表上方已列全量，明细口径一致） -->
            <div v-if="target.pathRules && target.pathRules.length > 0" class="flow-route-group">
              <DialogSectionHeader :title="t('common.app.rules.flow.routing')" :description="t('common.app.rules.list.customRoutesSummary', { n: target.pathRules.length })" />
              <div class="flow-route-row">
                <span class="flow-route-match">/<em class="flow-route-type">{{ t('common.app.rules.flow.mainRoute') }}</em></span>
                <span class="flow-route-arrow">→</span>
                <span class="flow-route-targets">
                  <template v-if="target.upstreams && target.upstreams.length > 0">
                    <span v-for="u in target.upstreams" :key="`${u.host}:${u.port}`" class="flow-route-target">
                      <span class="flow-upstream-addr">{{ u.host }}:{{ u.port }}</span>
                      <StatusTag :tone="upstreamStateTone(u.enabled, props.target?.upstreamHealth?.[hostPortKey(u.host, u.port)])">{{ upstreamStateText(u) }}</StatusTag>
                    </span>
                  </template>
                  <span v-else class="flow-route-none">{{ t('common.app.rules.flow.unownedUpstream') }}</span>
                </span>
              </div>
              <div v-for="pr in target.pathRules" :key="`${pr.match_type}:${pr.path}`" class="flow-route-row">
                <span class="flow-route-match">{{ pr.path }}<em class="flow-route-type">{{ pathMatchLabel(pr.match_type) }}</em></span>
                <span class="flow-route-arrow">→</span>
                <span class="flow-route-targets">
                  <template v-if="pr.response_mode === 'static'">
                    <span class="flow-route-target">
                      <StatusTag tone="success">{{ t('common.app.rules.flow.staticReturnTag') }}</StatusTag>
                      <span class="flow-upstream-addr">{{ t('common.app.rules.flow.statusCodeValue', { code: pr.response_status || 200 }) }}</span>
                    </span>
                  </template>
                  <template v-else-if="pr.response_mode === 'redirect'">
                    <span class="flow-route-target">
                      <StatusTag tone="warning">301</StatusTag>
                      <span class="flow-upstream-addr">{{ pr.redirect_to || '-' }}</span>
                    </span>
                  </template>
                  <template v-else-if="pr.upstreams === null">
                    <span class="flow-route-target">
                      <StatusTag tone="info">{{ t('common.app.rules.flow.followMainUpstreamTag') }}</StatusTag>
                    </span>
                    <template v-if="target.upstreams && target.upstreams.length > 0">
                      <span v-for="u in target.upstreams" :key="`${pr.path}-default-${u.host}:${u.port}`" class="flow-route-target">
                        <span class="flow-upstream-addr">{{ u.host }}:{{ u.port }}</span>
                        <StatusTag :tone="upstreamStateTone(u.enabled, props.target?.upstreamHealth?.[hostPortKey(u.host, u.port)])">{{ upstreamStateText(u) }}</StatusTag>
                      </span>
                    </template>
                    <span v-else class="flow-route-none">{{ t('common.app.rules.flow.unownedUpstream') }}</span>
                  </template>
                  <template v-else-if="enabledPathUpstreams(pr).length > 0">
                    <span v-for="u in enabledPathUpstreams(pr)" :key="`${u.host}:${u.port}`" class="flow-route-target">
                      <span class="flow-upstream-addr">{{ u.host }}:{{ u.port }}</span>
                      <StatusTag :tone="upstreamStateTone(u.enabled, props.target?.upstreamHealth?.[hostPortKey(u.host, u.port)])">{{ upstreamStateText(u) }}</StatusTag>
                    </span>
                  </template>
                  <span v-else class="flow-route-none">{{ t('common.app.rules.flow.noEnabledUpstreams') }}</span>
                </span>
              </div>
            </div>
            <div class="info-note-bar"><span class="info-note-desc">{{ t('common.app.rules.flow.healthNote', { healthy: target.health?.healthy ?? 0, total: target.health?.total ?? 0 }) }}</span></div>
          </div>
        </el-collapse-transition>

        <el-collapse-transition v-if="node.key === 'response-headers'">
          <div v-if="activeNode === 'response-headers'" class="flow-panel dialog-panel tl-panel">
            <DialogSectionHeader :title="t('app.security.policies.responseHeaders.flowHeaders')" />
            <FormNote block>
              <p>{{ t('app.security.policies.responseHeaders.flowHeadersNote') }}</p>
              <p>{{ t('app.security.policies.responseHeaders.flowTrustRequestNote') }}</p>
            </FormNote>
            <div v-if="responsePolicies.length === 0" class="flow-stage-empty">{{ t('app.security.policies.responseHeaders.flowNoPolicy') }}</div>
            <div v-for="policy in responsePolicies" :key="policy.id" class="flow-policy-block" :class="{ 'is-disabled': !policy.enabled }">
              <div class="flow-policy-head">
                <span class="flow-policy-name">{{ defaultPresetRowLabel(policy, 'name', t) }}</span>
                <StatusTag :tone="boolTone(policy.enabled)">{{ policy.enabled ? t('common.app.rules.common.enable') : t('common.app.rules.list.disabled') }}</StatusTag>
              </div>
              <div v-for="header in responseHeaderPreviewRows(policy)" :key="`${policy.id}:${header.name}`" class="flow-row">
                <span class="flow-row-label">{{ header.name }}</span>
                <span class="flow-row-detail" :title="header.status === 'unmanaged' ? t('app.security.policies.responseHeaders.previewUnmanaged') : header.value">
                  {{ header.status === 'unmanaged' ? t('app.security.policies.responseHeaders.previewUnmanaged') : header.value }}
                </span>
              </div>
            </div>
          </div>
        </el-collapse-transition>

        <el-collapse-transition v-if="node.key === 'client'">
          <div v-if="activeNode === 'client'" class="flow-panel dialog-panel tl-panel">
            <DialogSectionHeader :title="t('app.security.policies.responseHeaders.flowClient')" />
            <FormNote block><p>{{ t('app.security.policies.responseHeaders.flowClientNote') }}</p></FormNote>
          </div>
        </el-collapse-transition>
          </div>
        </div>
      </template>
    </div>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { Connection, CircleCheck, Key, Odometer, Aim, TopRight, Lock } from '@element-plus/icons-vue'

import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import { request } from '@/utils/api'
import { formatDate } from '@/utils/date'
import type { APIResponse } from '@/types'
import type { RuleFlowPathRule } from '@/types/rules'
import { hostPortKey } from '@/utils/upstreamKeys'
import { certExpiryConclusion } from '@/utils/certExpiry'
import { weightPercent } from '@/utils/upstreamWeights'
import { STAGE_TITLES, attachStageDetails, hasTrustDetectionBinding, inferPolicyType, mergeIpEntries, parseIPList, parseRefIds, stage1FootnoteText, stageSubLabel, trustHitMode } from '@/utils/securityStages'
import { stageCountChip, stageCountSummary, stagePolicyCountText, stageTimingChip, type RuleStageCounts } from '@/utils/ruleStageStats'
import { fetchAllCrsRuleFiles } from '@/utils/crsRuleFiles'
import { useCountryNamesCn, countryLabel } from '@/composables/useCountryNamesCn'
import type {
  CrsRuleFileOption,
  RuleFlowTarget,
  RuleFlowUpstream,
  RuleStageModel,
  SecurityStageCustomRule,
  SecurityStageIPList,
  SecurityStagePolicy,
  SecurityStagePolicyDetail,
  StageGroup,
  StagePolicyGroup,
} from '@/utils/securityStages'
import { useI18n } from 'vue-i18n'
import StatusTag from '@/components/common/StatusTag.vue'
import FormNote from '@/components/common/FormNote.vue'
import { boolTone, ruleHealthSummaryTone, upstreamProtocolTone, upstreamStateTone } from '@/utils/statusTone'
import { responseHeaderPreviewRows } from '@/utils/responseHeadersPolicy'
import { defaultPresetRowLabel } from '@/utils/defaultPresets'
import { hasOwn } from '@/utils/hasOwn'
import { toast } from '@/utils/feedback'

const { t } = useI18n()

const props = defineProps<{
  modelValue: boolean
  target: RuleFlowTarget | null
  model: RuleStageModel | null
  policies: readonly SecurityStagePolicy[]
  ipLists: readonly SecurityStageIPList[]
}>()
const emit = defineEmits<{ 'update:modelValue': [value: boolean] }>()

const isTcp = computed(() => props.target?.protocol === 'tcp')
// 海外国家中文映射（模块级缓存，setup 期触发一次拉取；模板
// 读 ref 自动解包并注册响应依赖）。
const countryZh = useCountryNamesCn()
const protocolLabel = computed(() => {
  if (!props.target) return '-'
  if (props.target.protocol === 'tcp') return 'TCP'
  return props.target.enableTls ? 'HTTPS' : 'HTTP'
})

interface FlowCertInfo {
  source: string
  domains: string
  issuer: string
  not_before: string
  not_after: string
  days_remaining: number
  status: string
  error?: string
}

const stats = ref<RuleStageCounts | null>(null)
const statsSettled = ref(false)
// 计数取数失败位：与「加载中」由 statsSettled 区分，与「成功但载荷为空」由本位
// 区分——原实现两条失败形态都压成 stats=null 渲染固定 '—'，读者无法分辨
// 「请求失败（可重试）」与「计数确为 0」。
const statsFailed = ref(false)
const certInfo = ref<FlowCertInfo | null>(null)
// cert-info 拉取失败位：失败与「后端无可展示证书」必须区分——原实现两者共用
// certInfo=null，弹框会把一次 5xx/超时读成「规则禁用或证书未就绪」的业务结论。
const certFailed = ref(false)
const certLoading = ref(false)
let statsSeq = 0
// 证书拉取用独立序列计数器：与 statsSeq 共用时，TLS 规则的 cert-info 请求
// ++ 会让先发的 stage-stats 响应 seq 失配被丢弃、statsSettled 恒 false——
// 阶段计数 chip 在 TLS 规则上永不渲染（2026-09-21 生产报障根因）
let certSeq = 0
// 明细拉取会话序号：弹框每次打开自增，使上一会话在途明细续体落地前失配被弃
// （A→B 快速切换后，A 的明细数据不得附着到 B 的模型、也不得置位 detailsAttached
// 把 B 锁死在「明细按钮缺失且不可重试」状态）
let detailsSeq = 0

// 打开即见接入信息（用户裁定：默认选中「接入」，非空白）
const activeNode = ref('access')

// ── 明细懒加载（决策 C：现有只读端点前端拼装）——阶段面板首次选中时拉取三源并附着 ──
const detailLoading = ref(false)
const detailsAttached = ref(false)
// 每源失败位：部分失败不得被读成「该策略确无明细」——面板内显式降级说明。
const detailFailedSources = ref<string[]>([])
const fullPolicies = ref<Map<number, SecurityStagePolicyDetail>>(new Map())
// 引用名单条目按需缓存（2026-09-24：列表载荷不再内联 entries——大名单
// 460KB/行；明细展开时按引用 id 拉 GET /security/ip-lists/:id）
const ipListEntryCache = ref<Map<number, Array<{ value: string; remark?: string }>>>(new Map())
// 富化名单视图 = 摘要列表 + 已拉取条目的覆盖层（attachStageDetails/stageZero 组级 preview 消费）
const enrichedIpLists = computed(() => props.ipLists.map((l) =>
  ipListEntryCache.value.has(l.id) ? { ...l, entries: ipListEntryCache.value.get(l.id) } : l,
))
const customRules = ref<SecurityStageCustomRule[]>([])
const crsFiles = ref<CrsRuleFileOption[]>([])
const expandedPolicyKey = ref('')

const displayModel = computed<RuleStageModel | null>(() => {
  if (!props.model) return null
  if (!detailsAttached.value) return props.model
  return attachStageDetails(props.model, {
    policies: props.policies,
    ipLists: enrichedIpLists.value,
    sources: { fullPolicies: fullPolicies.value, customRules: customRules.value, crsFiles: crsFiles.value },
  })
})

// 阶段 0 卡与 1/2/3 同构恒出（未绑定信任策略=灰态「未启用」，面板显示未启用说明）。
// 组级 preview 在此预聚合：原实现模板每行 3 次调用 trustPreview、每次全量
// find+parse+merge；现随 displayModel/策略/名单缓存变化每组计算一次，模板直读。
type StageZeroGroup = StagePolicyGroup & { preview: string }
type StageZeroPanel = Omit<StageGroup, 'groups'> & { groups: StageZeroGroup[] }
const stageZero = computed<StageZeroPanel | undefined>(() => {
  const stage = displayModel.value?.stages.find((s) => s.stage === 0 && s.enabled)
  if (!stage) return undefined
  // 阶段 0 概览：信任条目前两条预览（内联∪引用合并口径）
  const groups = stage.groups.map((group): StageZeroGroup => {
    const policy = props.policies.find((p) => p.id === group.key)
    if (!policy) return { ...group, preview: '' }
    const entries = mergeIpEntries(enrichedIpLists.value, parseIPList(policy.ip_whitelist), parseRefIds(policy.ip_whitelist_refs))
    if (entries.length === 0) return { ...group, preview: '' }
    const head = entries.slice(0, 2).join('、')
    return { ...group, preview: entries.length > 2 ? t('common.app.rules.msgs.andMore', { head: head }) : head }
  })
  return { ...stage, groups }
})
const typedStagePanels = computed<StageGroup[]>(() => (displayModel.value?.stages ?? []).filter((s) => s.stage !== 0))
const typedStageByKey = (key: string): StageGroup | undefined => typedStagePanels.value.find((s) => `stage${s.stage}` === key)

const responsePolicies = computed(() => {
  const ids = new Set(props.model?.responsePolicyIds ?? [])
  return props.policies.filter((policy) => ids.has(policy.id))
})
const activeResponsePolicies = computed(() => responsePolicies.value.filter((policy) => policy.enabled))

type ResponseSourceKind = 'upstream' | 'static' | 'redirect' | 'forwardAuth' | 'cc' | 'blockPage'
const responseSourceKinds = computed<ResponseSourceKind[]>(() => {
  const target = props.target
  if (!target) return []
  const kinds: ResponseSourceKind[] = []
  const add = (kind: ResponseSourceKind): void => { if (!kinds.includes(kind)) kinds.push(kind) }
  if (target.forwardAuth?.enabled) add('forwardAuth')
  if (target.responseSource?.mode === 'static') add('static')
  else if (target.responseSource?.mode === 'redirect') add('redirect')
  else add('upstream')
  for (const path of target.pathRules ?? []) {
    if (path.response_mode === 'static') add('static')
    else if (path.response_mode === 'redirect') add('redirect')
    else add('upstream')
  }
  const stages = displayModel.value?.stages ?? []
  if (stages.some((stage) => stage.stage === 2 && stage.enabled)) add('cc')
  if (stages.some((stage) => stage.stage !== 0 && stage.enabled)) add('blockPage')
  return kinds
})
const responseSourceLabelKeys: Record<ResponseSourceKind, string> = {
  upstream: 'flowSourceUpstream',
  static: 'flowSourceStatic',
  redirect: 'flowSourceRedirect',
  forwardAuth: 'flowSourceForwardAuth',
  cc: 'flowSourceCc',
  blockPage: 'flowSourceBlockPage',
}
const responseSourceLabels = computed(() => responseSourceKinds.value.map((kind) => t(`app.security.policies.responseHeaders.${hasOwn(responseSourceLabelKeys, kind) ? responseSourceLabelKeys[kind] : 'flowSourceUpstream'}`)))
const responseSourceSubtitle = computed(() => responseSourceLabels.value.join(' · ') || t('app.security.policies.responseHeaders.flowSourceUpstream'))
const responseHeadersSubtitle = computed(() => {
  if (responsePolicies.value.length === 0) return t('app.security.policies.responseHeaders.flowNoPolicy')
  const first = activeResponsePolicies.value[0]
  if (!first) return t('common.app.rules.list.disabled')
  return t('app.security.policies.responseHeaders.flowManagedBy', { name: defaultPresetRowLabel(first, 'name', t) })
})

// 阶段 0 导航副标题按该规则 stage0 策略的实际信任命中模式聚合：全直通/全保留检测/混合
const stageZeroSubtitle = computed(() => {
  if (!stageZero.value) return ''
  const states = stageZero.value.groups.map((g) => {
    const policy = props.policies.find((p) => p.id === g.key)
    return trustHitMode(policy?.policy_type, policy?.trust_detection) === 'detection'
  })
  // 空数组时 every(Boolean) 恒真会误报「保留检测记录」：阶段 0 已启用但未绑定
  // 任何名单/策略时，副标题按「未启用」呈现（不暗示存在检测保留语义）。
  if (states.length === 0) return t('common.app.rules.common.notEnabled')
  if (states.every(Boolean)) return t('common.app.rules.flow.keepDetectRecords')
  if (states.every((v) => !v)) return t('common.app.rules.flow.passthrough')
  return t('common.app.rules.flow.passthroughDetect')
})

const policyTypeOf = (policyId: number) =>
  inferPolicyType(props.policies.find((p) => p.id === policyId) ?? { has_ip_control: false, has_custom_rules: false })

const groupHasDetails = (group: StagePolicyGroup): boolean => {
  const d = group.details
  if (!d) return false
  return (d.aclInlineCount ?? 0) > 0 || (d.aclLists?.length ?? 0) > 0
    || (d.blacklistEntries?.length ?? 0) > 0
    || (d.trustEntries?.length ?? 0) > 0
    || (d.geoipRegions?.length ?? 0) > 0
    || (d.customRules?.length ?? 0) > 0
    || (d.crsGroups?.length ?? 0) > 0
}

// CRS 文件清单全量分页取回走 utils/crsRuleFiles 单源（策略页同实现）。
const ensureDetails = async (force = false): Promise<void> => {
  // force=用户点「重试」：即使已附着（部分源失败）也重拉；在途请求不叠加。
  if (detailLoading.value) return
  if (detailsAttached.value && !force) return
  const seq = ++detailsSeq
  detailFailedSources.value = []
  detailLoading.value = true
  try {
    const caddyId = props.target?.caddyId
    const [policyRes, customRes, crsRes] = await Promise.allSettled([
      caddyId
        ? request.get<APIResponse<SecurityStagePolicyDetail[]>>(`/security/rules/${encodeURIComponent(caddyId)}/policy`, { silent: true })
        : Promise.resolve<APIResponse<SecurityStagePolicyDetail[]>>({ code: 0, data: [] }),
      request.get<APIResponse<SecurityStageCustomRule[]>>('/security/custom-rules', { silent: true }),
      // 全量分页取回（组名映射不再因超页宽静默降级为裸组码）
      fetchAllCrsRuleFiles(),
    ])
    // 续体落地前校验会话序号：弹框已切换（onDialogOpen ++）或更新一次拉取已发起
    // 时丢弃过期结果，避免旧会话数据附着或抢置 detailsAttached
    if (seq !== detailsSeq) return
    const failedSources: string[] = []
    if (policyRes.status === 'fulfilled') {
      fullPolicies.value = new Map((policyRes.value.data ?? []).map((p) => [p.id, p]))
    } else failedSources.push(t('common.app.rules.flow.sourcePolicyDetails'))
    if (customRes.status === 'fulfilled') customRules.value = customRes.value.data ?? []
    else failedSources.push(t('common.app.rules.flow.sourceCustomRules'))
    if (crsRes.status === 'fulfilled') crsFiles.value = crsRes.value
    else failedSources.push(t('common.app.rules.wizard.crsRuleGroups'))
    // 引用名单条目：仅信任名单引用需条目值（阶段 0 明细逐条展示）；
    // ACL 明细为列表级汇总（名称+entry_count），不拉条目
    const refIds = new Set<number>()
    const boundTrustPolicyIds = new Set(
      props.model?.stages.find((stage) => stage.stage === 0)?.groups.map((group) => group.key) ?? [],
    )
    for (const pol of props.policies) {
      if (!boundTrustPolicyIds.has(pol.id)) continue
      for (const id of parseRefIds(pol.ip_whitelist_refs)) refIds.add(id)
    }
    const missing = [...refIds].filter((id) => !ipListEntryCache.value.has(id))
    if (missing.length > 0) {
      const listRes = await Promise.allSettled(
        missing.map((id) => request.get<APIResponse<{ id: number; entries?: Array<{ value: string; remark?: string }> }>>(`/security/ip-lists/${id}`, { silent: true })),
      )
      if (seq !== detailsSeq) return
      const cache = new Map(ipListEntryCache.value)
      let entriesFailed = false
      listRes.forEach((r, i) => {
        if (r.status === 'fulfilled' && r.value.data) cache.set(missing[i], r.value.data.entries ?? [])
        else if (r.status === 'rejected') entriesFailed = true
      })
      ipListEntryCache.value = cache
      // 名单条目失败不得静默——阶段 0 信任预览/明细会因此缺条目
      if (entriesFailed) failedSources.push(t('common.app.rules.flow.listEntriesRef'))
    }
    // 三端点全部 rejected 时不置 detailsAttached——原无条件置位会把弹框
    // 锁死在「明细按钮缺失且不可重试」且 silent 请求零反馈；保持可重试（下次点击
    // 重新拉取）并显式提示一次；部分成功仍置 attached（可用数据降级展示，保持现状语义）
    if (policyRes.status === 'rejected' && customRes.status === 'rejected' && crsRes.status === 'rejected') {
      // 全源失败同样保留失败位：面板级说明与「明细」按钮据此恒可见（可重试）。
      detailFailedSources.value = failedSources
      toast.warning(t('common.app.rules.msgs.detailsLoadFail'))
      return
    }
    detailFailedSources.value = failedSources
    // 部分失败：可用数据降级展示但显式提示——否则故障被读成「确无明细」业务结论
    if (failedSources.length > 0) toast.warning(t('common.app.rules.flow.partialDetailsLoadFail'))
    detailsAttached.value = true
  } finally {
    // 失配会话不回落 detailLoading——现行会话（重置区或新一次拉取）自行管理该锁
    if (seq === detailsSeq) detailLoading.value = false
  }
}

const togglePolicyDetail = (stage: 0 | 1 | 2 | 3, policyId: number): void => {
  const key = `${stage}:${policyId}`
  expandedPolicyKey.value = expandedPolicyKey.value === key ? '' : key
}

const toggleNode = (key: string): void => {
  // 卡片对读屏声明 aria-expanded，必须是真 toggle：再次点击同一环节收起面板
  //（原实现恒赋值 → 承诺可折叠却无法收起，键盘与指针用户同受影响）。
  if (activeNode.value === key) {
    activeNode.value = ''
    expandedPolicyKey.value = ''
    return
  }
  activeNode.value = key
  expandedPolicyKey.value = ''
  // 阶段面板首次选中触发明细拉取（接入/上游面板无明细）
  if (key.startsWith('stage')) void ensureDetails()
}

// 上游行状态：禁用优先；有逐上游快照按快照（healthy/degraded/unknown），无快照回落启用态口径。
// 「启用·待观测」：unknown = 尚无真实流量经该上游，被动熔断无样本可判——属数据可用性
// 而非健康异常（2026-09-21 用户问询口径）；触发过流量后被动熔断数据到位即转「健康/异常」。
// 参数取结构子集（host/port/enabled）——主上游表行与上游面板路由分发分组行共用
const upstreamStateText = (row: Pick<RuleFlowUpstream, 'host' | 'port' | 'enabled'>): string => {
  if (!row.enabled) return t('common.app.rules.common.disable')
  const snapshot = props.target?.upstreamHealth?.[hostPortKey(row.host, row.port)]
  if (!snapshot || snapshot.unknown) return t('common.app.rules.list.enabledPending')
  if (snapshot.degraded) return t('common.app.rules.common.degraded')
  return snapshot.healthy ? t('common.app.rules.common.health') : t('common.app.rules.common.unhealthy')
}
// 自定义路由路径行辅助（上游面板路由分发明细分组共用）
const enabledPathUpstreams = (pr: RuleFlowPathRule): Array<{ host: string; port: number; enabled: boolean }> =>
  pr.upstreams?.filter((u) => u.enabled) ?? []


const pathMatchLabel = (matchType: string): string => (matchType === 'exact' ? t('common.app.rules.common.exact') : t('common.app.rules.common.prefix'))

// 计数 chip / 面板统计行：口径单源在 utils/ruleStageStats（形态区分与未归因桶
// 披露均在那里实现并有行为测试）；此处只负责「本弹框是否具备取数前提」。
const countsView = (): { settled: boolean; failed: boolean } => ({ settled: statsSettled.value, failed: statsFailed.value })

const stageChip = (stage: 1 | 2 | 3): { chip?: string; caption?: string } => {
  if (!props.target?.caddyId || isTcp.value) return {}
  return stageCountChip(stage, stats.value, countsView())
}

const stageStatsText = (stage: 0 | 1 | 2 | 3): string => {
  if (!props.target?.caddyId || isTcp.value) return ''
  return stageCountSummary(stage, stats.value, countsView())
}

// 时间线耗时角标：取数失败时同样不出（不把失败说成「无采样」）。
const stageTimingLabel = (stage: 1 | 3): string => {
  if (isTcp.value || statsFailed.value) return ''
  return stageTimingChip(stage, stats.value)
}

interface FlowNode {
  key: string
  title: string
  subtitle: string
  tone: 'blue' | 'green' | 'primary' | 'orange' | 'red'
  icon: typeof Connection
  disabled?: boolean
  chip?: string
  chipCaption?: string
  timing?: string
}

const flowNodes = computed<FlowNode[]>(() => {
  const target = props.target
  if (!target) return []
  const access: FlowNode = { key: 'access', title: t('common.app.rules.flow.nodeAccess'), subtitle: t('common.app.rules.list.protocolPort', { protocol: protocolLabel.value, port: target.listenPort }), tone: 'primary', icon: Connection }
  const responseSource: FlowNode = { key: 'response-source', title: t('app.security.policies.responseHeaders.flowSource'), subtitle: isTcp.value ? target.upstreamSummary : responseSourceSubtitle.value, tone: 'primary', icon: TopRight }
  if (isTcp.value) {
    // TCP（L4）阶段 0/1 放开：节点与 HTTP 同构（同图标/色阶/灰态语义）；
    // 阶段 2/3 恒出但灰态「不适用」——L4 无 CC 防护/WAF 引擎面（绑定侧已拒绝此类策略）。
    const s1 = typedStagePanels.value.find((s) => s.stage === 1)
    return [
      access,
      { key: 'stage0', title: STAGE_TITLES[0], subtitle: stageZero.value ? stageZeroSubtitle.value : t('common.app.rules.common.notEnabled'), tone: 'green', icon: CircleCheck, disabled: !stageZero.value },
      { key: 'stage1', title: STAGE_TITLES[1], subtitle: s1?.enabled ? t('common.app.rules.flow.hitDisconnectSubtitle') : t('common.app.rules.common.notEnabled'), tone: 'blue', icon: Key, disabled: !s1?.enabled },
      { key: 'stage2', title: STAGE_TITLES[2], subtitle: t('common.app.rules.flow.tcpNotApplicable'), tone: 'orange', icon: Odometer, disabled: true },
      { key: 'stage3', title: STAGE_TITLES[3], subtitle: t('common.app.rules.flow.tcpNotApplicable'), tone: 'red', icon: Aim, disabled: true },
      responseSource,
    ]
  }
  const nodes: FlowNode[] = [access]
  // 阶段 0 与 1/2/3 同构恒出：未绑定信任策略时灰态「未启用」（用户裁定 2026-09-21——
  // 流程图必须完整呈现五个环节，缺环节比灰态更误导）
  nodes.push({
    key: 'stage0',
    title: STAGE_TITLES[0],
    subtitle: stageZero.value ? stageZeroSubtitle.value : t('common.app.rules.common.notEnabled'),
    tone: 'green',
    icon: CircleCheck,
    disabled: !stageZero.value,
  })
  for (const stage of typedStagePanels.value) {
    const stageNo = stage.stage as 1 | 2 | 3
    const { chip, caption } = stageChip(stageNo)
    nodes.push({
      key: `stage${stage.stage}`,
      title: STAGE_TITLES[stage.stage as 0 | 1 | 2 | 3],
      subtitle: stage.enabled ? stageSub(stageNo) : t('common.app.rules.common.notEnabled'),
      tone: stageNo === 1 ? 'blue' : stageNo === 2 ? 'orange' : 'red',
      icon: stageNo === 1 ? Key : stageNo === 2 ? Odometer : Aim,
      disabled: !stage.enabled,
      chip,
      chipCaption: caption,
      // 平均处理耗时 chip:阶段 1=预检段(信任+IP ACL 共用),阶段 3=内容防护(WAF)段;
      // 阶段 2（CC 防护）不挂（挑战由 lb_human 独立响应，无本段采样）;无样本或取数失败不挂——不误导。
      timing: (stageNo === 1 ? stageTimingLabel(1) : stageNo === 3 ? stageTimingLabel(3) : '') || undefined,
    })
  }
  nodes.push(responseSource, {
    key: 'response-headers',
    title: t('app.security.policies.responseHeaders.flowHeaders'),
    subtitle: responseHeadersSubtitle.value,
    tone: 'blue',
    icon: Lock,
    disabled: activeResponsePolicies.value.length === 0,
  }, {
    key: 'client',
    title: t('app.security.policies.responseHeaders.flowClient'),
    subtitle: t('app.security.policies.responseHeaders.flowClientNote'),
    tone: 'green',
    icon: CircleCheck,
  })
  return nodes
})

// 阶段 1 脚注：合并预检真实链序由
// securityStages.stage1FootnoteText 单源给出（信任（阶段 0）→ 黑名单 →
// 遗留黑名单 → 白名单外拒绝 → 爬虫校验 → 地域拦截；stage0 信任命中跳过本段
// 与全部安全阶段，由独立轻量检测事务记录；mixed 等其他类型为引擎内检测
// 降级、不跳段）；原实现漏列遗留黑名单（id:4 仍由 security.go 发射）与
// v2.3.8 爬虫校验。
const stage1Footnote = computed(() => {
  // 按本规则实际绑定链判定（model.stages[0] 的 group 键 = 绑定策略 id）：
  // 按全部策略判定会在「本规则未绑 stage0、但别处存在保留检测策略」时误称
  // 本规则存在检测降级路径。降级判定与阶段 0 模式行同源
  // （hasTrustDetectionBinding → trustHitMode）：mixed 存量信任在引擎侧同样
  // 恒 DetectionOnly，不能退回 policy_type === 'stage0' 等值判断。
  const boundIds = new Set(props.model?.stages.find((stage) => stage.stage === 0)?.groups.map((group) => group.key) ?? [])
  return stage1FootnoteText(hasTrustDetectionBinding(boundIds, props.policies))
})

const stageSub = (stage: 1 | 2 | 3): string => stageSubLabel(stage)

// TCP 规则阶段 1 脚注：L4 无 HTTP 拦截页/状态码面——拒绝动作是断连（close），
// 不是 403；替换 HTTP 版 stage1Footnote（预检链序文案对 TCP 不适用）。
const TCP_STAGE1_FOOTNOTE = t('common.app.rules.flow.tcpStage1Footnote')

// 计数取数（弹框打开与面板「重试」共用）：失败置 statsFailed，使「请求失败」
// 与「成功但载荷为空」可区分（此前两者同落 stats=null，统一渲染成 '—'）。
// 序号守卫丢弃过期响应——弹框快速切换规则时旧规则计数不得写进新会话。
const loadStageStats = (caddyId: string): void => {
  const seq = ++statsSeq
  statsFailed.value = false
  stats.value = null
  statsSettled.value = false
  request.get<APIResponse<RuleStageCounts>>(`/security/rules/${encodeURIComponent(caddyId)}/stage-stats`, { silent: true })
    .then((res) => { if (seq === statsSeq) stats.value = res.data ?? null })
    .catch(() => {
      if (seq !== statsSeq) return
      stats.value = null
      statsFailed.value = true
    })
    .finally(() => { if (seq === statsSeq) statsSettled.value = true })
}

const retryStageStats = (): void => {
  const caddyId = props.target?.caddyId
  if (!caddyId || isTcp.value) return
  loadStageStats(caddyId)
}

const onDialogOpen = (): void => {
  activeNode.value = 'access'
  expandedPolicyKey.value = ''
  stats.value = null
  statsSettled.value = false
  statsFailed.value = false
  certInfo.value = null
  certFailed.value = false
  certLoading.value = false
  // 明细缓存随弹框会话重置（规则绑定/策略内容可能已在页间变更）；序号自增使
  // 上一会话在途明细续体失配（修复 A→B 快速切换后 B 明细被 A 续体占死/残留）
  detailsSeq++
  // 证书序号同样无条件自增：打开非 TLS/TCP 规则时不走证书分支，若只在那条
  // 分支里自增，上一会话（TLS 规则）在途的 cert-info 响应会通过 seq 校验写回
  // 旧规则证书（当前模板以 enableTls 门控渲染，故不可见；但属状态污染型回归）。
  certSeq++
  // 统计序号同样无条件推进：TCP 与无 caddyId 早退不拉 stage-stats，若只在 HTTP
  // 分支自增，上一会话在途响应会通过 seq 校验把旧规则计数写进新会话。
  statsSeq++
  detailLoading.value = false
  detailsAttached.value = false
  detailFailedSources.value = []
  fullPolicies.value = new Map()
  customRules.value = []
  crsFiles.value = []
  ipListEntryCache.value = new Map() // 引用名单条目缓存同重置（页间编辑名单后不再显示旧条目）
  const caddyId = props.target?.caddyId
  if (!caddyId) {
    statsSettled.value = true
    return
  }
  if (!isTcp.value) {
    loadStageStats(caddyId)
  } else {
    statsSettled.value = true
  }
  // TLS 启用时拉取证书信息（接入卡富化）；失败与「无可展示证书」区分开
  if (props.target?.enableTls && !isTcp.value) {
    loadCertInfo(caddyId)
  }
}

// 证书信息加载：失败置 certFailed（面板给「加载失败 + 重试」），成功但无数据
// 才落到「规则禁用或证书未就绪」。certSeq 守卫丢弃过期响应（同 cert-info 独立
// 计数器理由见上方注释）。
const loadCertInfo = (caddyId: string): void => {
  const seq = ++certSeq
  certLoading.value = true
  certFailed.value = false
  request.get<APIResponse<FlowCertInfo>>(`/rules/${encodeURIComponent(caddyId)}/cert-info`, { silent: true })
    .then((res) => { if (seq === certSeq) certInfo.value = res.data ?? null })
    .catch(() => {
      if (seq !== certSeq) return
      certInfo.value = null
      certFailed.value = true
    })
    .finally(() => { if (seq === certSeq) certLoading.value = false })
}

const retryCertInfo = (): void => {
  const caddyId = props.target?.caddyId
  if (!caddyId || certLoading.value) return
  loadCertInfo(caddyId)
}
</script>

<style scoped>
.flow-body { display: flex; flex-direction: column; gap: 0; }

/* 头部协议徽标：HTTP 蓝（el-tag primary）/ TCP 青（全局 proto-tcp-tag 单源） */
.flow-header { display: flex; align-items: center; gap: 12px; }
.flow-proto-badge { flex-shrink: 0; }

/* ── 纵向时间线：图标圆点 + 阶段色阶 + 竖向连接线流动粒子 + 错峰进场 ── */
@keyframes tl-row-in {
  from { opacity: 0; transform: translateX(-8px); }
  to { opacity: 1; transform: none; }
}
@keyframes tl-flow-down {
  from { background-position-y: 0; }
  to { background-position-y: 12px; }
}
.tl-row { display: flex; align-items: stretch; gap: 12px; animation: tl-row-in 0.35s ease both; }
.tl-rail { display: flex; flex-direction: column; align-items: center; flex: 0 0 28px; }
.tl-dot {
  flex: 0 0 auto;
  width: 28px;
  height: 28px;
  border-radius: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--surface-card);
  box-shadow: 0 0 0 3px var(--el-color-primary-light-9);
}
.tl-dot--primary { background: var(--el-color-primary-dark-2); }
.tl-dot--green { background: var(--el-color-success); }
.tl-dot--blue { background: var(--el-color-primary); }
.tl-dot--orange { background: var(--el-color-warning); }
.tl-dot--red { background: var(--el-color-danger); }
.tl-row.is-off .tl-dot { background: var(--text-muted); box-shadow: 0 0 0 3px var(--surface-hover); }
.tl-line {
  flex: 1 1 auto;
  width: 2px;
  min-height: 12px;
  margin: 2px 0;
  background-image: repeating-linear-gradient(180deg, var(--el-color-primary) 0 3px, transparent 3px 12px);
  background-size: 2px 12px;
  animation: tl-flow-down 0.7s linear infinite;
}
.tl-card {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  margin-bottom: 16px;
  padding: 12px 16px;
  background: var(--surface-card);
  border: 1px solid var(--border);
  box-shadow: var(--el-box-shadow-light);
  cursor: pointer;
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
  font-family: inherit;
  text-align: left;
}
.tl-card:hover { border-color: var(--el-color-primary-light-5); box-shadow: var(--el-box-shadow); }
.tl-card.is-active { border-color: var(--el-color-primary); box-shadow: 0 0 0 2px var(--el-color-primary-light-8); }
.tl-row.is-off .tl-card { background: var(--surface-stripe); box-shadow: none; }
.tl-row.is-off .tl-title,
.tl-row.is-off .tl-sub { color: var(--text-muted); }
.tl-card-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.tl-title { font-size: 14px; font-weight: 600; color: var(--text-primary); }
.tl-chip {
  font-style: normal;
  font-size: 11px;
  color: var(--el-color-primary-dark-2);
  padding: 1px 8px;
  white-space: nowrap;
}
.tl-chip-caption { font-style: normal; color: var(--text-muted); margin-left: 4px; }
.tl-chip--timing {
  background: color-mix(in srgb, var(--el-color-success) 10%, transparent);
  color: var(--el-color-success);
  font-variant-numeric: tabular-nums;
}
.tl-sub { font-size: 12px; color: var(--text-secondary); }

/* 卡片+面板同列容器：面板展开时整行撑高，轨道连接线随之连续（用户报告：面板
   在行间时连接线断开——面板必须是行内成员才能让 flex 轨道线贯穿） */
.tl-main { flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; }
/* 选中节点下方展开面板（与卡片同列，负顶边距吸收卡片下间距） */
.tl-panel { margin: 0px 0 16px 0; }

/* ── 信息区：定义列表双列栅格 + 字级层次 ── */
.flow-panel-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.flow-panel-meta { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }
.flow-panel-stats { font-size: 12px; color: var(--el-color-primary-dark-2); margin-bottom: 8px; }
.flow-kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: var(--sp-8) var(--sp-24); }
.flow-kv { display: flex; align-items: baseline; gap: var(--sp-12); font-size: var(--fs-body); line-height: 1.8; min-width: 0; }
.flow-kv--wide { grid-column: 1 / -1; }
/* 标签列定宽（DS-NT-10）：所有行标签起点对齐、值列起点对齐；长文案整词换行，
   不再随标签长短左右漂移（英文长标签曾在 72px 档折成两行且与短标签错位）。 */
.flow-kv-label { color: var(--text-secondary); flex: 0 0 var(--kv-label-w); word-break: keep-all; overflow-wrap: break-word; }
.flow-kv-value { color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; }
.flow-kv-value.is-expired { color: var(--el-color-danger); }
.flow-kv-value.is-danger { color: var(--el-color-danger); }
.flow-kv-value.is-warning { color: var(--el-color-warning); }
.flow-domain-chip { margin: 0 6px 4px 0; }
.flow-cert-section { margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--border); }
.flow-cert-loading { margin-top: 12px; }
.flow-policy-block + .flow-policy-block { margin-top: 8px; padding-top: 8px; border-top: 1px dashed var(--border); }
.flow-policy-block.is-disabled { opacity: 0.45; }
.flow-policy-head { display: flex; align-items: center; gap: 6px; margin-bottom: 4px; font-weight: 600; }
.flow-policy-order { color: var(--text-secondary); font-variant-numeric: tabular-nums; }
.flow-policy-name { color: var(--text-primary); }
.flow-detail-toggle { margin-left: auto; }
.flow-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; font-size: 13px; line-height: 1.8; }
.flow-row-label { color: var(--text-secondary); flex-shrink: 0; }
.flow-row-detail { color: var(--text-primary); text-align: right; overflow: hidden; text-overflow: ellipsis; }
.flow-stage-empty { font-size: 13px; color: var(--text-muted); padding: 8px 0; }
.flow-upstream-table { width: 100%; }
.flow-upstream-addr { font-family: monospace; font-size: 12px; color: var(--text-primary); }

/* ── 上游面板「路由分发」分组：「match(类型) → 启用上游列表(健康 tag)」行 ── */
.flow-route-row { display: flex; align-items: baseline; gap: 8px; font-size: 12px; line-height: 1.9; }
.flow-route-match { font-family: monospace; color: var(--text-primary); flex-shrink: 0; }
.flow-route-type { font-style: normal; font-family: inherit; color: var(--text-muted); margin-left: 4px; }
.flow-route-arrow { color: var(--text-muted); flex-shrink: 0; }
.flow-route-targets { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; min-width: 0; }
.flow-route-target { display: inline-flex; align-items: center; gap: 4px; }
.flow-route-none { color: var(--text-muted); }
.flow-route-group { margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--border); }
.flow-route-group .flow-route-row + .flow-route-row { margin-top: 2px; }

/* ── 二级明细区（max-height 滚动） ── */
.flow-policy-details { max-height: 260px; overflow-y: auto; margin-top: 6px; border-top: 1px dashed var(--border); padding-top: 8px; }
.flow-detail-block-title { font-size: 12px; font-weight: 600; color: var(--text-regular); margin: 8px 0 4px; }
.flow-detail-block-title:first-child { margin-top: 0; }
.flow-detail-entry { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; font-size: 12px; line-height: 1.8; }
.flow-detail-entry.is-disabled { opacity: 0.45; }
.flow-detail-value { color: var(--text-primary); font-family: monospace; }
.flow-detail-score { margin-left: 6px; font-family: inherit; font-size: 11px; color: var(--text-muted); }
.flow-detail-meta { color: var(--text-muted); text-align: right; }
.flow-detail-chips { display: flex; flex-wrap: wrap; gap: 4px; }
.flow-detail-line { font-size: 12px; color: var(--text-secondary); line-height: 1.8; }

/* 动效无障碍：系统「减少动态效果」下取消装饰性动画——竖向连接线的 0.7s
   循环流动与卡片错峰进场（弹框常驻直到关闭，循环动效对前庭敏感用户不友好）。
   同族范式见 views/security/ThreatScreen.vue 的 reduced-motion 段。 */
@media (prefers-reduced-motion: reduce) {
  .tl-row { animation: none; }
  .tl-line { animation: none; background-position-y: 0; }
}
</style>
