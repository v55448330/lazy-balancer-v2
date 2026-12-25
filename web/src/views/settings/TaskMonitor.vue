<template>
  <!-- 设置分页的 .page 根由 Settings.vue 提供（§27.28 DS-P-8 单根）：本页不得再包一层
       ——双层 .page 会叠两份 padding/max-width，页头与其它一级页间距不一致。 -->
  <div class="page-stack">
    <!-- 轮询失败横幅（照 CertJobs 形态；行内件样式复用 main.css
         .polling-error-*/.error-banner，家族收敛第 4 点） -->
    <el-alert v-if="pollingError.errorMessage.value" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('app.settings.taskMonitor.loadFailPrefix') }}{{ pollingError.errorMessage.value }}</span>
          <el-button size="default" link type="danger" :loading="refreshing" @click="retryPolling">{{ t('app.settings.taskMonitor.retryNowBtn') }}</el-button>
        </div>
      </template>
      <div class="polling-error-meta">{{ pollingErrorDescription }}</div>
    </el-alert>
    <!-- KPI 概览（四卡）：与接入统计/通知中心完全同形——外层 SectionCard（白底 + 阴影 + 标题）
         包住四张「图标块 + 数值 + 指标名」内块（DS-SC-6，2026-12-02 用户裁定；原 centered 形态已退役） -->
    <SectionCard class="tm-kpi-card" :title="t('app.settings.taskMonitor.kpi.title')">
      <template #icon><el-icon><Odometer /></el-icon></template>
    <el-row :gutter="16" class="tm-kpis">
      <el-col :xs="12" :md="6">
        <StatCard :icon="List" tone="blue" :value="taskFamilyCount" :label="t('app.settings.taskMonitor.kpi.taskFamilies')" :hint-title="t('app.settings.taskMonitor.kpi.taskFamiliesTip')" />
      </el-col>
      <el-col :xs="12" :md="6">
        <StatCard :icon="VideoPlay" tone="cyan" value-tone="blue" :value="runningCount" :label="t('app.settings.taskMonitor.status.running')" :hint-title="t('app.settings.taskMonitor.kpi.runningTip')" />
      </el-col>
      <el-col :xs="12" :md="6">
        <StatCard :icon="Timer" tone="purple" :value="total24h" :label="t('app.settings.taskMonitor.kpi.runs24h')" />
      </el-col>
      <el-col :xs="12" :md="6">
        <StatCard :icon="Warning" :tone="fail24h > 0 ? 'red' : 'amber'" :value-tone="fail24h > 0 ? 'red' : undefined" :value="fail24h" :label="t('app.settings.taskMonitor.kpi.fails24h')" />
      </el-col>
    </el-row>
    </SectionCard>

    <!-- 图表行：状态分布 + 24h 执行 -->
    <el-row :gutter="20">
      <el-col :xs="24" :md="8">
        <SectionCard class="chart-card" :title="t('app.settings.taskMonitor.chart.distTitle')">
          <template #icon><el-icon><PieChartIcon /></el-icon></template>
          <template #actions>
            <!-- 口径显性化：本图是「列表全部任务行」的分布，与只数引擎族的 KPI
                     不同源（cert-job 动态行最多 100 条会主导占比）。 -->
                <FormNote :text="t('app.settings.taskMonitor.chart.distHint')" />
          </template>
          <div v-if="loaded" class="chart-body chart-body--sm"><v-chart :option="statusPieOption" autoresize /></div>
          <el-skeleton v-else :rows="4" animated class="chart-skeleton" />
        </SectionCard>
      </el-col>
      <el-col :xs="24" :md="16">
        <SectionCard class="chart-card" :title="t('app.settings.taskMonitor.chart.runs24hTitle')">
          <template #icon><el-icon><DataLine /></el-icon></template>
          <template #actions>
            <IconButton :icon="Refresh" :label="t('app.settings.taskMonitor.chart.refreshBtn')" :loading="refreshing" @click="refreshNow" />
          </template>
          <!-- 数据就位后再挂载（vue-echarts 8 增量规划对「空 option 挂载→数据后到达」
               的 series/legend 合并不稳——实证轴渲染而序列/图例缺失；挂载即完整
               option 与独立 echarts 实证一致） -->
          <div v-if="seriesStale && series24h.length" class="chart-stale-hint">{{ t('app.settings.taskMonitor.chart.staleHint') }}</div>
          <div v-if="loaded && series24h.length" class="chart-body chart-body--sm"><v-chart :option="statsBarOption" :update-options="{ notMerge: true }" autoresize /></div>
          <div v-else-if="loaded && !series24h.length" class="chart-body chart-body--sm">
            <EmptyState :description="t('app.settings.taskMonitor.chart.emptyRange')" />
          </div>
          <el-skeleton v-else :rows="4" animated class="chart-skeleton" />
        </SectionCard>
      </el-col>
    </el-row>

    <!-- 证书队列横幅（实时——非任务） -->
    <el-card class="ds-card tm-cq-banner">
      <div class="tm-cq-banner-inner">
        <div class="tm-cq-banner-title"><el-icon><Lock /></el-icon><span>{{ t('app.settings.taskMonitor.certQueue.title') }}</span></div>
        <div v-if="certQueueError" class="tm-cq-banner-stats">
          <span class="tm-cq-chip">{{ t('app.settings.taskMonitor.certQueue.queued') }} <b>—</b></span>
          <span class="tm-cq-chip">{{ t('app.settings.taskMonitor.status.inProgress') }} <b>—</b></span>
          <span class="tm-cq-chip">{{ t('app.settings.taskMonitor.certQueue.waitingCa') }} <b>—</b></span>
        </div>
        <div v-else class="tm-cq-banner-stats">
          <span class="tm-cq-chip">{{ t('app.settings.taskMonitor.certQueue.queued') }} <b>{{ certQueue.truncated ? '≥' : '' }}{{ certQueue.queued }}</b></span>
          <span class="tm-cq-chip">{{ t('app.settings.taskMonitor.status.inProgress') }} <b class="tm-c-run">{{ certQueue.truncated ? '≥' : '' }}{{ certQueue.running }}</b></span>
          <span class="tm-cq-chip">{{ t('app.settings.taskMonitor.certQueue.waitingCa') }} <b class="tm-c-wait">{{ certQueue.truncated ? '≥' : '' }}{{ certQueue.waiting }}</b></span>
        </div>
        <div class="tm-cq-banner-live">
          <span v-if="certQueueError" class="tm-cq-idle">{{ t('app.settings.taskMonitor.certQueue.loadFail') }}</span>
          <!-- 正文空态改按聚合存活计数判定（原只看首页存活行——
               首页均为终态而聚合计数非空时会谎报「空闲」）。 -->
          <template v-else-if="certQueueHasLive(certQueue)">
            <StatusTag v-for="j in certQueue.jobs.slice(0, CERT_QUEUE_VISIBLE_JOBS)" :key="j.id" tone="info" class="tm-cq-domain-chip">
              {{ j.domain }}<i :class="'tm-cq-dot tm-cq-dot--' + j.status" aria-hidden="true" />
            </StatusTag>
            <span v-if="certQueueMoreCount(certQueue) > 0" class="tm-cq-more">+{{ certQueueMoreCount(certQueue) }}</span>
          </template>
          <span v-else class="tm-cq-idle">{{ t('app.settings.taskMonitor.certQueue.idleHint') }}</span>
        </div>
        <!-- 标签判据与聚合计数同口径——排队/等 CA 亦为「非空闲」。-->
        <StatusTag :tone="certQueueTone(certQueueError, certQueueIsBusy(certQueue))">
          {{ certQueueError ? t('app.settings.taskMonitor.certQueue.loadFailShort') : certQueueIsBusy(certQueue) ? t('app.settings.taskMonitor.certQueue.busy') : t('app.settings.taskMonitor.certQueue.idle') }}
        </StatusTag>
      </div>
    </el-card>

    <!-- 任务列表 -->
    <div v-if="certJobsTruncated" class="info-note-bar"><span class="info-note-desc">{{ t('app.settings.taskMonitor.certQueue.truncatedNote') }}</span></div>

    <SectionCard :title="t('app.settings.taskMonitor.table.title')">
      <template #icon><el-icon><List /></el-icon></template>
      <template #title-extra>
        <span class="tm-count">{{ filteredTasks.length }}</span>
      </template>
      <template #actions>
        <div class="tm-filter-group">
              <el-input v-model="taskSearch" size="small" clearable :prefix-icon="Search" :placeholder="t('app.settings.taskMonitor.table.searchPlaceholder')" class="tm-search-input" />
              <el-radio-group v-model="kindFilter" size="small">
                <el-radio-button value="all">{{ t('app.settings.taskMonitor.triggerFamily.all') }}</el-radio-button>
                <el-radio-button value="scheduled">{{ t('app.settings.taskMonitor.triggerFamily.scheduled') }}</el-radio-button>
                <el-radio-button value="daemon">{{ t('app.settings.taskMonitor.triggerFamily.daemon') }}</el-radio-button>
                <el-radio-button value="periodic">{{ t('app.settings.taskMonitor.triggerFamily.periodic') }}</el-radio-button>
                <el-radio-button value="oneshot">{{ t('app.settings.taskMonitor.triggerFamily.oneshot') }}</el-radio-button>
              </el-radio-group>
            </div>
      </template>
      <!-- DS-TB-28 按场景分组：分类是页签（全部 + 各分类，带计数），表格 data 只含任务行。
           分组行曾是 data 的成员并经 span-method 跨列——被跨列行其余列照样渲染，单元格里的
           开关 / 标签 / 按钮溢出到表格右缘（页面横滚 + 点中即对无 id 的行开详情 → TypeError）。 -->
      <el-tabs v-model="categoryFilter" class="tm-category-tabs">
        <el-tab-pane v-for="tab in categoryTabs" :key="tab.key" :name="tab.key">
          <template #label>
            <span>{{ tab.key === 'all' ? t('app.settings.taskMonitor.table.allCategories') : categoryLabel(tab.key) }}<span class="tm-count tm-tab-count">{{ tab.count }}</span></span>
          </template>
        </el-tab-pane>
      </el-tabs>
      <el-table :data="pagedTasks" v-loading="!loaded" size="default" row-key="id" class="ds-table tm-nowrap-table">
        <el-table-column :label="t('app.settings.taskMonitor.col.task')" min-width="128" show-overflow-tooltip>
          <template #default="{ row }">
            <el-tooltip :disabled="!row.description" placement="top" :offset="8" :show-after="200" :show-arrow="false" popper-class="tm-name-tip">
              <template #content>
                <div class="tm-tip-title">{{ taskDisplayName(row as TaskInfo) }}</div>
                <div v-if="row.cadence" class="tm-tip-cadence">{{ t('app.settings.taskMonitor.cadencePrefix') }}{{ cadenceText(row.cadence) }}</div>
                <div class="tm-tip-desc">{{ taskDesc(row as TaskInfo) }}</div>
              </template>
              <div class="tm-task-name">{{ taskDisplayName(row as TaskInfo) }}</div>
            </el-tooltip>
          </template>
        </el-table-column>
        <!-- DS-TB-30 标签列宽按语言取值：zh 设计宽 / en 加宽（英文标签更宽，定宽会顶到相邻列） -->
        <el-table-column :label="t('app.settings.taskMonitor.col.category')" :width="isEn ? 128 : 92">
          <template #default="{ row }">
            <StatusTag :tone="taskCategoryTone(row.category)">{{ categoryLabel(row.category) }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.taskMonitor.col.kind')" :width="isEn ? 104 : 92">
          <template #default="{ row }">
            <StatusTag :tone="taskKindTone(row.kind)">{{ kindLabel(row.kind) }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.taskMonitor.col.status')" width="96">
          <template #default="{ row }">
            <!-- 状态列词表=引擎执行语义三态（空闲/运行中/失败，2026-10-22 用户
                 裁定）：证书业务生命周期态（已签发/限流中…）不进状态列，
                 由任务名称下的业务文本承载。 -->
            <span class="tm-status" :data-status="row.status"><span class="tm-dot"></span>{{ statusLabel(row.status) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.taskMonitor.col.schedule')" :width="isEn ? 104 : 92">
          <template #default="{ row }">
            <!-- DS-TB-29 强制安全任务：后端对关闭请求恒 409——调度列渲染保持开启态的
                 禁用开关 + 说明。不新增状态标签：任务状态词表仍是执行三态，「强制」
                 只是调度开关不可操作（2026-12-24 用户裁定）。 -->
            <el-tooltip v-if="row.mandatory_safety" :content="t('app.settings.taskMonitor.schedule.mandatoryTip')" placement="top" :offset="8" :show-after="200" :show-arrow="false">
              <el-switch :model-value="true" disabled />
            </el-tooltip>
            <!-- v2.0 调度开关统一：定时/循环=停止/恢复调度、
                 常驻=启停自管理循环——绑定 loop_on 走 /toggle（后端按 Kind 路由）。
                 方案 A（2026-10-12）：开关只看 loop_on（TaskMeta.Enabled 字段已删除）——
                 业务关时调度态由业务页开关停调度承载（business_driven 行开关只读），
                 状态列不再用 disabled 表达 -->
            <!-- 角色不适用（从节点上的 master-only 族）：调度开关在本节点
                 不可用——显性标注原因，避免把「永不投递」误读为开关故障 -->
            <el-tooltip v-else-if="roleScopeOf(row as TaskInfo) !== 'any'" :content="roleScopeTip(row as TaskInfo)" placement="top" :offset="8" :show-after="200" :show-arrow="false">
              <StatusTag tone="info">{{ roleScopeTag(row as TaskInfo) }}</StatusTag>
            </el-tooltip>
            <el-tooltip v-else-if="row.kind !== 'oneshot'" :content="scheduleStoppedTip(row as TaskInfo) || (isBusinessDrivenTask(row as TaskInfo) ? t('app.settings.taskMonitor.schedule.businessDriven') : t('app.settings.taskMonitor.schedule.toggle'))" placement="top" :offset="8" :show-after="200" :show-arrow="false">
              <!-- 引擎自行停调（连续失败未推进排程槽）与用户主动停止必须可区分：
                   「已停调」红标对两类任务都显示，否则非业务驱动任务的关态开关会被
                   读成用户自己的操作。业务驱动任务的开关在本页只读（恢复入口在业务
                   页），故只渲染标签；其余任务标签之下保留开关（打开即恢复）。 -->
              <span class="tm-schedule-cell">
                <StatusTag v-if="row.schedule_stopped_reason" tone="danger">{{ t('app.settings.taskMonitor.schedule.stoppedTag') }}</StatusTag>
                <el-switch v-if="!isBusinessDrivenTask(row as TaskInfo)" :model-value="!!row.loop_on" :disabled="!canOperate" @change="(v: string | number | boolean) => onToggle(row as TaskInfo, !!v)" />
              </span>
            </el-tooltip>
            <!-- 触发类（含 cert-job 动态行）：统一显示禁用开关保持页面一致性——
                 仅手动/代码触发执行（2026-10-01 用户裁定；cert-job 特例已消除） -->
            <el-tooltip v-else :content="t('app.settings.taskMonitor.schedule.oneshotTip')" placement="top" :offset="8" :show-after="200" :show-arrow="false">
              <el-switch :model-value="false" disabled />
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.taskMonitor.col.execTime')" class-name="is-time" width="180" sortable :sort-orders="['descending', 'ascending']" :sort-by="(row: TaskInfo) => row.last_run?.started_at || ''">
          <template #default="{ row }">
            <el-tooltip :disabled="!row.last_run" placement="top" :offset="8" :show-after="200" :show-arrow="false">
              <template #content>
                <div class="tm-tip-title">{{ t('app.settings.taskMonitor.detail.lastRun') }}</div>
                <div>{{ fmtTime(row.last_run?.started_at) || '—' }}<template v-if="(row.last_run?.duration_ms ?? 0) > 0">{{ t('app.settings.taskMonitor.durationNote', { time: fmtDuration(row.last_run?.duration_ms ?? 0) }) }}</template></div>
                <div class="tm-tip-sep"></div>
                <div class="tm-tip-title">{{ t('app.settings.taskMonitor.detail.finishedAt') }}</div>
                <div>{{ row.status === 'running' ? t('app.settings.taskMonitor.status.inProgress') : fmtTime(row.last_run?.finished_at) || '—' }}</div>
              </template>
              <!-- 执行时间列=最近执行时刻（全类型统一，含常驻——其执行记录=boot 行）；
                   不再显示「常驻 · 启动于」文案（2026-10-03 用户裁定） -->
              <span v-if="row.last_run?.started_at">{{ fmtTime(row.last_run?.started_at) }}</span>
              <span v-else class="tm-dim">—</span>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.taskMonitor.detail.nextRun')" class-name="is-time" width="180">
          <template #default="{ row }">
            <!-- 带后端下发 next_run_at 的常驻行同样展示（cert-issuance 泵行承载
                 原 cert-waiting-ca 的「下次 CA 可用时间」——并入后用户可见信息
                 不丢失；无 next_run_at 的常驻行仍显「—」） -->
            <span v-if="row.next_run_at && row.loop_on && row.role_applicable !== false">{{ row.next_run_at }}</span>
            <span v-else class="tm-dim">—</span>
          </template>
        </el-table-column>
        <el-table-column :width="isEn ? 156 : 140">
          <template #header>
            <el-tooltip :show-after="200" :content="t('app.settings.taskMonitor.col.successFailTip')" placement="top" :show-arrow="false">
              <span>{{ t('app.settings.taskMonitor.col.successFail') }}</span>
            </el-tooltip>
          </template>
          <template #default="{ row }">
            <span class="tm-ok">{{ row.success_24h }}</span> / <span :class="{ 'tm-bad': row.fail_24h > 0 }">{{ row.fail_24h }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.taskMonitor.col.actions')" width="250" fixed="right" class-name="tm-op-cell">
          <template #default="{ row }">
              <div class="row-actions">
            <el-tooltip :show-after="200" v-if="row.triggerable" :disabled="!runCooldownReason(row as TaskInfo)" :content="runCooldownReason(row as TaskInfo)">
              <span class="tm-op-trigger">
                <el-button
                  link type="primary" size="small"
                  :disabled="!canOperate || taskActionPendingId !== null || row.status === 'running' || runCooldownReason(row as TaskInfo) === t('app.settings.taskMonitor.cooldown.permanent')"
                  @click="onTrigger(row as TaskInfo)"
                >{{ t('app.settings.taskMonitor.actions.run') }}</el-button>
              </span>
            </el-tooltip>
            <el-button
              v-if="row.cancellable && row.status === 'running'"
              link type="danger" size="small" :disabled="!canOperate || taskActionPendingId !== null"
              @click="onCancel(row as TaskInfo)"
            >{{ t('app.settings.taskMonitor.actions.cancel') }}</el-button>
            <!-- 常驻行启停已由调度列开关承担（loop_on 同源）——操作列改「重启」。
                 强制安全任务（DS-TB-29）：后端对 control stop / restart 恒 409（与调度开关同一把锁），
                 这里渲染禁用的「重启」+ 同一条说明，不留点了必然失败的按钮。禁用的按钮不触发
                 tooltip 事件，说明包在外层。-->
            <el-tooltip v-if="row.controllable && row.mandatory_safety === true" :content="t('app.settings.taskMonitor.schedule.mandatoryTip')" placement="top" :offset="8" :show-after="200" :show-arrow="false">
              <span class="btn-wrap">
                <el-button link type="primary" size="small" disabled>{{ t('app.settings.taskMonitor.actions.restart') }}</el-button>
              </span>
            </el-tooltip>
            <el-button
              v-if="row.controllable && !row.mandatory_safety"
              link type="primary" size="small"
              :disabled="!canOperate || taskActionPendingId !== null"
              @click="onRestart(row as TaskInfo)"
            >{{ t('app.settings.taskMonitor.actions.restart') }}</el-button>
            <el-button link type="info" size="small" @click="openLogs(row as TaskInfo)">{{ t('app.settings.taskMonitor.actions.logs') }}</el-button>
            <el-button link type="info" size="small" @click="openDetail(row as TaskInfo)">{{ t('app.settings.taskMonitor.actions.detail') }}</el-button>
              </div>
            </template>
        </el-table-column>
      </el-table>
      <div>
        <TablePager
          v-model:current-page="page"
          :page-size="pageSize"
          :total="filteredTasks.length"
          @size-change="(s: number) => { pageSize = s; page = 1 }"
        />
      </div>
    </SectionCard>

    <!-- 任务详情：宽度按内容收缩（fit-content，列宽自适应），高度 80vh、正文内部滚动；
         运行历史区至少可见 10 行（2026-11-26 用户裁定：原 960×303 太宽又太矮）。 -->
    <el-dialog v-model="detailVisible" width="fit-content" class="dlg-form tm-detail-dialog">
      <template #header>
        <DialogHeader
          :icon="detailIcon" :title="detailTask ? taskDisplayName(detailTask) : ''"
          :subtitle="detailTask ? `${categoryLabel(detailTask.category)} · ${kindLabel(detailTask.kind)} · ${statusLabel(detailTask.status)}` : ''"
          :tone="detailTone"
        />
      </template>
      <div v-if="detailTask" class="tm-detail">
        <section class="dialog-panel">
          <DialogSectionHeader :title="t('app.settings.taskMonitor.detail.infoTitle')" :description="taskDesc(detailTask)" />
        <el-descriptions :column="2" border size="small" class="tm-detail-descs">
          <el-descriptions-item :label="t('app.settings.taskMonitor.detail.cadence')">{{ cadenceText(detailTask.cadence) }}</el-descriptions-item>
          <el-descriptions-item :label="t('app.settings.taskMonitor.detail.roleApplicability')">
            <!-- 三态（applies / 仅主节点 / 仅从节点 / 角色未判定）：方向由本节点
                 角色补全，主节点上的 slave-only 任务不得标成「仅主节点运行」。 -->
            <StatusTag :tone="roleScopeTone(roleScopeOf(detailTask))">{{ roleScopeLabel(detailTask) }}</StatusTag>
          </el-descriptions-item>
          <el-descriptions-item :label="t('app.settings.taskMonitor.detail.scheduleSwitch')">
            <el-tooltip :content="t('app.settings.taskMonitor.detail.scheduleSwitchTip')" placement="top" :offset="8" :show-after="200" :show-arrow="false">
              <StatusTag v-if="roleScopeOf(detailTask) !== 'any'" tone="info">{{ roleScopeEffect(detailTask) }}</StatusTag>
              <StatusTag v-else-if="detailTask.kind !== 'oneshot'" :tone="loopTone(detailTask.loop_on)">{{ detailTask.loop_on ? t('app.settings.taskMonitor.schedule.on') : t('app.settings.taskMonitor.schedule.off') }}</StatusTag>
              <StatusTag v-else tone="info">{{ t('app.settings.taskMonitor.schedule.notSchedulable') }}</StatusTag>
            </el-tooltip>
          </el-descriptions-item>
          <el-descriptions-item v-if="detailTask.schedule_stopped_reason" :label="t('app.settings.taskMonitor.detail.stopReason')">
            <span class="tm-bad">{{ scheduleStoppedTip(detailTask) }}</span>
          </el-descriptions-item>
          <!-- 与列表「下次执行」列同门（loop_on 且角色适用；带后端下发
               next_run_at 的常驻行同显）——停用任务的排程槽是陈旧预约值，详情
               无条件显示会与列表「—」口径分叉 -->
          <el-descriptions-item :label="t('app.settings.taskMonitor.detail.nextRun')">{{ (detailTask.next_run_at && detailTask.loop_on && detailTask.role_applicable !== false) ? detailTask.next_run_at : '—' }}</el-descriptions-item>
          <el-descriptions-item :label="t('app.settings.taskMonitor.detail.runs24h')">
            <span class="tm-ok">{{ detailTask.success_24h }}</span> / <span :class="{ 'tm-bad': detailTask.fail_24h > 0 }">{{ detailTask.fail_24h }}</span>
          </el-descriptions-item>
          <!-- 业务摘要（业务事实位）：专业版任务族的版本/最近上报/最近备份/
               授权状态/最近统计在详情弹框展示——状态列词表=执行三态，业务串
               不进状态列（2026-10-22 通用任务视图裁定不变）。 -->
          <el-descriptions-item v-if="detailBusinessText" :label="t('app.settings.taskMonitor.detail.businessSummary')">
            <div v-for="(line, index) in detailBusinessTexts" :key="index">{{ line }}</div>
          </el-descriptions-item>
          <el-descriptions-item v-if="detailTask.kind === 'daemon'" :label="t('app.settings.taskMonitor.detail.startedAt')">{{ fmtTime(detailTask.started_at) || '—' }}</el-descriptions-item>
          <el-descriptions-item v-if="detailTask.last_run" :label="t('app.settings.taskMonitor.detail.startTime')">{{ fmtTime(detailTask.last_run.started_at) || '—' }}</el-descriptions-item>
          <el-descriptions-item v-if="detailTask.last_run" :label="t('app.settings.taskMonitor.detail.finishedAt')">{{ detailTask.status === 'running' ? t('app.settings.taskMonitor.status.inProgress') : fmtTime(detailTask.last_run.finished_at) || '—' }}</el-descriptions-item>
          <el-descriptions-item v-if="detailTask.last_run" :label="t('app.settings.taskMonitor.col.duration')">{{ fmtDuration(detailTask.last_run.duration_ms) }}</el-descriptions-item>
          <el-descriptions-item v-if="detailTask.last_run" :label="t('app.settings.taskMonitor.detail.triggerResult')"><span class="tm-inline-flex">{{ triggerLabel(detailTask.last_run.trigger) }} · {{ detailTask.last_run.operator || t('app.settings.taskMonitor.detail.systemOperator') }} · <StatusTag :tone="taskResultTone(detailTask.last_run.result)">{{ statusResultLabel(detailTask.last_run.result) }}</StatusTag></span></el-descriptions-item>
        </el-descriptions>
        </section>
        <div v-if="detailTask.last_run?.message" class="dialog-panel tm-detail-msg">{{ storedMessageText(detailTask.last_run) }}</div>
        <!-- 历史加载失败显性化（原静默呈现为空表，与「无记录」不可区分）-->
        <el-alert v-if="detailHistoryError" type="error" :closable="false" show-icon :title="t('app.settings.taskMonitor.detail.historyLoadFail')" style="margin-bottom: var(--form-row-gap)" />
        <section v-if="history.length" class="tm-history-section">
          <DialogSectionHeader :title="historyTitle" />
          <div class="dialog-panel dialog-panel--flush">
            <!-- 运行历史：列宽按内容（开始 176 定长时间戳、其余按文本自然宽），
                 视口 484 = 10 行 ×44 + 表头 44（DS-DG-9），更多行走表内滚动。 -->
            <el-table :data="history" size="small" max-height="484" class="ds-table tm-nowrap-table tm-history-table">
              <el-table-column prop="started_at" :label="t('app.settings.taskMonitor.col.start')" class-name="is-time" width="176">
                <template #default="{ row }">{{ fmtTime(row.started_at) }}</template>
              </el-table-column>
              <el-table-column prop="duration_ms" :label="t('app.settings.taskMonitor.col.duration')" width="88">
                <template #default="{ row }">{{ fmtDuration(row.duration_ms) }}</template>
              </el-table-column>
              <el-table-column prop="trigger" :label="t('app.settings.taskMonitor.col.trigger')" width="88">
                <template #default="{ row }">{{ triggerLabel(row.trigger) }}</template>
              </el-table-column>
              <el-table-column :label="t('app.settings.taskMonitor.col.operator')" width="120" show-overflow-tooltip>
                <!-- operator 为空=自动/排程/启动等系统触发（后端 auto/startup/legacy 恒空） -->
                <template #default="{ row }">{{ row.operator || t('app.settings.taskMonitor.detail.systemOperator') }}</template>
              </el-table-column>
              <el-table-column prop="status" :label="t('app.settings.taskMonitor.col.result')" width="96">
                <template #default="{ row }">
                  <StatusTag :tone="taskResultTone(row.status)">{{ statusResultLabel(row.status) }}</StatusTag>
                </template>
              </el-table-column>
              <!-- 消息列走键化渲染（storedMessageText）：cert-job 历史行带键时按界面语言渲染，引擎族行/无键行回落原文——与上方详情面板同一入口，英文界面同弹框语言一致。 -->
              <el-table-column :label="t('app.settings.taskMonitor.col.message')" min-width="120" show-overflow-tooltip>
                <template #default="{ row }">{{ storedMessageText(row) }}</template>
              </el-table-column>
            </el-table>
          </div>
        </section>
      </div>
    </el-dialog>

    <!-- 任务日志弹框（与证书日志同款：暗色终端流） -->
    <el-dialog v-model="logsVisible" width="min(960px, 94vw)" destroy-on-close @closed="closeLogs" class="dlg-form">
      <template #header>
        <DialogHeader :icon="Timer" :title="t('app.settings.taskMonitor.logDialogTitle', { name: logsTask ? taskDisplayName(logsTask) : '' })" :subtitle="t('app.settings.taskMonitor.log.subtitle')" />
      </template>
      <!-- 日志存储统计栏：task:<id> 逐任务真实文件（含 cert-job 动态行）；后端未含该键时组件自隐。
           显示名由本页拼（任务族显示名 + 词条后缀）——后端 name 是中文母本，不能直出。 -->
      <div class="log-toolbar">
        <LogStorageBar :log-key="logsTaskStorageKey" :label="logsStorageLabel" />
        <LogToolbarActions :text="logsText" :paused="!logAutoRefresh" @update:paused="logAutoRefresh = !$event" />
      </div>
      <div ref="logContainerRef" class="log-viewer">
        <!-- 截断披露：提示行由前端渲染（zh/en），后端只给 truncated 标志——内容
             本身不再混入中文提示行（英文界面/机器消费方不再见到中文母本）。 -->
        <div v-if="logsTruncated" class="log-meta">{{ t('common.app.views.logStorage.truncatedNotice') }}</div>
        <pre v-if="logsText">{{ logsText }}</pre>
        <EmptyState v-else :description="t('app.settings.taskMonitor.log.empty')" :image-size="60" />
      </div>
      <template #footer>
        <div style="display: flex; align-items: center;">
          <span v-if="logsLoadError" style="font-size: var(--fs-note); color: var(--el-color-danger); margin-right: 12px;">{{ t('app.settings.taskMonitor.log.loadFailRetry') }}</span>
          <!-- 自动刷新开关（照 Caddy 日志查看器范式）：关=停轮询（内容停留，便于
               上翻/复制），开=重新装定时器并立即拉一轮。上翻不再被轮询拉回底部
               由 useLogTailPolling 的贴底判定保证。 -->
          <span class="tm-log-auto-refresh" :title="t('app.settings.taskMonitor.log.autoRefreshStopTip')">
            <span>{{ t('app.settings.taskMonitor.log.autoRefresh') }}</span>
            <el-switch v-model="logAutoRefresh" />
          </span>
          <span v-if="logAutoRefresh" class="tm-log-refresh-hint">{{ t('app.settings.taskMonitor.log.autoRefresh5s') }}</span>
          <el-button size="default" style="margin-left: auto" @click="logsVisible = false">{{ t('app.settings.taskMonitor.actions.close') }}</el-button>
        </div>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import FormNote from '@/components/common/FormNote.vue'
import IconButton from '@/components/common/IconButton.vue'
import TablePager from '@/components/common/TablePager.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import LogToolbarActions from '@/components/common/LogToolbarActions.vue'
import { ref, computed, onMounted, onUnmounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import '@/utils/echarts' // 统一注册（含 LineChart——直刷本页不再依赖先到 Dashboard）
import type { EChartsOption } from 'echarts'
import VChart from 'vue-echarts'
import axios from 'axios'
import { ElMessageBox } from 'element-plus'
import { Refresh, PieChart as PieChartIcon, DataLine, List, Monitor, Lock, Box, Timer, Search, VideoPlay, Warning, Odometer } from '@element-plus/icons-vue'
import { request, mfaAwareSuccess } from '@/utils/api'
import { useAuthStore } from '@/stores/auth'
import { taskRoleScope, type NodeRole, type TaskRoleScope } from '@/utils/taskRole'
import { usePollingTask } from '@/composables/usePollingTask'
import { useLogTailPolling } from '@/composables/useLogTailPolling'
import { formatDate } from '@/utils/date'
import { storedMessageText } from '@/utils/storedMessage'
import { usePollingErrorState } from '@/composables/usePollingErrorState'
import { useClampedPagination } from '@/composables/useClampedPagination'
import { createLatestReadSession } from '@/utils/viewAsyncState'
import { hasOwn } from '@/utils/hasOwn'
import { statusColor } from '@/utils/chartTheme'
import { axisChartBase, chartPalette, lineSeries, pieChartBase } from '@/utils/chartBase'
import { businessTaskRecoveryTargetKey } from '@/utils/businessTaskRecovery'
import { categoryOrder, listTaskCategories } from '@/utils/taskGrouping'
import { CERT_QUEUE_VISIBLE_JOBS, certQueueHasLive, certQueueIsBusy, certQueueMoreCount } from '@/utils/certQueue'
import DialogHeader from '@/components/DialogHeader.vue'
import StatCard from '@/components/common/StatCard.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import LogStorageBar from '@/components/LogStorageBar.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import type { APIResponse } from '@/types'
import StatusTag from '@/components/common/StatusTag.vue'
import { certQueueTone, loopTone, roleScopeTone, taskCategoryTone, taskKindTone, taskResultTone } from '@/utils/statusTone'
import { toast } from '@/utils/feedback'

const { t, locale } = useI18n()

// 列宽语言策略（zh 固定设计宽/en 加宽防断词，同操作日志表 isEn 口径）：分类 / 类型 /
// 调度三列的标签在英文下更宽（Cloud services、Scheduled、Always on）。
const isEn = computed(() => locale.value === 'en')


interface TaskRunInfo { started_at: string; finished_at: string; duration_ms: number; trigger: string; operator?: string; result: string; message?: string; message_key?: string; message_params?: string[] }
interface TaskInfo {
  id: string
  // 显示名稳定码（`task.<词条后缀>`，后端 taskDisplayKeys 下发）；动态行（cert-job:<id>）为空。
  name_key?: string
  name: string; description?: string; cadence?: string; category: string
  kind: 'scheduled' | 'daemon' | 'periodic' | 'oneshot'
  status: string; cancellable: boolean; controllable?: boolean; triggerable?: boolean
  last_run?: TaskRunInfo; next_run_at?: string; runs_24h: number; success_24h: number; fail_24h: number
  loop_on?: boolean; started_at?: string; business_driven?: boolean // 常驻族：循环启停态/引擎启动时刻
  schedule_stopped_reason?: string // 引擎自行停调来源（fail-streak=自动轮连续失败未推进排程槽）
  role_applicable?: boolean // 本节点角色是否允许该任务运行（false=仅另一角色节点运行；方向由本节点角色补全——utils/taskRole）
  retry_cooldown_seconds?: number | null // 证书行剩余重试冷却（秒，0=可运行；null=永久不可重试；其它行为 0）
  cert_job_ca_cooldown_active?: boolean // 后端判定：行处于 CA 退避窗口（区别于仅通用冷却——后者触发放行）
  mandatory_safety?: boolean // 强制安全任务：调度不可关闭，调度列渲染禁用的开关（DS-TB-29）
  business_detail?: TaskBusinessDetail // 业务摘要（详情弹框业务摘要项；空=当前无业务事实；extra=并入子步骤的次要摘要）
}
// 业务摘要（业务事实位——状态列只承载执行三态）：后端只下发稳定键 + 参数，
// 文案在本组件词条（zh/en 成对）；键=后端稳定码后缀（app.settings.taskMonitor.business.<后缀>）。
interface TaskBusinessDetail {
  key: string
  args?: Record<string, string>
  // 宿主行携带的并入子步骤次要摘要（如 cloud-agent 行上的众包上报进度）：按序逐行渲染。
  extra?: TaskBusinessDetail[]
}
interface RunRecord {
  id: number; task_id: string; family: string; trigger: string; operator?: string; status: string
  started_at: string; finished_at: string; duration_ms: number
  // stage/entry_count 恒零死列已随后端删除——不再声明。
  message?: string
  // cert-job 历史行随行下发键化三元组（与列表 last_run 同形）；引擎族行无键，回落 message 原文。
  message_key?: string
  message_params?: string[]
}

// 24h 分小时桶（GET /system/tasks/stats-24h-series；配置时区墙面小时，后端已对齐）
interface TaskHourlyStat { hour: string; success: number; failed: number }

const authStore = useAuthStore()
const isAdmin = computed(() => authStore.user?.role === 'admin')
const tasks = ref<TaskInfo[]>([])
const certJobsTruncated = ref(false)
const loaded = ref(false)
const series24h = ref<TaskHourlyStat[]>([])
const seriesStale = ref(false)
const refreshing = ref(false)
// 只读判定统一走全局 fail-closed 契约（authStore.
// readOnlyReason===null=可写；曾本地 isSlave fetch-open 且不随角色切换刷新，
// 违反 ——全站 14 页唯一偏离者）
const readOnly = computed(() => authStore.readOnlyReason !== null)
const canOperate = computed(() => isAdmin.value && !readOnly.value)

// 任务角色适用范围（三态）：后端只下发 role_applicable 布尔（本节点是否允许
// 运行），方向由当前节点角色补全——主节点上 false=仅从节点任务，从节点上
// false=仅主节点任务。角色未判定时不猜方向（避免「仅主节点」标反）。
const nodeRole = computed<NodeRole>(() => {
  const mode = authStore.nodeMode
  return mode === 'master' || mode === 'slave' ? mode : 'unknown'
})
const roleScopeOf = (row: TaskInfo): TaskRoleScope => taskRoleScope(row.role_applicable, nodeRole.value)
const roleScopeLabel = (row: TaskInfo): string => {
  switch (roleScopeOf(row)) {
    case 'master-only': return t('app.settings.taskMonitor.detail.masterOnlyRun')
    case 'slave-only': return t('app.settings.taskMonitor.detail.slaveOnlyRun')
    case 'unknown': return t('app.settings.taskMonitor.detail.roleUnknownRun')
    default: return t('app.settings.taskMonitor.detail.nodeRunnable')
  }
}
const roleScopeTag = (row: TaskInfo): string => {
  switch (roleScopeOf(row)) {
    case 'master-only': return t('app.settings.taskMonitor.schedule.masterOnlyTag')
    case 'slave-only': return t('app.settings.taskMonitor.schedule.slaveOnlyTag')
    default: return t('app.settings.taskMonitor.schedule.roleUnknownTag')
  }
}
const roleScopeTip = (row: TaskInfo): string => {
  switch (roleScopeOf(row)) {
    case 'master-only': return t('app.settings.taskMonitor.schedule.masterOnlyTip')
    case 'slave-only': return t('app.settings.taskMonitor.schedule.slaveOnlyTip')
    default: return t('app.settings.taskMonitor.schedule.roleUnknownTip')
  }
}
const roleScopeEffect = (row: TaskInfo): string => {
  switch (roleScopeOf(row)) {
    case 'master-only': return t('app.settings.taskMonitor.schedule.masterOnlyEffect')
    case 'slave-only': return t('app.settings.taskMonitor.schedule.slaveOnlyEffect')
    default: return t('app.settings.taskMonitor.schedule.roleUnknownEffect')
  }
}

// 200 但缺 data 是契约违约，不得静默渲染成「0 任务 / 空图表」——与
// CertJobs.vue 同口径抛 TypeError，才能进入 usePollingErrorState 的契约退避与
// 错误横幅（原 `res.data?.tasks || []` 把违约伪装成合法空集）。
const fetchTasks = async (signal?: AbortSignal) => {
  const res = await request.get<APIResponse<{ tasks: TaskInfo[]; cert_jobs_truncated?: boolean }>>('/system/tasks', { silent: true, signal })
  if (!res.data) throw new TypeError(t('app.settings.taskMonitor.messages.listRespMissingData'))
  return { data: res.data }
}
const fetchSeries = async (signal?: AbortSignal) => {
  const res = await request.get<APIResponse<{ series: TaskHourlyStat[] }>>('/system/tasks/stats-24h-series', { silent: true, signal })
  if (!res.data) throw new TypeError(t('app.settings.taskMonitor.messages.statsRespMissingData'))
  return { data: res.data }
}
// 手动刷新与 10s 轮询共用最新读取会话：后发轮次推进世代，旧快照（含任务、序列、
// 队列）即使晚到也不得覆盖新快照。刷新整体结束（成功或失败）即撤掉首屏骨架。
interface TaskRefreshSnapshot {
  cancelled: boolean
  taskResult: PromiseSettledResult<{ data: { tasks: TaskInfo[]; cert_jobs_truncated?: boolean } }>
  seriesResult: PromiseSettledResult<{ data: { series: TaskHourlyStat[] } }>
  queueResult: PromiseSettledResult<CertQueueRead>
}
const refreshReadSession = createLatestReadSession()
const refreshNow = async (roundSignal?: AbortSignal): Promise<void> => {
  refreshing.value = true
  await refreshReadSession.run<TaskRefreshSnapshot>(async (ownSignal) => {
    const signal = roundSignal ?? ownSignal
    const [taskResult, seriesResult, queueResult] = await Promise.allSettled([
      fetchTasks(signal),
      fetchSeries(signal),
      fetchCertQueue(signal),
    ])
    return { cancelled: signal.aborted, taskResult, seriesResult, queueResult }
  }, {
    onStart: () => { refreshing.value = true },
    onSuccess: ({ cancelled, taskResult, seriesResult, queueResult }) => {
      // pause/stop 取消的一轮不是在途失败，也不得清掉既有错误或陈旧标记。
      if (cancelled) return
      let firstError: unknown
      let failed = false
      if (taskResult.status === 'fulfilled') {
        const res = taskResult.value
        tasks.value = res.data.tasks || []
        // 审计项：cert-job 动态行上限 100——后端回传截断标记，页面显性提示，
        // 避免把「只有这些任务」误读成全量（更老的记录请在证书任务页按规则查看）。
        certJobsTruncated.value = !!res.data.cert_jobs_truncated
      } else if (!axios.isCancel(taskResult.reason)) {
        failed = true
        firstError = taskResult.reason
      }
      if (seriesResult.status === 'fulfilled') {
        series24h.value = seriesResult.value.data.series || []
        seriesStale.value = false
      } else if (!axios.isCancel(seriesResult.reason)) {
        // 序列失败保留上一轮柱图，但必须显式标陈旧；首次失败由下方空态承接。
        seriesStale.value = true
        if (!failed) {
          failed = true
          firstError = seriesResult.reason
        }
      }
      if (queueResult.status === 'fulfilled') {
        certQueueError.value = queueResult.value.failed
        if (queueResult.value.snapshot) certQueue.value = queueResult.value.snapshot
      } else if (!axios.isCancel(queueResult.reason)) {
        certQueueError.value = true
        // 契约违约（缺 data）与其余两份请求同语义进入退避；普通失败只影响横幅。
        if (queueResult.reason instanceof TypeError && !failed) {
          failed = true
          firstError = queueResult.reason
        }
      }
      if (failed) pollingError.recordError(firstError)
      else pollingError.clear()
    },
    onError: (error: unknown) => pollingError.recordError(error),
    onFinally: () => {
      loaded.value = true
      refreshing.value = false
    },
  })
}
onMounted(() => {
  void polling.run() // 首跑立即（start() 只设定时器；证书队列横幅已入轮询闭包随首跑）
  polling.start()
})
onUnmounted(() => {
  refreshReadSession.invalidate()
  polling.stop()
})

// 轮询失败可见化（此前只落 console）。契约性失败（TypeError）退避
// 期间轮询闭包经 canRun 门跳过；横幅「立即重试」重置退避立即拉取。
const pollingError = usePollingErrorState()
const pollingErrorDescription = computed(() => {
  const lastError = formatDate(pollingError.lastErrorAt.value)
  const retryAt = formatDate(pollingError.retryAt.value)
  return retryAt
    ? t('app.settings.taskMonitor.lastErrorWithBackoff', { lastError, retryAt })
    : t('app.settings.taskMonitor.lastError', { lastError })
})
const polling = usePollingTask(async ({ signal }) => {
  // 证书队列横幅与任务列表同频 10s（曾只在 mounted/手动刷新拉取，横幅最长陈旧一个会话）
  if (!pollingError.canRun()) return
  // 消费每轮 abort signal——pause/stop（含组件卸载）可取消在途请求；
  // 与手动刷新共用最新读取会话，后发轮次覆盖前一轮快照。
  await refreshNow(signal)
}, {
  interval: 10000,
  onError: (e) => {
    console.error('task monitor poll failed:', e)
    pollingError.recordError(e)
  },
})
const retryPolling = async (): Promise<void> => {
  pollingError.resetBackoff()
  // 重试按钮此前从不置 refreshing，点击后零反馈（勾着号/看不到在跑）
  refreshing.value = true
  try {
    await polling.run()
  } finally {
    refreshing.value = false
  }
}
// ===== 证书队列状态（独立卡——非任务族） =====
interface CertJobRow { id: number; domain: string; status: string; updated_at?: string | null; ca_provider_name?: string }
interface CertQueueState { queued: number; running: number; waiting: number; total: number; jobs: CertJobRow[]; truncated: boolean }
interface CertQueueRead { snapshot: CertQueueState | null; failed: boolean }
// certQueue.loaded 死字段删除（写字段零消费方）。
const certQueue = ref<CertQueueState>({
  queued: 0, running: 0, waiting: 0, total: 0, jobs: [], truncated: false,
})
// 队列加载失败不得呈现为「全 0 / 空闲」——显式错误态（下一轮轮询自愈）
const certQueueError = ref(false)
// 列表只用于横幅列 4 个域名 chip——page_size=6 即够（原 200，每 10s
// 让后端逐行截取 cert_pem/解析 issuer/算到期状态后丢弃）。计数仍以
// status_counts 聚合为真源；该字段缺席时才退回「首页可见行推导 + total 超页
// 声明 ≥」。
const CERT_QUEUE_PAGE_SIZE = 6
// 接入轮询 AbortSignal——pause/stop（含组件卸载）可取消在途请求，
// 与 fetchTasks/fetchSeries 同口径（补齐 :409 注释承诺）。
const fetchCertQueue = async (signal?: AbortSignal): Promise<CertQueueRead> => {
  try {
    const res = await request.get<APIResponse<{ list: CertJobRow[]; total: number; status_counts?: Record<string, number> }>>('/certificates/jobs', { params: { page: 1, page_size: CERT_QUEUE_PAGE_SIZE }, silent: true, signal })
    // 缺 data 为契约违约（同 fetchTasks/fetchSeries），下面向上抛。
    if (!res.data) throw new TypeError(t('app.settings.taskMonitor.messages.queueRespMissingData'))
    const list = res.data.list || []
    const counts = res.data?.status_counts
    const statusCount = (statuses: string[]): number => statuses.reduce((sum, s) => sum + (counts?.[s] || 0), 0)
    let liveCount: number
    let queued: number
    let waiting: number
    if (counts) {
      const terminal = statusCount(['issued', 'failed', 'disabled'])
      liveCount = Object.values(counts).reduce((sum, n) => sum + n, 0) - terminal
      queued = statusCount(['queued', 'pending'])
      waiting = statusCount(['waiting_ca'])
    } else {
      const live = list.filter(j => !['issued', 'failed', 'disabled'].includes(j.status))
      liveCount = live.length
      queued = live.filter(j => ['queued', 'pending'].includes(j.status)).length
      waiting = live.filter(j => j.status === 'waiting_ca').length
    }
    const liveJobs = list.filter(j => !['issued', 'failed', 'disabled'].includes(j.status))
    return {
      snapshot: {
        total: liveCount,
        // status_counts 为空时才依赖首页下界；有聚合计数则完整。
        truncated: !counts && (res.data?.total ?? 0) > list.length,
        queued,
        running: Math.max(0, liveCount - queued - waiting),
        waiting,
        jobs: liveJobs.slice(0, CERT_QUEUE_PAGE_SIZE),
      },
      failed: false,
    }
  } catch (error: unknown) {
    // 契约违约（缺 data）与其余两份请求同语义——向上抛，交由读取会话
    // 记录并进入 TypeError 退避；普通网络/5xx 只影响横幅（下一轮自愈）。
    if (error instanceof TypeError) throw error
    return { snapshot: null, failed: !axios.isCancel(error) }
  }
}

// ===== 概览统计 =====
// 任务族只数引擎族：cert-job 动态行是逐张证书的签发工作项（上限 100），
// 计入会让计数随签发记录在 ~30 → ~130 之间漂移（同排 24h 计数已排除它们）。

// i18n:任务族显示名/描述来自后端下发的稳定码 name_key（`task.<词条后缀>`，
// 表见 internal/services/taskmonitor.go 的 taskDisplayKeys）——码去前缀即
// common.app.taskNames/taskDesc 的词条后缀。动态命名行（cert-job:<id>，
// name_key 为空）保留原文，其中"ACME 签发"前缀经词条翻译。

// 业务摘要稳定码词表：后端只下发稳定键 + 参数；未知码不渲染（后端键名漂移
// 不得把原始键串当业务事实展示，fail-visible warn 同任务名稳定码口径）。
const taskBusinessDetailKeys: Record<string, true> = {
  rulePackVersion: true,
  crowdTelemetryLastReport: true,
  cloudBackupLastRun: true,
  licenseUpdateExpired: true,
  licenseUpdateServiceUntil: true,
  licensePerpetual: true,
  licenseExpiresAt: true,
  ruleStatsLatest: true,
}
// 备份结果值（success/failed）单独键化——结果词不能随参数原文直出；未知值回显原文。
const backupResultKeys: Record<string, true> = { success: true, failed: true }

const businessDetailText = (detail?: TaskBusinessDetail): string => {
  if (!detail) return ''
  if (!(hasOwn(taskBusinessDetailKeys, detail.key) ? taskBusinessDetailKeys[detail.key] : false)) {
    console.warn(`[task] business_detail 不是稳定码：${detail.key}`)
    return ''
  }
  const args: Record<string, unknown> = { ...(detail.args ?? {}) }
  if (detail.key === 'cloudBackupLastRun' && typeof args.result === 'string' && (hasOwn(backupResultKeys, args.result) ? backupResultKeys[args.result] : false)) {
    args.result = t(`app.settings.taskMonitor.business.backupResult.${args.result}`)
  }
  return t(`app.settings.taskMonitor.business.${detail.key}`, args)
}

/** 任务稳定码 → 词条后缀；非稳定码返回 null（fail-visible 由调用处 warn）。 */
const taskKeySuffix = (nameKey?: string): string | null => {
  if (!nameKey) return null
  if (!nameKey.startsWith('task.')) {
    console.warn(`[task] name_key 不是稳定码（期望 task.*）：${nameKey}`)
    return null
  }
  return nameKey.slice('task.'.length)
}

interface TaskNameLike {
  name: string
  name_key?: string
  description?: string
}

// 任务族描述：按稳定码查词条；缺词条/无码时回落后端中文描述（fail-visible：warn+原文）
const taskDesc = (task: TaskNameLike): string => {
  const suffix = taskKeySuffix(task.name_key)
  if (suffix) {
    const key = `common.app.taskDesc.${suffix}`
    const v = t(key)
    if (v !== key) return v
    console.warn(`[task] 任务稳定码缺少描述词条：${task.name_key}`)
  }
  return task.description || ''
}
// Cadence 显示:后端拼装 zh(如"每 1 分钟"/"每 2 小时"/"定时排程")——登记形态
// →词条,未命中原样回落（新增节奏形态不因缺词条而丢字）。判据与后端
// taskmonitor.humanInterval + collectEngineFamilies 的 Cadence 组装同口径。
const cadenceText = (cadence?: string): string => {
  if (!cadence) return '—'
  const m = cadence.match(/^每 (\d+) 分钟$/)
  if (m) return m[1] === '1' ? t('common.app.cadence.everyNMinutesSingle') : t('common.app.cadence.everyNMinutes', { n: m[1] })
  const sec = cadence.match(/^每 (\d+) 秒$/)
  if (sec) return t('common.app.cadence.everyNSeconds', { n: sec[1] })
  const hour = cadence.match(/^每 (\d+) 小时$/)
  if (hour) return t('common.app.cadence.everyNHours', { n: hour[1] })
  const day = cadence.match(/^每 (\d+) 天$/)
  if (day) return t('common.app.cadence.everyNDays', { n: day[1] })
  const at = cadence.match(/^每天 (\d{2}:\d{2})$/)
  if (at) return t('common.app.cadence.dailyAt', { time: at[1] })
  // 引擎族非周期节奏（后端 KindScheduled/KindDaemon/KindOneshot 固定词）
  if (cadence === '定时排程') return t('common.app.cadence.scheduled')
  if (cadence === '常驻自管理') return t('common.app.cadence.daemon')
  if (cadence === '手动触发') return t('common.app.cadence.manual')
  return cadence
}

const taskDisplayName = (task: TaskNameLike): string => {
  const suffix = taskKeySuffix(task.name_key)
  if (suffix) {
    const key = `common.app.taskNames.${suffix}`
    const v = t(key)
    if (v !== key) return v
    console.warn(`[task] 任务稳定码缺少名称词条：${task.name_key}`)
    return task.name_key as string
  }
  const m = task.name.match(/^ACME 签发 · (.+)$/)
  if (m) return `${t('common.app.taskNames.acmeIssuePrefix')} · ${m[1]}`
  return task.name
}

/**
 * 后端成功文案里的任务名是库内中文母本：英文界面会混入中文——把消息里出现的
 * 原始任务名替换成同一来源的显示名（taskDisplayName，与列表/确认框同源）。
 * 未命中（无任务名/证书行用 id）原样返回。
 */
const localizeTaskMessage = (message: string, task: TaskNameLike): string => {
  if (!message) return ''
  if (!task.name) return message
  const display = taskDisplayName(task)
  return display === task.name ? message : message.split(task.name).join(display)
}

const taskFamilyCount = computed(() => tasks.value.filter(t => !isCertJobRow(t.id)).length)
// 运行中=当前在途工作项：cert-job 的 queued/pending/waiting_ca 也是在途工作
// （后端将非终态一律映射 running），与引擎族同列可比，故不排除。
const runningCount = computed(() => tasks.value.filter(t => t.status === 'running').length)
// 24h KPI 只聚合引擎族执行行——cert-job 行的 runs_24h/fail_24h 语义是
// 「工作项终态事件」（每行 ≤1），与引擎族「执行轮次」混加会把两种口径
// 并成一个数（高频引擎任务淹没证书计数，反之亦然）。
const total24h = computed(() => tasks.value.reduce((s, t) => s + (isCertJobRow(t.id) ? 0 : (t.runs_24h || 0)), 0))
const fail24h = computed(() => tasks.value.reduce((s, t) => s + (isCertJobRow(t.id) ? 0 : (t.fail_24h || 0)), 0))

// ===== 筛选 + 分页 =====
const kindFilter = ref('all')
// 分类筛选由分类页签承载（v-model），参与计数/分页。
const categoryFilter = ref('all')
// 关键字搜索（2026-11-26 用户批准）：匹配任务显示名/任务标识/描述，纯客户端过滤。
const taskSearch = ref('')
// 类型 / 关键词筛选（不含分类）——分类页签的计数口径。
const categoryCountBase = computed(() => {
  const kw = taskSearch.value.trim().toLowerCase()
  return tasks.value
    .filter(t => kindFilter.value === 'all' || t.kind === kindFilter.value)
    .filter(t => !kw
      || t.id.toLowerCase().includes(kw)
      || taskDisplayName(t).toLowerCase().includes(kw)
      || (taskDesc(t) || '').toLowerCase().includes(kw))
})
const filteredTasks = computed(() => {
  const list = categoryCountBase.value
    .filter(t => categoryFilter.value === 'all' || !categoryFilter.value || t.category === categoryFilter.value)
  // 默认按分类排序（categoryOrder 单源），类内稳定
  return [...list].sort((a, b) =>
    (hasOwn(categoryOrder, a.category) ? categoryOrder[a.category] : 9)
    - (hasOwn(categoryOrder, b.category) ? categoryOrder[b.category] : 9))
})
const page = ref(1)
const pageSize = ref(20)
// 页码夹紧单源（useClampedPagination）——任务列表收缩（cert-job 动态行
// 完成消失）或增大 pageSize 后自动回夹，不再停留在空页。原 slice 无夹紧，仅筛选
// 变化复位。
const { pagedItems: pagedTasks } = useClampedPagination(filteredTasks, page, pageSize)

// ===== 分类页签（DS-TB-28）=====
// 页签集合取自全部任务行里出现过的分类（顺序 categoryOrder 单源）；计数取类型 / 关键词
// 筛选后、分类筛选前的行——筛空的分类页签仍在（计数 0），否则选中的页签会凭空消失。
const categoryTabs = computed(() => listTaskCategories(tasks.value, categoryCountBase.value))
// 筛选条件变化回第 1 页（避免高页码 + 收窄结果落在空页）
watch([kindFilter, categoryFilter, taskSearch], () => { page.value = 1 })

// ===== 图表（引擎真数据） =====
// 口径（有意保留「全部任务行」）：本图回答「列表里各状态各有多少」，故与表格同集，
// 与只数引擎族的 KPI 不同源——cert-job 动态行（上限 100）会主导占比，卡片头已
// 显式标注该口径；若改为引擎族分布须同时标注，避免两处对同一事实呈现强弱相反。
const statusPieOption = computed<EChartsOption>((): EChartsOption => {
  const counts = new Map<string, number>()
  for (const t of tasks.value) counts.set(t.status, (counts.get(t.status) || 0) + 1)
  return pieChartBase([...counts.entries()].map(([k, v]) => ({
    name: statusLabel(k),
    value: v,
    itemStyle: { color: hasOwn(statusColor, k) ? (statusColor[k] as string) : chartPalette[0] },
  })))
})
// 近 24 小时执行（成功/失败）——24h 分小时桶堆叠面积时间序列（2026-10-11
// 用户裁定方案 A）：任务名柱状图被手动证书任务高频执行压扁其他任务；时间
// 序列既消除频次压制，又新增「何时跑/何时挂」的分布信息。数据源
// GET /system/tasks/stats-24h-series（配置时区墙面小时，24 桶升序零填）。
// 失败序列堆在成功之上且只画面积不描边（DS-CH-15）：带描边时，零失败的那条线
// 与成功曲线逐点重合并盖在上面，健康实例的成功曲线整条是红的。
const statsBarOption = computed<EChartsOption>((): EChartsOption => {
  const buckets = series24h.value
  const successName = t('app.settings.taskMonitor.result.success')
  const failedName = t('app.settings.taskMonitor.result.failed')
  return {
    ...axisChartBase([successName, failedName], buckets.map(b => b.hour.slice(11, 16)), [
      lineSeries(successName, chartPalette[1], buckets.map(b => b.success), { stack: 'runs', symbol: 'none', areaStyle: { opacity: 0.35 }, itemStyle: { color: chartPalette[1] } }),
      lineSeries(failedName, chartPalette[4], buckets.map(b => b.failed), { stack: 'runs', symbol: 'none', lineStyle: { width: 0 }, areaStyle: { opacity: 0.35 }, itemStyle: { color: chartPalette[4] } }),
    ], { legendTop: true, xAxisExtra: { boundaryGap: false, axisLabel: { interval: 3 } }, yExtra: { minInterval: 1 } }),
    animation: false,
  }
})

// ===== 操作 =====
// 请求调用原在 confirm 的 try 之外 → 失败产生 unhandled
// rejection；且无重入守卫（快速双击叠加多个确认框/重复请求）。统一范式：
// pending 守卫 → confirm → try/catch 包住请求 → finally 释放。
const taskActionPendingId = ref<string | null>(null)

interface TaskActionOptions {
  /** 可选确认框（占位在其之前完成——快速双击只出现一个框）。 */
  confirm?: { message: string; title: string; type?: 'warning' | 'info'; confirmButtonText: string }
  request: () => Promise<APIResponse>
  successFallback: string
  failureLabel: string
  /** 失败后回读服务端真实状态（开关类操作用）。 */
  refreshOnError?: boolean
}

/**
 * 任务操作统一执行器：占位守卫 → 确认 → 请求 → 记录失败
 * → 释放占位。原实现把 request 放在 confirm 的 try 之外（失败 unhandled
 * rejection）且无重入守卫（双击叠加确认框/重复请求）。
 */
async function runTaskAction(row: TaskInfo, options: TaskActionOptions): Promise<void> {
  if (taskActionPendingId.value !== null) return
  // 函数级纵深守卫：按钮 :disabled 只是入口层，角色/只读态可能在页面停留期间
  // 变化（另标签降权、整机切从节点）——此处再守一道，避免重渲染窗口内的点击
  // 绕过入口直发写请求（后端仍会 403，但用户只会看到莫名其妙的报错）。
  if (!canOperate.value) return
  taskActionPendingId.value = row.id
  try {
    if (options.confirm) {
      try {
        await ElMessageBox.confirm(options.confirm.message, options.confirm.title, {
          type: options.confirm.type ?? 'warning',
          confirmButtonText: options.confirm.confirmButtonText,
        })
      } catch {
        return // 用户取消：不请求
      }
    }
    const res = await options.request()
    mfaAwareSuccess(localizeTaskMessage(res.message ?? '', row) || options.successFallback)
    void refreshNow().catch(() => {})
  } catch (error: unknown) {
    // 全局拦截器已 toast；仅记录，避免 unhandled rejection
    console.error(`${options.failureLabel} failed`, error)
    if (options.refreshOnError) void refreshNow().catch(() => {})
  } finally {
    if (taskActionPendingId.value === row.id) taskActionPendingId.value = null
  }
}

// 证书行冷却不再禁用手动运行（2026-11-02 用户裁定），文案按实门口径披露
// （2026-11-07 用户裁定）：触发请求不带 force。后端为每行下发
// cert_job_ca_cooldown_active（CA 退避窗口判定布尔）——窗口内触发默认被拒
// （可 ?force 越过，出口在证书任务页「重签」）；仅通用冷却的行（如达重签
// 上限后 ca_available_after 为空的 failed 行）触发放行并留越冷审计，tooltip
// 不得声称被拒。null 仍是「永久不可重试」禁用态。非证书行恒 0 不进此路径。
const runCooldownReason = (row: TaskInfo): string => {
  if (row.retry_cooldown_seconds === null) return t('app.settings.taskMonitor.cooldown.permanent')
  const seconds = Number(row.retry_cooldown_seconds ?? 0)
  if (!Number.isFinite(seconds) || seconds <= 0) return ''
  const minutes = Math.ceil(seconds / 60)
  if (row.cert_job_ca_cooldown_active) {
    return t('app.settings.taskMonitor.cooldown.caWindow', { minutes })
  }
  return t('app.settings.taskMonitor.cooldown.normal', { minutes })
}

const onTrigger = (row: TaskInfo): Promise<void> => runTaskAction(row, {
  confirm: { message: t('app.settings.taskMonitor.runConfirm', { name: taskDisplayName(row) }), title: t('app.settings.taskMonitor.actions.triggerTitle'), type: 'info', confirmButtonText: t('app.settings.taskMonitor.actions.execute') },
  request: () => request.post<APIResponse>(`/system/tasks/${row.id}/trigger`),
  successFallback: t('app.settings.taskMonitor.messages.triggered'),
  failureLabel: 'trigger task',
})

const onToggle = async (row: TaskInfo, enabled: boolean): Promise<void> => {
  if (isBusinessDrivenTask(row)) {
    toast.warning(t('app.settings.taskMonitor.messages.businessDrivenWarn'))
    return
  }
  // 停止定时/循环/常驻调度一律二次确认（DESIGN_SPEC §14）：停止后任务不再自动
  // 执行，而偏好已落库（重启不复活）——静默停调的影响与常驻族同级。常驻族沿用
  // stopConfirm（功能中断），定时/循环用 scheduleStopConfirm（不再自动执行）；
  // 开启方向不确认（恢复动作无破坏性）。
  const needConfirm = !enabled && row.kind !== 'oneshot'
  const confirm = !needConfirm
    ? undefined
    : row.kind === 'daemon'
      ? { message: t('app.settings.taskMonitor.stopConfirm', { name: taskDisplayName(row) }), title: t('app.settings.taskMonitor.actions.daemonControlTitle'), confirmButtonText: t('app.settings.taskMonitor.actions.stop') }
      : { message: t('app.settings.taskMonitor.scheduleStopConfirm', { name: taskDisplayName(row) }), title: t('app.settings.taskMonitor.actions.scheduleControlTitle'), confirmButtonText: t('app.settings.taskMonitor.actions.stop') }
  await runTaskAction(row, {
    confirm,
    request: () => request.post<APIResponse>(`/system/tasks/${row.id}/toggle`, { enabled }),
    successFallback: t('app.settings.taskMonitor.messages.updated'),
    failureLabel: 'toggle task',
    refreshOnError: true,
  })
}

const onCancel = (row: TaskInfo): Promise<void> => runTaskAction(row, {
  confirm: { message: t('app.settings.taskMonitor.cancelConfirm', { name: taskDisplayName(row) }), title: t('app.settings.taskMonitor.actions.cancelTitle'), confirmButtonText: t('app.settings.taskMonitor.actions.cancelTask') },
  request: () => request.post<APIResponse>(`/system/tasks/${row.id}/cancel`),
  successFallback: t('app.settings.taskMonitor.messages.cancelSent'),
  failureLabel: 'cancel task',
})

// 常驻行操作列「重启」（control restart——启停已由调度列开关承担）
const onRestart = (row: TaskInfo): Promise<void> => runTaskAction(row, {
  confirm: { message: t('app.settings.taskMonitor.restartConfirm', { name: taskDisplayName(row) }), title: t('app.settings.taskMonitor.actions.daemonControlTitle'), confirmButtonText: t('app.settings.taskMonitor.actions.restart') },
  request: () => request.post<APIResponse>(`/system/tasks/${row.id}/control`, { action: 'restart' }),
  successFallback: t('app.settings.taskMonitor.messages.restarted'),
  failureLabel: 'restart task',
})

// ===== 详情 =====
const detailVisible = ref(false)
// 详情按 id 从最新 tasks 派生（此前持有打开时的行快照——轮询每轮整体替换
// tasks 后，状态/24h 计数/下次执行在弹框内永远不再更新）。行从列表消失（cert-job
// 完成退役）时退回打开时的行，避免正文瞬间清空。
const detailTaskId = ref<string | null>(null)
const detailSeed = ref<TaskInfo | null>(null)
const detailTask = computed<TaskInfo | null>(() => {
  const id = detailTaskId.value
  if (!id) return null
  return tasks.value.find(t => t.id === id) ?? detailSeed.value
})
const history = ref<RunRecord[]>([])
// 详情弹框业务摘要文本（业务事实位，键化渲染；无摘要/未知码=空串不渲染条目）。主摘要之后
// 按序渲染宿主行携带的次要摘要（并入子步骤的业务事实，如 cloud-agent 行上的众包上报进度）。
const detailBusinessTexts = computed(() =>
  [detailTask.value?.business_detail, ...(detailTask.value?.business_detail?.extra ?? [])].map(businessDetailText).filter(Boolean),
)
const detailBusinessText = computed(() => detailBusinessTexts.value.join('\n'))
const detailIcon = computed(() => (detailTask.value?.category === '证书' ? Lock : detailTask.value?.category === '备份' ? Box : Monitor))
const detailTone = computed((): 'primary' | 'success' | 'warning' | 'danger' | undefined => {
  const st = detailTask.value?.status
  if (st === 'failed') return 'danger'
  if (st === 'running') return 'primary'
  return undefined
})
const isCertJobRow = (id: string): boolean => id.startsWith('cert-job:')
// cert-job 动态行无引擎运行历史——历史区域接 cert_jobs 数据源（每规则+域名
// 单行在册，展示该签发任务当前记录）
const historyTitle = computed(() =>
  detailTask.value && isCertJobRow(detailTask.value.id) ? t('app.settings.taskMonitor.history.certJobsTitle') : t('app.settings.taskMonitor.history.runsTitle', { count: history.value.length }))
// cert-job 动态行历史与引擎族同端点（GET /system/tasks/:id/history 的
// cert-job 分支直接返回 RunRecord 形状，时间已按配置时区转换）——
// 前端不再自建映射（字段推导/时区转换双实现漂移面收敛到后端单源）。
let detailSeq = 0
// 详情历史加载失败显性化（原静默 catch 呈现为空「运行历史」，与
// 无记录不可区分）
const detailHistoryError = ref(false)
const openDetail = async (row: TaskInfo) => {
  const seq = ++detailSeq
  detailTaskId.value = row.id
  detailSeed.value = row
  detailVisible.value = true
  history.value = []
  detailHistoryError.value = false
  try {
    const res = await request.get<APIResponse<{ runs: RunRecord[] }>>(`/system/tasks/${row.id}/history`, { silent: true })
    if (!res.data || !Array.isArray(res.data.runs)) throw new Error('missing task history data')
    if (seq === detailSeq) history.value = res.data.runs
  } catch {
    if (seq === detailSeq) detailHistoryError.value = true
  }

}

// ===== 日志抽屉（content 纯文本解析） =====
const logsVisible = ref(false)
const logsText = ref('')
const logsTask = ref<TaskInfo | null>(null)
const logsTaskStorageKey = computed(() => logsTask.value ? `task:${logsTask.value.id}` : 'tasks')
// 统计条显示名：任务族名走词条（taskDisplayName），后缀词条化——后端下发的
// name 是 `<中文任务名>日志`，英文界面直出即中文混入。
const logsStorageLabel = computed(() =>
  logsTask.value ? t('common.app.views.logStorage.taskLogName', { name: taskDisplayName(logsTask.value) }) : '')
const logContainerRef = ref<HTMLElement | null>(null)
// 日志加载失败显性化（原静默）；轮询收敛
// useLogTailPolling 单源——补上本页原缺的后台标签页暂停。
const logsLoadError = ref(false)
// 截断标志由后端给（truncated），提示行前端渲染（zh/en）——内容本身不再混入
// 中文提示行，英文界面/机器消费方只看到日志正文。
const logsTruncated = ref(false)
// 自动刷新开关（照 Caddy 日志查看器）：关=停轮询、开=重启并立即刷新。
const logAutoRefresh = ref(true)
const taskLogEndpoint = (id: string): string =>
  id.startsWith('cert-job:') ? `/certificates/jobs/${id.slice(9)}/logs` : `/system/tasks/${id}/logs`
const logsTail = useLogTailPolling({
  interval: 5000,
  content: logsText,
  container: logContainerRef,
  isActive: () => logsVisible.value && logsTask.value !== null,
  fetch: async () => {
    const task = logsTask.value
    if (!task) return null
    const res = await request.get<APIResponse<{ content: string; truncated?: boolean }>>(taskLogEndpoint(task.id), { silent: true })
    // 先确认仍是同一任务，再清错误态：切任务后迟到的成功不得清掉新任务的失败提示。
    if (logsTask.value?.id !== task.id) return null
    if (!res.data) throw new TypeError(t('app.settings.taskMonitor.messages.logsRespMissingData'))
    logsLoadError.value = false
    logsTruncated.value = res.data.truncated === true
    return res.data.content.trim()
  },
  onError: () => { logsLoadError.value = true },
})
const openLogs = (row: TaskInfo): void => {
  // 先清空上一任务内容并同步装定时器（start 内部即此序）——不再清空
  // 残留，也不会出现「首拉未完成就关闭 → await 后续体又装 interval」的关闭后
  // 永久轮询。
  logsTask.value = row
  logsVisible.value = true
  logsText.value = ''
  logsLoadError.value = false
  logsTruncated.value = false
  if (logAutoRefresh.value) logsTail.start()
  else void logsTail.refresh()
}
const closeLogs = (): void => {
  logsTail.stop()
  logsTask.value = null
  logsText.value = ''
  logsTruncated.value = false
}
// 自动刷新开关：弹框开着才联动（关闭中的开关变化不装定时器）。
watch(logAutoRefresh, (enabled) => {
  if (!logsVisible.value) return
  if (enabled) logsTail.start()
  else logsTail.stop()
})
onUnmounted(closeLogs)



// ===== 文案 =====
// 状态列方案 A（2026-10-12 用户裁定）：只承载执行语义——running/idle/failed
// 三态（cert-job 动态行同口径：退役/终态成功归 idle，证书业务生命周期态
// 由业务文本承载，不进状态列）。
// stopped/disabled 已从引擎族状态产出退役（调度语义归开关列 loop_on&&enabled）。
// setLocale 走整页重载:模块级词条表在加载期求值即随 locale,无响应式需求
const statusLabels: Record<string, string> = {
  running: t('app.settings.taskMonitor.status.running'), idle: t('app.settings.taskMonitor.status.idle'), failed: t('app.settings.taskMonitor.status.failed'),
}
// 状态列兜底只回显原值——禁止把 cert_jobs 业务生命周期态（issued/waiting_ca…）
// 经证书标签兜底渲染进状态列（2026-10-22 用户裁定三态词表）。
const statusLabel = (s: string) => hasOwn(statusLabels, s) ? statusLabels[s] : s
// v2.0 四类型：定时(蓝)/常驻(绿)/循环(青)/触发(橙)
const kindLabels: Record<string, string> = { scheduled: t('app.settings.taskMonitor.kind.scheduled'), daemon: t('app.settings.taskMonitor.kind.daemon'), periodic: t('app.settings.taskMonitor.kind.periodic'), oneshot: t('app.settings.taskMonitor.kind.oneshot') }
const kindLabel = (k: string) => hasOwn(kindLabels, k) ? kindLabels[k] : k
const isBusinessDrivenTask = (row: TaskInfo) => !!row.business_driven
// 引擎自行停调的恢复入口与用户主动停止不同：业务驱动任务的调度开关在本页
// 只读（后端 400），须到对应业务页重新保存那个开关（setter 会重新对齐调度）；
// 其余任务直接打开本页开关即恢复。空串=非引擎停调。
// 业务页/开关名按任务 id 查 utils/businessTaskRecovery（自动备份、自动封禁的
// 恢复入口都不是「自动更新」开关）；未登记 id 回落通用「对应业务页」文案。
const scheduleStoppedTip = (row: TaskInfo) => {
  if (!row.schedule_stopped_reason) return ''
  if (row.schedule_stopped_reason !== 'fail-streak') {
    return t('app.settings.taskMonitor.stopTip.generic')
  }
  const head = t('app.settings.taskMonitor.stopTip.head')
  if (!isBusinessDrivenTask(row)) {
    return t('app.settings.taskMonitor.stopTip.genericFix', { head })
  }
  const targetKey = businessTaskRecoveryTargetKey(row.id)
  return targetKey
    ? t('app.settings.taskMonitor.stopTip.businessDriven', { head, target: t(targetKey) })
    : t('app.settings.taskMonitor.stopTip.businessDrivenGeneric', { head })
}

// 分类显示名映射(后端 category 为 zh 码;分类页签与徽标经此翻译)
const categoryLabel = (c: string): string => {
  const keys: Record<string, string> = { '安全防护': 'security', '证书': 'certs', '备份': 'backup', '云服务': 'cloud', '集群': 'cluster', '系统': 'system', '通知': 'notifications' }
  return hasOwn(keys, c) ? t(`app.settings.taskMonitor.categories.${keys[c]}`) : c
}

// caddy-restart（Caddy 崩溃自愈 watcher 通道）此前裸显
// 英文 token——补中文标签，未列触发值仍回退原文。
const triggerLabels: Record<string, string> = { manual: t('app.settings.taskMonitor.trigger.manual'), auto: t('app.settings.taskMonitor.trigger.auto'), schedule: t('app.settings.taskMonitor.trigger.schedule'), queue: t('app.settings.taskMonitor.trigger.queue'), startup: t('app.settings.taskMonitor.trigger.startup'), 'caddy-restart': t('app.settings.taskMonitor.trigger.caddyRestart') }
const triggerLabel = (key: string) => (hasOwn(triggerLabels, key) ? triggerLabels[key] : key) || '—'
// 结果词表=引擎 task_runs 结果域自有映射（running/success/failed/cancelled/
// skipped/interrupted，与 GET /system/tasks/:id/history 的 status 枚举同源）；
// 未知值显性回显「未知」。cert-job 动态行的业务态由后端单源
// services.CertJobTaskResult 映射进本词表（issued/downloaded→success、
// failed→failed、disabled→skipped、其余含限流停车→running），列表与历史
// 同口径——业务生命周期细节由 message/免费证书页承载，前端不借用 cert_jobs
// 状态机词表（进了结果列只会域错位误导）。
const resultLabels: Record<string, string> = { success: t('app.settings.taskMonitor.result.success'), failed: t('app.settings.taskMonitor.result.failed'), cancelled: t('app.settings.taskMonitor.result.cancelled'), interrupted: t('app.settings.taskMonitor.result.interrupted'), running: t('app.settings.taskMonitor.result.running'), skipped: t('app.settings.taskMonitor.result.skipped') }
const statusResultLabel = (r: string): string =>
  hasOwn(resultLabels, r) ? resultLabels[r]! : t('app.settings.taskMonitor.status.unknown')

// 时间显示（时区基本原则 2026-10-11 用户重申）：task_runs 由引擎按**配置时区**
// 写入无时区字符串（engineNowStr=CurrentLocation）——原样渲染即配置时区，禁止
// 再作任何时区换算。曾委托 formatDate（其把无时区串强制按 UTC 解析再转
// 配置时区），任务时间全部被 +8h 偏移（22:12→次日 06:12 实证）；formatDate 其余
// 消费方（audit/cert_jobs/nodes 等 UTC 存储族）不受影响、保持原样。
// 两族的边界与禁止面同时写在 utils/date.ts 的 formatDate 文档里（新增调用点先读那里）。
const fmtTime = (s?: string) => {
  if (!s) return ''
  return s.replace('T', ' ').replace(/\.\d+/g, '').replace(/Z$/, '')
}
const fmtDuration = (ms?: number) => {
  if (!ms || ms <= 0) return '—'
  if (ms < 1000) return `${ms}ms`
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`
  return `${Math.floor(ms / 60000)}m${Math.round((ms % 60000) / 1000)}s`
}
</script>

<style scoped>
.tm-filter-group { display: flex; align-items: center; gap: 12px; margin-left: auto; }
.tm-search-input { width: 220px; }
/* 卡片/横幅标题图标 16px——不得写裸 .title-icon（会压小全局 20px 页头图标，
   与 page-desc 缩进错位，同类事故见 SecurityOverview）；限定到本页容器内。 */

/* KPI 四卡 */
.tm-kpis { margin-bottom: 0; }

/* 队列横幅 */
.tm-cq-banner :deep(.el-card__body) { padding: 12px 20px; }
.tm-cq-banner-inner { display: flex; align-items: center; gap: 16px; }
.tm-cq-banner-title { display: flex; align-items: center; gap: 6px; font-size: var(--fs-base); font-weight: 600; color: var(--text-primary); white-space: nowrap; }
.tm-cq-banner-stats { display: flex; gap: 12px; }
.tm-cq-chip { font-size: var(--fs-note); color: var(--text-secondary); white-space: nowrap; }
.tm-cq-chip b { font-weight: 700; color: var(--text-primary); margin-left: 2px; }
.tm-c-run { color: var(--primary) !important; } .tm-c-wait { color: var(--cyan) !important; }
.tm-cq-banner-live { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; overflow: hidden; }
/* 域名 chip 用 StatusTag（DS-TG-9：语义标签只经 StatusTag），此处只留点标记间距 */
.tm-cq-domain-chip .tm-cq-dot { margin-left: 6px; }
.tm-cq-dot { width: 8px; height: 8px; border-radius: 0; background: var(--primary); }
.tm-cq-dot--queued, .tm-cq-dot--pending { background: var(--warning); }
.tm-cq-dot--waiting_ca { background: var(--cyan); }
.tm-cq-idle { font-size: var(--fs-note); color: var(--text-muted); }
.tm-cq-more { font-size: var(--fs-note); color: var(--text-muted); text-align: center; padding-top: 4px; }

/* 图表容器与骨架高度由全局 .chart-body--sm / .chart-skeleton 契约提供（DS-CH-4/9/12）。 */
.tm-count { font-size: var(--fs-note); color: var(--text-secondary); font-weight: 400; background: var(--surface-hover); border-radius: 0; padding: 1px 8px; }

/* 表格 */
:deep(.tm-nowrap-table .cell) { white-space: nowrap; }
/* 操作列：单一 flex 行，禁用按钮 tooltip 的包裹节点不得是块级元素（否则“运行”独占一行）。
   gap 统一承担间距；显式清零 el-button 相邻 margin-left——tooltip 包裹 span 会打断
   Element Plus 的相邻按钮 margin 规则，导致“运行”与“重启”行间距不一致。 */
:deep(.tm-nowrap-table .tm-op-cell .cell) { display: flex; flex-wrap: nowrap; align-items: center; gap: 12px; }
:deep(.tm-nowrap-table .tm-op-cell .el-button) { margin-left: 0; }
.tm-op-trigger { display: inline-flex; align-items: center; }
.tm-task-name { font-weight: 500; }
/* DS-TB-28 分类页签：页签只做导航（任务表在页签下方），空内容区不占高度；
   页签栏下边距取间距令牌。 */
.tm-category-tabs :deep(.el-tabs__content) { display: none; }
.tm-category-tabs :deep(.el-tabs__header) { margin-bottom: var(--sp-16); }
.tm-tab-count { margin-left: var(--sp-8); }
.tm-status { display: inline-flex; align-items: center; gap: 6px; font-size: var(--fs-note); }
.tm-dot { width: 8px; height: 8px; border-radius: 0; background: var(--tm-c, var(--text-muted)); box-shadow: 0 0 6px var(--tm-c, transparent); }
.tm-status[data-status="running"] { --tm-c: var(--primary); }
.tm-status[data-status="failed"] { --tm-c: var(--danger); }
.tm-status[data-status="idle"] { --tm-c: var(--text-muted); }
.tm-dim { color: var(--el-text-color-placeholder); }
.tm-ok { color: var(--success); font-weight: 600; }
.tm-bad { color: var(--danger); font-weight: 600; }
/* 调度列：停调红标与恢复开关同一行（标签只在引擎停调时出现，开关由业务驱动
   与否决定——业务驱动行的恢复入口在业务页，本页只读） */
.tm-schedule-cell { display: inline-flex; align-items: center; gap: 6px; }

/* tooltip 提示 */
:global(.tm-name-tip) { max-width: 380px; }
.tm-tip-title { font-weight: 600; margin-bottom: 4px; }
.tm-tip-cadence { font-size: var(--fs-note); opacity: .85; margin-bottom: 2px; }
.tm-tip-desc { font-size: var(--fs-note); line-height: 1.6; }
.tm-tip-sep { height: 6px; }

/* 详情弹框（DESIGN_SPEC §27.32 / DS-DG-9，2026-11-26 第四轮用户裁定）：
 * 宽=按内容收缩（fit-content，上限 900）、高 80vh（正文自滚）、运行历史视口 ≥10 行。
 * class 落在 .el-dialog 本体上（不是它的祖先、也不是本组件根元素），而 scoped 样式
 * 只给根元素加 data-v —— 必须用 :global 命中；旧写法 `.tm-detail-dialog .el-dialog`
 * 一条都没命中（实测展开到 1185×287：max-width / 80vh 全失效）。 */
:global(.tm-detail-dialog) {
  width: fit-content !important;
  max-width: min(94vw, 900px);
  display: flex;
  flex-direction: column;
  height: 80vh;
}
:global(.tm-detail-dialog .el-dialog__body) { flex: 1 1 auto; min-height: 0; max-height: none; overflow-y: auto; }
:global(.tm-detail-dialog .tm-detail) { min-height: 0; }
/* 运行历史表：视口 10 行（10×44 + 表头 44 = 484），更多行走表内滚动；
   行高 44 用表格令牌覆盖（--row-h 全站 52，此处紧凑一档）。 */
.tm-history-table { flex: 0 0 auto; --row-h: 44px; --cell-pad-y: 10px; }
/* 详情 */
.tm-detail { display: flex; flex-direction: column; gap: 12px; }
.tm-detail > .dialog-panel + .dialog-panel { margin-top: 0; }
.tm-detail-descs :deep(.el-descriptions__label) { white-space: nowrap; }
.tm-detail-descs :deep(.el-descriptions__content .el-tag) { vertical-align: middle; margin-left: 4px; }
.tm-inline-flex { display: inline-flex; align-items: center; gap: 2px; }
.tm-detail-msg { font-size: var(--fs-note); color: var(--el-text-color-secondary); }

/* 日志：容器/工具条/提示行几何与色彩全部收敛 main.css（DS-LG 单源）；
   本页只保留 footer 内的开关/提示语义类。 */
.tm-log-auto-refresh { display: inline-flex; align-items: center; gap: 6px; font-size: var(--fs-note); color: var(--text-secondary); margin-right: 12px; }
.tm-log-refresh-hint { font-size: var(--fs-note); color: var(--text-muted); }
</style>

