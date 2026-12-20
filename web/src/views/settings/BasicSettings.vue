<template>
  <div class="page-stack basic-settings-layout">
    <div class="basic-settings-column basic-settings-column--primary">
    <SectionCard class="basic-settings-form-card" :title="t('app.settings.basic.title')">
      <template #icon><el-icon><Setting /></el-icon></template>
        <!-- 页级设置卡内容栅格（§27.29.6）：字段与说明同一行；竖条分区标题同时承担区域分隔。 -->
        <el-form label-position="left" label-width="auto" :model="settings" class="settings-form page-form settings-grid settings-grid--notes" :disabled="formFrozen">
          <DialogSectionHeader :title="t('app.settings.basic.groups.logRetention')" />
          <el-form-item :label="t('app.settings.basic.log.appLogLevel')">
            <el-select v-model="settings.log_level" :disabled="formFrozen" style="width: 160px">
              <el-option label="Debug" value="debug" />
              <el-option label="Info" value="info" />
              <el-option label="Warning" value="warn" />
              <el-option label="Error" value="error" />
            </el-select>
            <FormNote :text="t('app.settings.basic.log.appLogLevelHint')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.log.taskLogSize')">
            <el-input-number v-model="settings.task_log_size_mb" :disabled="formFrozen" :min="1" :max="1024" controls-position="right" style="width: 160px;" />
            <FormNote :text="t('app.settings.basic.log.taskLogSizeHint')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.log.runLogSize')">
            <el-input-number v-model="settings.runtime_log_size_mb" :disabled="formFrozen" :min="1" :max="1024" controls-position="right" style="width: 160px;" />
            <FormNote :text="t('app.settings.basic.log.runLogSizeHint')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.appLog.label')" for="app-log-view-static">
            <input type="text" id="app-log-view-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <el-button size="small" :icon="View" @click="openAppLogDialog">{{ t('app.settings.basic.appLog.viewBtn') }}</el-button>
            <FormNote :text="t('app.settings.basic.appLog.viewHint')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.log.auditRetention')">
            <el-input-number v-model="settings.audit_retention_months" :disabled="formFrozen" :min="1" :max="12" controls-position="right" style="width: 160px;" />
            <FormNote :text="t('app.settings.basic.log.auditRetentionHint')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.log.secEventRetention')">
            <el-input-number v-model="seRetentionDays" :disabled="formFrozen" :min="1" :max="3650" :step="30" controls-position="right" style="width: 160px;" />
            <FormNote :text="t('app.settings.basic.log.daysUnit')" />
            <!-- 清理口径（含行数上限）归属于「安全事件保留」这一组，不再浮在表单级、
                 与它描述的字段相隔一行。 -->
            <FormNote block scope="field"><p>{{ t('app.settings.basic.log.secEventCleanupHint') }}</p></FormNote>
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.log.rowCap')">
            <el-input-number v-model="seRowCap" :disabled="formFrozen" :min="1" :max="100000000" :step="100000" controls-position="right" style="width: 160px;" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.log.notifyRetention')">
            <el-input-number v-model="settings.notification_delivery_retention_days" :disabled="formFrozen" :min="1" :max="3650" :step="30" controls-position="right" style="width: 160px;" />
            <FormNote :text="t('app.settings.basic.log.daysUnit')" />
            <FormNote block scope="field"><p>{{ t('app.settings.basic.log.notifyRetentionHint') }}</p></FormNote>
          </el-form-item>

          <DialogSectionHeader :title="t('app.settings.basic.groups.loginRegion')" />
          <el-form-item :label="t('app.settings.basic.log.loginExpiry')">
            <el-input-number v-model="settings.jwt_expire_minutes" :disabled="formFrozen" :min="1" :max="1440" controls-position="right" style="width: 160px;" />
            <FormNote :text="t('app.settings.basic.log.loginExpiryHint')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.tz.label')">
            <el-select v-model="settings.timezone" :disabled="formFrozen" filterable allow-create default-first-option class="compact-select">
              <el-option v-for="opt in timezoneOptions" :key="opt.value" :label="opt.label" :value="opt.value" />
            </el-select>
            <FormNote block scope="field"><p>{{ t('app.settings.basic.tz.hint') }}</p></FormNote>
          </el-form-item>

          <DialogSectionHeader :title="t('app.settings.basic.groups.threatScreen')" />
          <el-form-item :label="t('app.settings.basic.map.siteLocation')">
            <el-select v-model="siteLocationKey" :disabled="formFrozen" filterable clearable :placeholder="t('app.settings.basic.map.siteLocationPlaceholder')" style="width: 320px" @change="applySiteLocation">
              <el-option-group :label="t('app.settings.basic.map.chinaProvincesGroup')">
                <el-option v-for="item in CHINA_SITE_CHOICES" :key="item.key" :label="siteChoiceLabel(item)" :value="item.key" />
              </el-option-group>
              <el-option-group :label="t('app.settings.basic.map.overseasGroup')">
                <el-option v-for="item in COUNTRY_SITE_CHOICES" :key="item.key" :label="siteChoiceLabel(item)" :value="item.key" />
              </el-option-group>
            </el-select>
            <FormNote block scope="field"><p>{{ t('app.settings.basic.siteCoord', { lat: (settings.server_map_lat ?? 0).toFixed(4), lng: (settings.server_map_lon ?? 0).toFixed(4) }) }}</p></FormNote>
            <FormNote block scope="field"><p>{{ t('app.settings.basic.map.siteLocationHint') }}</p></FormNote>
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.map.visualMode')" for="radio---3">
            <input type="text" id="radio---3" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <el-radio-group v-model="threatScreenMode" :disabled="formFrozen">
              <el-radio value="map">{{ t('app.settings.basic.map.visualMap') }}</el-radio>
              <el-radio value="globe">{{ t('app.settings.basic.map.visualGlobe') }}</el-radio>
            </el-radio-group>
            <FormNote block scope="field"><p>{{ t('app.settings.basic.map.visualModeHint') }}</p></FormNote>
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.map.trafficSample')">
            <el-select v-model="trafficSampleN" :disabled="formFrozen" style="width: 160px">
              <el-option :label="t('app.settings.basic.map.sampleAdaptive')" :value="-1" />
              <el-option :label="t('app.settings.basic.map.sampleOff')" :value="0" />
            </el-select>
            <FormNote block scope="field"><p>{{ t('app.settings.basic.map.trafficSampleHint') }}</p></FormNote>
          </el-form-item>

          <DialogSectionHeader :title="t('app.settings.basic.groups.downloadToken')" />
          <el-form-item :label="t('app.settings.basic.proxy.label')">
            <el-select v-model="githubProxyUrl" :disabled="formFrozen || !githubProxyLoaded" style="width: 160px" :placeholder="githubProxyLoaded ? t('app.settings.basic.proxy.selectPlaceholder') : t('app.settings.basic.proxy.notLoadedShort')">
              <el-option
                v-for="option in githubProxyOptions"
                :key="option.value"
                :label="option.label"
                :value="option.value"
              />
            </el-select>
            <FormNote v-if="githubProxyLoaded" :text="t('app.settings.basic.proxy.hint')" />
            <FormNote v-else :text="t('app.settings.basic.proxy.notLoaded')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.proxy.accessToken')">
            <el-input
              v-model="githubTokenInput"
              type="password"
              show-password
              style="width: 320px"
              :placeholder="settings.has_github_token ? t('app.settings.basic.proxy.tokenConfiguredPlaceholder') : t('app.settings.basic.proxy.tokenMissingPlaceholder')"
              :disabled="formFrozen"
              maxlength="255"
              @input="githubTokenClearPending = false"
            />
            <el-button v-if="settings.has_github_token && !githubTokenClearPending" type="danger" link size="small" style="margin-left: 8px" :disabled="formFrozen" @click="clearGithubToken">{{ t('app.settings.basic.proxy.clearBtn') }}</el-button>
            <el-text v-if="githubTokenClearPending" type="danger" size="small" style="margin-left: 8px">{{ t('app.settings.basic.proxy.clearPending') }}</el-text>
            <FormNote block scope="field"><p>{{ t('app.settings.basic.proxy.tokenHint') }}<el-link type="primary" href="https://github.com/settings/tokens" target="_blank" rel="noopener">{{ t('app.settings.basic.proxy.tokenCreateLink') }}</el-link>{{ t('app.settings.basic.proxy.tokenScopeNote') }}</p></FormNote>
          </el-form-item>

          <DialogSectionHeader :title="t('app.settings.basic.groups.securityAccess')" />
          <el-form-item :label="t('app.settings.basic.security.mfaLabel')">
            <el-switch v-model="settings.mfa_write_guard" :disabled="formFrozen" />
            <FormNote :text="t('app.settings.basic.security.mfaHint')" />
            <AccessibleLink type="info" underline="never" size="small" class="tip-link" style="margin-left: 6px" @click="mfaScopeVisible = true">{{ t('app.settings.basic.security.mfaScopeLink') }}</AccessibleLink>
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.security.lockout')">
            <el-switch v-model="settings.mfa_lockout_enabled" :disabled="formFrozen" />
            <FormNote :text="t('app.settings.basic.security.lockoutHint')" />
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.tls.forceLabel')">
            <el-switch v-model="adminTls.enabled" :disabled="formFrozen || !adminTlsLoaded" @change="onAdminTlsToggle" />
            <el-button v-if="adminTls.enabled" size="small" style="margin-left: 8px;" :disabled="formFrozen" @click="openAdminTlsDialog">{{ t('app.settings.basic.tls.configBtn') }}</el-button>
            <!-- 降级读优先于暂存/失败提示：开关当前显示的是后端降级值，
                 用户必须先知道「不可信」再考虑其它动作（重试走同一读路径）。 -->
            <template v-if="adminTlsUnavailable">
              <el-text type="danger" size="small" style="margin-left: 8px">{{ t('app.settings.basic.tls.readFailUntrusted') }}</el-text>
              <AccessibleLink type="primary" underline="never" size="small" style="margin-left: 6px" @click="retryLoadAdminTls">{{ t('app.settings.basic.actions.retry') }}</AccessibleLink>
            </template>
            <el-text v-else-if="adminTlsDirty" type="warning" size="small" style="margin-left: 8px">{{ t('app.settings.basic.tls.stagedNote') }}</el-text>
            <!-- 读取失败显性化 + 重试（与 githubProxyLoaded 的提示同口径）-->
            <template v-else-if="adminTlsLoadFailed">
              <el-text type="danger" size="small" style="margin-left: 8px">{{ t('app.settings.basic.tls.readFailUnavailable') }}</el-text>
              <AccessibleLink type="primary" underline="never" size="small" style="margin-left: 6px" @click="retryLoadAdminTls">{{ t('app.settings.basic.actions.retry') }}</AccessibleLink>
            </template>
            <FormNote v-else :text="t('app.settings.basic.tls.forceHint')" />
            <!-- 库内证书不可读（fail-visible）：后端以 cert_info_error 显式申报，
                 页面必须消费——否则损坏证书与「未配置证书」在界面上无法区分。 -->
            <div v-if="adminTlsCertBroken" class="info-note-bar">
              <el-text type="danger" size="small" class="info-note-desc">
                {{ t('app.settings.basic.tls.certUnreadable', { error: adminTlsCertError }) }}
              </el-text>
            </div>
          </el-form-item>
          <el-form-item class="settings-save-row">
            <el-button size="default" type="primary" :loading="saving" :disabled="isReadOnly || !props.configLoaded" @click="handleSave">
              <el-icon><Check /></el-icon>
              <span class="btn-text">{{ t('app.settings.basic.actions.save') }}</span>
            </el-button>
          </el-form-item>
        </el-form>
    </SectionCard>

    <AppUpgradePanel
      class="basic-settings-upgrade-card"
      :disabled="isReadOnly"
      :current-version="appVersion"
      :update-available="updateAvailable"
      :update-badge-version="updateBadgeVersion"
      :edition-label="licenseEditionLabel"
      :edition="licenseSnapshotConfirmed ? status.edition : null"
      :edition-active="isProLicense"
      :cloud-services-off="cloudServicesOff"
      @open-update="openUpdateDialog"
    >
      <template #actions>
        <el-button size="small" :disabled="licenseBusy" @click="licenseCard?.openLicenseDialog()">
          {{ t('app.settings.license.manageEntry') }}
        </el-button>
      </template>

      <LicenseCard
        ref="licenseCard"
        v-model:license-key="licenseKey"
        :overview="licenseOverview"
        :snapshot-confirmed="licenseSnapshotConfirmed"
        :load-failed="licenseLoadFailed"
        :busy="licenseBusy"
        :activating="activating"
        :importing="licenseImporting"
        :syncing="syncing"
        :deactivating="deactivating"
        :cloud-opt-in-saving="cloudOptInSaving"
        :crowd-saving="crowdSaving"
        @reload="loadLicenseSnapshot"
        @activate="activate"
        @offline="onOfflineFile"
        @sync="sync"
        @deactivate="deactivate"
        @cloud-opt-in="setCloudOptIn"
        @crowd-opt-in="onCrowdToggle"
        @crowd-view-consent="openCrowdConsentDialog(true)"
        @cloud-visible="onCloudDialogVisible"
      />
    </AppUpgradePanel>
    </div>

    <div class="basic-settings-column basic-settings-column--secondary">
    <slot name="caddy" />
    <SectionCard class="info-card basic-settings-maintenance-card" :title="t('app.settings.basic.system.maintenanceTitle')">
      <template #icon><el-icon><Setting /></el-icon></template>
      <div class="info-list">
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.basic.system.runMode') }}</span>
          <div class="info-value">
            <StatusTag :tone="nodeModeTone(authStore.nodeMode)">
              {{ authStore.nodeMode === 'master' ? t('app.settings.basic.system.master') : authStore.nodeMode === 'slave' ? t('app.settings.basic.system.slave') : t('app.settings.basic.system.loading') }}
            </StatusTag>
          </div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.basic.system.backup') }}</span>
          <div class="backup-actions">
            <el-tooltip :show-after="200" :disabled="!backupDisabled" :content="t('app.settings.basic.system.backupDisabledTip')">
              <div><el-button size="small" :icon="Download" :disabled="backupDisabled" :loading="exporting" @click="openExportDialog">{{ t('app.settings.basic.system.export') }}</el-button></div>
            </el-tooltip>
            <el-tooltip :show-after="200" :disabled="!backupDisabled" :content="t('app.settings.basic.system.backupDisabledTip')">
              <div><el-button size="small" :icon="Upload" :disabled="backupDisabled" @click="triggerImport()">{{ t('app.settings.basic.system.import') }}</el-button></div>
            </el-tooltip>
            <el-tooltip :show-after="200" :disabled="!backupDisabled" :content="t('app.settings.basic.system.backupDisabledTip')">
              <div><el-button size="small" :icon="Timer" :disabled="backupDisabled" @click="openAutoBackupDialog">{{ t('app.settings.basic.autoBackup.title') }}</el-button></div>
            </el-tooltip>
          </div>
        </div>
        <!-- 云服务是系统维护项（DS-C-10）：行内常显开启状态，「管理配置」紧跟状态标签、与配置备份行的
             动作区同在第二列左对齐（不在行尾右对齐），打开同一个云服务弹框。 -->
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.basic.system.cloudService') }}</span>
          <div class="info-value">
            <StatusTag :tone="cloudServiceTone(cloudManagementLicensed, licenseOverview.cloud_opt_in)">{{ cloudServiceLabel }}</StatusTag>
            <el-button size="small" :disabled="licenseBusy" @click="licenseCard?.openCloudDialog()">{{ t('app.settings.basic.actions.manageConfig') }}</el-button>
          </div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.basic.system.restart') }}</span>
          <div class="info-value">
            <el-button size="small" type="danger" plain :disabled="isReadOnly" :loading="restarting" @click="handleRestart">{{ t('app.settings.basic.system.restartBtn') }}</el-button>
          </div>
        </div>
        <el-text type="info" size="small" class="backup-tip">{{ t('app.settings.basic.system.backupNote') }}</el-text>
      </div>
    </SectionCard>
    </div>

    <CloudServiceOffDialog
      :visible="cloudOffVisible"
      :busy="cloudOptInSaving"
      :items="cloudOffItems"
      @update:visible="cloudOffVisible = $event"
      @confirm="confirmCloudOff"
    />

    <el-dialog v-model="adminTlsDialogVisible" class="dlg-form" width="min(640px, 94vw)" destroy-on-close @closed="onAdminTlsDialogClose">
      <template #header>
        <DialogHeader :icon="Lock" :title="t('app.settings.basic.tls.title')"
          :subtitle="t('app.settings.basic.tls.subtitle')" />
      </template>
      <!-- 标签英文「Certificate source」18 字符，超 14 → 144 档（§26-6） -->
      <el-form label-position="left" label-width="auto">
        <el-form-item :label="t('app.settings.basic.tls.source')" for="radio---4">
          <input type="text" id="radio---4" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
          <el-radio-group v-model="adminTlsForm.mode" :aria-label="t('app.settings.basic.tls.source')">
            <el-radio value="selfsigned">{{ t('app.settings.basic.tls.selfsigned') }}</el-radio>
            <el-radio value="upload">{{ t('app.settings.basic.tls.upload') }}</el-radio>
          </el-radio-group>
        </el-form-item>
        <template v-if="adminTlsForm.mode === 'upload'">
          <div v-if="adminTlsReuseSaved" class="info-note-bar"><span class="info-note-desc">{{ t('app.settings.basic.tls.reuseSaved') }}</span></div>
          <el-form-item :label="t('app.settings.basic.tls.certFile')" for="tls-cert-file-static">
            <input type="text" id="tls-cert-file-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <div class="tls-file-field">
              <el-button size="small" @click="pickTlsFile('cert')">{{ t('app.settings.basic.tls.chooseFile') }}</el-button>
              <span class="tls-file-name" :class="{ 'is-empty': !adminTlsForm.certFile }">{{ adminTlsForm.certFile?.name ?? t('app.settings.basic.tls.noCertFile') }}</span>
            </div>
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.tls.keyFile')" for="tls-key-file-static">
            <input type="text" id="tls-key-file-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <div class="tls-file-field">
              <el-button size="small" @click="pickTlsFile('key')">{{ t('app.settings.basic.tls.chooseFile') }}</el-button>
              <span class="tls-file-name" :class="{ 'is-empty': !adminTlsForm.keyFile }">{{ adminTlsForm.keyFile?.name ?? t('app.settings.basic.tls.noKeyFile') }}</span>
            </div>
          </el-form-item>
          <el-form-item v-if="adminTlsForm.inspecting" label=" " for="tls-parsing-static">
            <input type="text" id="tls-parsing-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <el-text type="info" size="small">{{ t('app.settings.basic.tls.parsing') }}</el-text>
          </el-form-item>
          <!-- 失败原因必须常驻弹框内（toast 一闪而过；「确定」变灰需可解释） -->
          <div v-if="adminTlsForm.inspectError && !adminTlsForm.inspecting" class="info-note-bar">
            <el-text type="danger" size="small" class="info-note-desc">{{ adminTlsForm.inspectError }}</el-text>
          </div>
          <FormNote v-else-if="adminTlsMissingPairHint && !adminTlsForm.inspecting" block tone="warning"><p>{{ adminTlsMissingPairHint }}</p></FormNote>
          <template v-if="adminTlsForm.certInfo">
            <el-form-item label=" " for="tls-cert-info-static">
              <input type="text" id="tls-cert-info-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <div class="dialog-panel tls-cert-info">
                <DialogSectionHeader :title="t('app.settings.basic.tls.details')" />
                <div class="tls-cert-info-row"><span class="tls-cert-info-label">{{ t('app.settings.basic.tls.domain') }}</span><span>{{ adminTlsForm.certInfo.domain }}</span></div>
                <div class="tls-cert-info-row"><span class="tls-cert-info-label">{{ t('app.settings.basic.tls.issuer') }}</span><span>{{ adminTlsForm.certInfo.issuer }}</span></div>
                <div class="tls-cert-info-row"><span class="tls-cert-info-label">{{ t('app.settings.basic.tls.expiry') }}</span><span :class="{ 'is-expired': adminTlsForm.certInfo.days_left <= 0 }">{{ adminTlsForm.certInfo.not_after }}{{ t('app.settings.basic.tls.daysLeft', { days: adminTlsForm.certInfo.days_left }) }}</span></div>
              </div>
            </el-form-item>
          </template>
        </template>
        <FormNote v-if="adminTlsForm.mode === 'selfsigned'" block><p>{{ t('app.settings.basic.tls.selfsignedNote') }}</p></FormNote>
      </el-form>
      <template #footer>
        <el-button size="default" @click="adminTlsDialogVisible = false">{{ t('app.settings.basic.actions.cancel') }}</el-button>
        <el-button size="default" type="primary" :disabled="adminTlsConfirmBlocked" @click="confirmAdminTls">{{ t('app.settings.basic.actions.confirm') }}</el-button>
      </template>
    </el-dialog>
    <!-- 检查更新弹框：稳定版/测试版分 tab 展示（无更新内容的 tab 随条目隐藏），
         版本号 + 发布说明列表；说明文字一律插值渲染（textContent，禁 v-html）。 -->
    <el-dialog v-model="updateDialogVisible" class="dlg-form" width="min(640px, 94vw)">
      <template #header>
        <DialogHeader :icon="RefreshRight" :title="t('app.settings.basic.update.title')" :subtitle="t('app.settings.basic.update.subtitle')" />
      </template>
      <el-tabs v-model="updateActiveTab">
        <el-tab-pane v-if="stableUpdate" :label="t('app.settings.basic.update.stable')" name="stable">
          <div class="dialog-panel release-panel">
            <div class="release-version-row">
              <span class="release-version">{{ stableUpdate.version }}</span>
              <StatusTag tone="success">{{ t('app.settings.basic.update.stable') }}</StatusTag>
            </div>
            <p v-if="stableUpdate.theme" class="release-theme">{{ stableUpdate.theme }}</p>
            <ul v-if="stableUpdate.notes?.length" class="release-notes">
              <li v-for="note in stableUpdate.notes" :key="note">{{ note }}</li>
            </ul>
          </div>
        </el-tab-pane>
        <el-tab-pane v-if="betaUpdate" :label="t('app.settings.basic.update.beta')" name="beta">
          <div class="dialog-panel release-panel">
            <div class="release-version-row">
              <span class="release-version">{{ betaUpdate.version }}</span>
              <StatusTag tone="warning">{{ t('app.settings.basic.update.beta') }}</StatusTag>
            </div>
            <p v-if="betaUpdate.theme" class="release-theme">{{ betaUpdate.theme }}</p>
            <ul v-if="betaUpdate.notes?.length" class="release-notes">
              <li v-for="note in betaUpdate.notes" :key="note">{{ note }}</li>
            </ul>
          </div>
        </el-tab-pane>
      </el-tabs>
      <template #footer>
        <div class="release-footer">
          <el-link type="primary" href="https://www.lazybalancer.org/docs.html#changelog" target="_blank" rel="noopener">{{ t('app.settings.basic.update.changelogLink') }}</el-link>
          <el-button size="default" @click="updateDialogVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
        </div>
      </template>
    </el-dialog>
    <!-- 隐藏文件选择器（弹框 destroy-on-close 会销毁内部 input——置于弹框外，
         由「选择文件」按钮代理触发；onTlsFile 逻辑不变） -->
    <input ref="tlsCertFileInput" type="file" accept=".crt,.pem,.cer" style="display: none" @change="(e) => onTlsFile(e, 'cert')" />
    <input ref="tlsKeyFileInput" type="file" accept=".key,.pem" style="display: none" @change="(e) => onTlsFile(e, 'key')" />

    <el-dialog v-model="appLogVisible" width="min(960px, 94vw)" destroy-on-close @opened="onAppLogOpened" @closed="onAppLogClosed" class="dlg-form">
      <template #header>
        <DialogHeader :icon="Document" :title="t('app.settings.basic.appLog.dialogTitle')" :subtitle="t('app.settings.basic.appLog.dialogSubtitle')" />
      </template>
      <div class="log-toolbar">
        <el-switch v-model="appLogAutoRefresh" :active-text="t('app.settings.basic.appLog.autoRefresh')" />
        <LogToolbarActions :text="appLogContent" :paused="!appLogAutoRefresh" @update:paused="appLogAutoRefresh = !$event" />
        <el-text v-if="appLogError" type="danger" size="small">{{ t('app.settings.basic.appLog.loadFail') }}</el-text>
        <el-button size="small" :loading="appLogLoading" @click="fetchAppLogs">{{ t('app.settings.basic.actions.refresh') }}</el-button>
      </div>
      <div ref="appLogContainer" class="log-viewer"><pre>{{ appLogContent || appLogEmptyText }}</pre></div>
      <template #footer>
        <div style="display: flex; align-items: center;">
          <LogStorageBar log-key="runtime" style="margin-right: auto" />
          <el-button size="default" @click="appLogVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
        </div>
      </template>
    </el-dialog>

    <LocalBackupRestoreDialog
      v-model:visible="importDialogVisible"
      :server-backup="importServerBackup"
      :disabled="backupDisabled"
      @success="onLocalRestoreSuccess"
      @finished="onLocalRestoreFinished"
    />

    <el-dialog v-model="exportDialogVisible" width="min(640px, 94vw)" :close-on-click-modal="false" class="backup-dialog dlg-form">
      <template #header>
        <DialogHeader :icon="Download" :title="t('app.settings.basic.export.title')" :subtitle="t('app.settings.basic.export.subtitle')" />
      </template>
      <div class="section-chips">
        <button
          v-for="sec in BACKUP_SECTIONS" :key="sec.key"
          type="button" class="section-chip" :aria-pressed="exportSections.includes(sec.key)" :class="{ 'is-active': exportSections.includes(sec.key) }"
          @click="toggleExportSection(sec.key)"
        >{{ sec.label }}</button>
      </div>
      <div class="backup-dialog-actions">
        <el-button link size="small" @click="exportSections = []">{{ t('app.settings.basic.export.noneBtn') }}</el-button>
        <el-button link size="small" @click="exportSections = BACKUP_SECTIONS.map((s) => s.key)">{{ t('app.settings.basic.export.allBtn') }}</el-button>
      </div>
      <FormNote block><p>{{ t('app.settings.basic.export.packageNote') }}</p></FormNote>
      <template #footer>
        <el-button size="default" @click="exportDialogVisible = false">{{ t('app.settings.basic.actions.cancel') }}</el-button>
        <el-button size="default" type="primary" :loading="exporting" :disabled="exportSections.length === 0" @click="exportBackup">
          {{ exportSections.length ? t('app.settings.basic.export.confirmExportN', { count: exportSections.length, total: BACKUP_SECTIONS.length }) : t('app.settings.basic.export.confirmExport') }}
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="autoBackupVisible" width="min(960px, 94vw)" :close-on-click-modal="false" class="backup-dialog dlg-form" destroy-on-close @opened="onAutoBackupOpened" @close="onAutoBackupClosed">
      <template #header>
        <DialogHeader :icon="Timer" :title="t('app.settings.basic.autoBackup.title')" :subtitle="t('app.settings.basic.autoBackup.subtitle')" />
      </template>
      <!-- 本地备份与云备份是同一套交互的两个页签：都是「备份计划 + 历史」，还原走同一个流程；
           云端只多一步取回（下载 / 恢复时先在本节点解密）。 -->
      <el-tabs v-model="backupTab" class="backup-tabs">
        <el-tab-pane :label="t('app.settings.basic.autoBackup.tabLocal')" name="local">
          <DialogSectionHeader :title="t('app.settings.basic.autoBackup.planHeading')" />
          <el-form label-position="left" label-width="auto" class="auto-backup-form">
            <el-form-item :label="t('app.settings.basic.autoBackup.enable')">
              <el-switch v-model="autoBackupForm.enabled" />
              <FormNote :text="t('app.settings.basic.autoBackup.enableHint')" />
            </el-form-item>
            <el-form-item :label="t('app.settings.basic.autoBackup.frequency')" for="radio---5">
              <input type="text" id="radio---5" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <el-radio-group v-model="autoBackupForm.frequency" :aria-label="t('app.settings.basic.autoBackup.frequency')">
                <el-radio value="daily">{{ t('app.settings.basic.autoBackup.daily') }}</el-radio>
                <el-radio value="weekly">{{ t('app.settings.basic.autoBackup.weekly') }}</el-radio>
                <el-radio value="monthly">{{ t('app.settings.basic.autoBackup.monthly') }}</el-radio>
              </el-radio-group>
              <el-select v-if="autoBackupForm.frequency === 'weekly'" v-model="autoBackupForm.day" size="small" style="width: 160px; margin-left: 12px">
                <el-option v-for="(label, idx) in AUTO_BACKUP_WEEKDAYS" :key="label" :value="idx + 1" :label="label" />
              </el-select>
              <el-select v-else-if="autoBackupForm.frequency === 'monthly'" v-model="autoBackupForm.day" size="small" style="width: 160px; margin-left: 12px">
                <el-option v-for="d in 28" :key="d" :value="d" :label="t('app.settings.basic.autoBackup.dayLabel', { day: d })" />
              </el-select>
            </el-form-item>
            <el-form-item :label="t('app.settings.basic.autoBackup.time')">
              <el-time-select v-model="autoBackupForm.time" start="00:00" end="23:30" step="00:30" style="width: 120px" />
              <FormNote :text="t('app.settings.basic.autoBackup.timeHint')" />
            </el-form-item>
            <el-form-item :label="t('app.settings.basic.autoBackup.keep')">
              <el-input-number v-model="autoBackupForm.keep" :min="1" :max="30" controls-position="right" style="width: 160px" />
              <FormNote :text="t('app.settings.basic.autoBackup.keepHint')" />
            </el-form-item>
            <el-form-item :label="t('app.settings.basic.autoBackup.scope')" for="auto-backup-range-static">
              <input type="text" id="auto-backup-range-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <div class="section-chips auto-backup-chips">
                <button
                  v-for="sec in BACKUP_SECTIONS" :key="sec.key"
                  type="button" class="section-chip"
                  :class="{ 'is-active': autoBackupSections.includes(sec.key) }"
                  @click="toggleAutoBackupSection(sec.key)"
                >{{ sec.label }}</button>
              </div>
              <div class="auto-backup-chips-actions">
                <el-button size="small" plain @click="autoBackupSections = []">{{ t('app.settings.basic.export.noneBtn') }}</el-button>
                <el-button size="small" plain @click="autoBackupSections = BACKUP_SECTIONS.map((s) => s.key)">{{ t('app.settings.basic.export.allBtn') }}</el-button>
                <FormNote :text="t('app.settings.basic.autoBackup.scopeHint')" />
              </div>
            </el-form-item>
          </el-form>
          <section class="auto-backup-list-section">
            <DialogSectionHeader
              :title="t('app.settings.basic.autoBackup.history')"
              :description="autoBackupNextRunLabel ? t('app.settings.basic.autoBackup.lastAndNext', { last: autoBackupLastRunLabel, next: autoBackupNextRunLabel }) : t('app.settings.basic.autoBackup.lastOnly', { last: autoBackupLastRunLabel })"
            />
            <el-alert v-if="autoBackupTruncated" type="warning" show-icon :closable="false" class="auto-backup-truncated" :title="t('app.settings.basic.autoBackup.historyTruncated')" />
            <div class="dialog-panel dialog-panel--flush auto-backup-list">
              <el-table class="ds-table" v-loading="autoBackupLoading" :data="autoBackupRows" size="small" :max-height="360">
                <el-table-column class-name="is-time" :label="t('app.settings.basic.autoBackup.time')" width="176">
                  <template #default="{ row }">{{ formatDate(row.created_at) }}</template>
                </el-table-column>
                <el-table-column :label="t('app.settings.basic.autoBackup.colVersion')" width="90">
                  <template #default="{ row }">{{ row.app_version || '—' }}</template>
                </el-table-column>
                <el-table-column :label="t('app.settings.basic.autoBackup.colStatus')" width="84">
                  <template #default="{ row }">
                    <StatusTag :tone="successOrDangerTone(row.status === 'success')" effect="light">
                      {{ row.status === 'success' ? t('app.settings.basic.autoBackup.success') : t('app.settings.basic.autoBackup.failure') }}
                    </StatusTag>
                  </template>
                </el-table-column>
                <!-- 内容列只显备份范围（2026-09-21 用户裁定）；各表行数明细+触发方式移入 hover。
                     列宽策略（§27.28 DS-TB-20）：内容列用 min-width 吸收表格剩余宽度，右侧不留空白。 -->
                <el-table-column :label="t('app.settings.basic.autoBackup.colContent')" min-width="230" class-name="auto-backup-scope-cell">
                  <template #default="{ row }">
                    <el-tooltip :content="autoBackupDetailTip(row as AutoBackupRow)" placement="top" :show-after="200">
                      <span class="auto-backup-scope-text" :class="{ 'is-warning': row.sections_error }">{{ autoBackupScopeText(row as AutoBackupRow) }}</span>
                    </el-tooltip>
                  </template>
                </el-table-column>
                <el-table-column :label="t('app.settings.basic.autoBackup.colSize')" width="90">
                  <template #default="{ row }">{{ formatBackupSize(row.size_bytes) }}</template>
                </el-table-column>
                <el-table-column :label="t('app.settings.basic.autoBackup.colActions')" width="205">
                  <template #default="{ row }">
                    <div class="row-actions">
                      <el-button v-if="row.status === 'success'" link type="primary" size="small" :disabled="autoBackupActionBusy" @click="downloadAutoBackup(row as AutoBackupRow)">{{ t('app.settings.basic.autoBackup.download') }}</el-button>
                      <el-button v-if="row.status === 'success'" link type="warning" size="small" :loading="restoringBackupId === row.id" :disabled="autoBackupActionBusy || backupDisabled" @click="restoreAutoBackup(row as AutoBackupRow)">{{ t('app.settings.basic.autoBackup.restore') }}</el-button>
                      <el-button link type="danger" size="small" :loading="deletingBackupId === row.id" :disabled="autoBackupActionBusy || backupDisabled" @click="deleteAutoBackup(row as AutoBackupRow)">{{ t('app.settings.basic.autoBackup.delete') }}</el-button>
                    </div>
                  </template>
                </el-table-column>
                <template #empty><EmptyState :description="t('app.settings.basic.autoBackup.empty')" :image-size="70" /></template>
              </el-table>
            </div>
          </section>
        </el-tab-pane>
        <el-tab-pane :label="t('app.settings.basic.autoBackup.tabCloud')" name="cloud">
          <!-- 云端页签首次显示才挂载并读取；保存 / 立即备份 / 恢复密钥在页脚，经组件暴露的方法调用。 -->
          <CloudBackupPanel
            v-if="backupTab === 'cloud'"
            ref="cloudBackupPanel"
            :licensed="isProLicense"
            :disabled="backupDisabled"
            :cloud-services-off="cloudServicesOff"
          />
        </el-tab-pane>
      </el-tabs>
      <template #footer>
        <!-- §26-3：辅助动作（立即备份 / 恢复密钥）放左侧，右侧「取消或关闭 + 保存设置」；按钮随页签切换 -->
        <div class="auto-backup-footer">
          <template v-if="backupTab === 'local'">
            <el-button size="default" plain :loading="autoBackupRunning" :disabled="!autoBackupCanRunNow" :title="t('app.settings.basic.autoBackup.runNowTip')" @click="runAutoBackupNow">
              {{ t('app.settings.basic.autoBackup.runNow') }}
            </el-button>
            <el-button size="default" @click="autoBackupVisible = false">{{ t('app.settings.basic.actions.cancel') }}</el-button>
            <el-button size="default" type="primary" :loading="autoBackupSaving" :disabled="!autoBackupSectionsValid || !autoBackupLoaded || autoBackupLoading" @click="saveAutoBackupSettings">
              {{ t('app.settings.basic.autoBackup.saveSettings') }}
            </el-button>
          </template>
          <template v-else>
            <div class="auto-backup-footer__secondary">
              <el-button size="default" plain :loading="cloudBackupPanel?.running" :disabled="cloudBackupPanel?.blocked" @click="cloudBackupPanel?.runNow()">
                {{ t('app.settings.cloudBackup.runBtn') }}
              </el-button>
              <el-button size="default" :loading="cloudBackupPanel?.recoveryLoading" :disabled="cloudBackupPanel?.blocked" @click="cloudBackupPanel?.showRecoveryKey()">
                {{ t('app.settings.cloudBackup.recoveryKeyBtn') }}
              </el-button>
            </div>
            <el-button size="default" @click="autoBackupVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
            <el-button size="default" type="primary" :loading="cloudBackupPanel?.saving" :disabled="cloudBackupPanel?.blocked" @click="cloudBackupPanel?.saveSettings()">
              {{ t('app.settings.basic.autoBackup.saveSettings') }}
            </el-button>
          </template>
        </div>
      </template>
    </el-dialog>

    <CloudConsentDialog
      :visible="cloudConsentVisible"
      :view="cloudConsentView"
      :busy="cloudOptInSaving"
      text-version="v1"
      @update:visible="onCloudConsentVisibleChange"
      @confirm="confirmCloudConsent"
    />
    <!-- 众包隐私授权弹框（DS-DG-12）：同意/查看授权文本共用一份词条正文。 -->
    <CrowdConsentDialog
      :visible="crowdConsentVisible"
      :view="crowdConsentView"
      :busy="crowdSaving"
      :text-version="crowdConsentTextVersion"
      :region="crowdConsentRegion"
      @update:visible="crowdConsentVisible = $event"
      @confirm="confirmCrowdConsent"
    />
    <ProOnboardingDialog
      :visible="proOnboardingVisible"
      :busy="proOnboardingSaving"
      @update:visible="proOnboardingVisible = $event"
      @confirm="confirmProOnboarding"
      @dismiss="dismissProOnboarding"
    />
  </div>

  <!-- 写操作验证「支持的操作」清单——与后端 mfaStepUpGuard
       实际覆盖面一致（admin/business 两组的 POST/PUT/PATCH/DELETE，排除
       readOnlyWriteRoutes 的只读语义写操作（含 DELETE 释放采集租约），以及
       step-up 机制本体 verify-step 与
       登出（DecideMFAStepUp 仅豁免此二者，setup/activate/disable/恢复码照常
       验码）；WS-05 起「测试」不再一概豁免：证书配置/CA 提供商的 test 会真实
       写 DNS TXT / 申请 EAB）。 -->
  <el-dialog v-model="mfaScopeVisible" class="dlg-form" width="min(640px, 94vw)">
    <template #header>
      <DialogHeader :icon="Lock" :title="t('app.settings.basic.mfaScope.title')" :subtitle="t('app.settings.basic.mfaScope.subtitle')" />
    </template>
    <!-- 与 middleware.go 的 mfaStepUpGuard 挂载面（admin/business 两组级）
         及 readOnlyWriteRoutes 豁免清单同源。注意：证书配置/DNS 凭证/CA 提供商
         的「测试」会真实写入 DNS TXT 或自动申请 EAB——属写操作，需验证；仅
         OIDC 连接测试、配置预览/备份校验、证书解析、批量查询为读语义豁免。 -->
    <FormNote block><p>{{ t('app.settings.basic.mfaScope.note') }}</p></FormNote>
    <div class="mfa-scope-list">
      <div v-for="group in MFA_SCOPE_GROUPS" :key="group.title" class="dialog-panel mfa-scope-row">
        <DialogSectionHeader :title="group.title" />
        <div class="mfa-scope-items">{{ listJoin(group.items) }}</div>
      </div>
    </div>
    <!-- 只读弹框只给「关闭」（§26-3） -->
    <template #footer>
      <el-button size="default" @click="mfaScopeVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
    </template>
  </el-dialog>

</template>

<script setup lang="ts">
import EmptyState from '@/components/common/EmptyState.vue'
import LogToolbarActions from '@/components/common/LogToolbarActions.vue'
import { computed, h, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import FormNote from '@/components/common/FormNote.vue'
import { ElMessageBox } from 'element-plus'
import { request, mfaAwareSuccess, ApiRequestError } from '@/utils/api'
import { formatBytes } from '@/utils/formatBytes'
import { isConfigUnchanged } from '@/utils/saveResult'
import LogStorageBar from '@/components/LogStorageBar.vue'
import { useLogTailPolling } from '@/composables/useLogTailPolling'
import { useSettingsDraft, useSettingsFormTracker, type AdminTlsCertInfo } from '@/composables/useSettingsDraft'
import { restartServiceWithFeedback } from '@/utils/restart'
import { adminTlsConfirmDisabled, adminTlsPendingChange, adminTlsReusesSavedCert, adminTlsSendsStagedCert } from '@/utils/adminTlsGate'
import { formatDate, formatDateShort } from '@/utils/date'
import { normalizeTrafficSampleN } from '@/utils/threatFlowRules'
import { shouldToastQuietPollError } from '@/utils/pollErrorToast'
import { displaySecurityEventsRetentionDays, displaySecurityEventsRowCap, displayThreatScreenMode, securityEventsWritePayload, threatScreenWritePayload } from '@/utils/configValues'
import { CHINA_SITE_CHOICES, COUNTRY_SITE_CHOICES, coordsForSiteLocation, nearestSiteLocation } from '@/utils/siteLocation'
import { useSiteChoiceLabel } from '@/composables/useSiteChoiceLabel'
import CloudBackupPanel from '@/components/settings/CloudBackupPanel.vue'
import LocalBackupRestoreDialog from '@/components/settings/LocalBackupRestoreDialog.vue'
import { BACKUP_SECTIONS, normalizeBackupSectionKeys } from '@/utils/backupSections'
import { createLatestReadSession } from '@/utils/viewAsyncState'
import CloudConsentDialog from '@/components/settings/CloudConsentDialog.vue'
import CloudServiceOffDialog from '@/components/settings/CloudServiceOffDialog.vue'
import CrowdConsentDialog from '@/components/settings/CrowdConsentDialog.vue'
import { shouldOfferProOnboarding, type LicenseActivationResponse } from '@/composables/licenseCloud'
import ProOnboardingDialog from '@/components/settings/ProOnboardingDialog.vue'
import AppUpgradePanel from '@/components/settings/AppUpgradePanel.vue'
import LicenseCard from '@/components/settings/LicenseCard.vue'
import type { CloudOffImpactItem, CrowdConsentInfo, LicenseOverview } from '@/types/license'
import { MFA_SCOPE_GROUPS } from '@/utils/mfaScopeGroups'
import { cloudServiceTone } from '@/utils/statusTone'
import { saveBlob } from '@/utils/download'
import { Setting, Check, View, Upload, Download, Timer, Lock, Document, RefreshRight } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import { useUpdateCheck } from '@/composables/useUpdateCheck'
import type { APIResponse, SystemInfo } from '@/types'
import StatusTag from '@/components/common/StatusTag.vue'
import { nodeModeTone, successOrDangerTone } from '@/utils/statusTone'
import { licenseFeatureEnabled } from '@/utils/licenseCapabilities'
import { toast } from '@/utils/feedback'
import { safeLocalStorageGet, safeLocalStorageSet } from '@/utils/safeWebStorage'

const { t, locale } = useI18n()
// 列表拼接分隔符随语言(en 逗号/zh 顿号)
const listJoin = (arr: string[]): string => arr.join(locale.value === 'en' ? ', ' : '、')
// 括注随语言(en 半角括号带前空格/zh 全角括号)——冲突行与备份明细的
// 「主文（补充）」拼接用，en 界面不再渲染 zh 全角标点。
const parenNote = (main: string, note: string): string =>
  locale.value === 'en' ? `${main} (${note})` : `${main}（${note}）`

const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)
const backupDisabled = computed(() => isReadOnly.value || authStore.nodeMode !== 'master')
const exporting = ref(false)
const appVersion = ref('-')

// 检查更新：进页拉取一次官网版本目录（失败静默零打扰），有更新才显示入口与弹框。
const {
  hasUpdate: updateAvailable,
  badgeVersion: updateBadgeVersion,
  stableUpdate,
  betaUpdate,
  dialogVisible: updateDialogVisible,
  activeTab: updateActiveTab,
  check: checkForUpdates,
  openDialog: openUpdateDialog,
} = useUpdateCheck()

onMounted(async () => {
  void checkForUpdates()
  try {
    const res = await request.get<{ data: SystemInfo }>('/system/info')
    appVersion.value = res.data.version || '-'
  } catch {
    appVersion.value = '-'
  }
})

const appLogVisible = ref(false)
const appLogContent = ref('')
const appLogAutoRefresh = ref(true)
const appLogContainer = ref<HTMLElement | null>(null)
// 日志端点失败必须显性化：此前失败只写 console，模板继续以空内容渲染
// 「暂无日志」——排障最需要日志的时刻给出「没有日志」的错误结论。
const appLogError = ref(false)
const appLogEmptyText = computed(() => appLogError.value ? t('app.settings.basic.appLog.emptyFail') : t('app.settings.basic.appLog.empty'))

// （过度修复审查 REMOVE：appLogRequestSeq 已删——入口 loading 门 +
// appLogVisible 析取使其作为裁决条件永不为真。）
// 日志尾轮询收敛 useLogTailPolling 单源（hidden 暂停/单飞/滚底统一）。
const appLogTail = useLogTailPolling({
  interval: 3000,
  content: appLogContent,
  container: appLogContainer,
  isActive: () => appLogVisible.value,
  fetch: async () => {
    const res = await request.get<{ data?: { content?: string } }>('/system/logs', { silent: true })
    appLogError.value = false
    if (!appLogVisible.value) return null
    return res.data?.content || ''
  },
  onError: (error) => {
    appLogError.value = true
    console.error('Failed to fetch app logs:', error)
  },
})
const appLogLoading = appLogTail.loading

const fetchAppLogs = async (): Promise<void> => appLogTail.refresh()

const openAppLogDialog = (): void => {
  appLogError.value = false
  appLogVisible.value = true
}

const onAppLogOpened = (): void => {
  if (appLogAutoRefresh.value) appLogTail.start()
  else void appLogTail.refresh()
}

const onAppLogClosed = (): void => {
  appLogTail.stop()
  appLogContent.value = ''
  appLogError.value = false
}

watch(appLogAutoRefresh, (enabled) => {
  if (!appLogVisible.value) return
  if (enabled) appLogTail.start()
  else appLogTail.stop()
})

// onUnmounted 生命周期收尾移至 disposed/tlsProtocolFallbackTimer
// 声明之后（见下方 TLS 段尾），消除「引用其后声明的 let」的脆弱形态。

// 备份分类单源在 utils/backupSections（导出/自动备份/还原共用；后端
// configBackupSections 为其镜像，默认全选）。
const exportSections = ref<string[]>(BACKUP_SECTIONS.map((s) => s.key))
const exportDialogVisible = ref(false)
const toggleExportSection = (key: string): void => {
  exportSections.value = exportSections.value.includes(key)
    ? exportSections.value.filter((k) => k !== key)
    : [...exportSections.value, key]
}
const openExportDialog = (): void => {
  if (backupDisabled.value || exporting.value) return
  exportDialogVisible.value = true
}
const exportBackup = async (): Promise<void> => {
  if (backupDisabled.value || exporting.value) return
  exporting.value = true
  try {
    // 备份含全部证书与私钥，体积可能很大，禁用 30s 默认超时
    const blob = await request.get<Blob>('/config/export', {
      responseType: 'blob', timeout: 0,
      params: { sections: exportSections.value.join(',') },
    })
    // 文件名带时分秒(2026-11 用户反馈默认名异常:原只到日期,同日多次导出重名
    // 覆盖;与后端 Content-Disposition currentTimeFilename 同口径
    // YYYYMMDD-HHMMSS)。日期/时间均走配置时区(formatDate 系),守卫契约同款。
    // 文件名带时分秒(同日多次导出不再重名;配置时区口径与后端
    // Content-Disposition currentTimeFilename 同构 YYYYMMDD-HHMMSS)。
    // parseDateValue 现原生支持 Date 实例(曾防御性返回 null→backup--.lbbak)。
    const stampDate = formatDateShort(new Date())
    const stampTime = formatDate(new Date()).slice(11, 19).replace(/:/g, '')
    saveBlob(blob, `lazy-balancer-backup-${stampDate.replace(/-/g, '')}-${stampTime}.lbbak`)
    exportDialogVisible.value = false
    mfaAwareSuccess(t('app.settings.basic.export.done'))
  } catch {
    // 错误提示已由全局拦截器（含 Blob 错误体解析）展示
  } finally {
    exporting.value = false
  }
}

// —— 自动备份（v2.3.x）：设置/手动备份/列表/下载/还原/删除 ——
const AUTO_BACKUP_WEEKDAYS = computed(() => [
  t('app.settings.basic.autoBackup.mon'), t('app.settings.basic.autoBackup.tue'), t('app.settings.basic.autoBackup.wed'),
  t('app.settings.basic.autoBackup.thu'), t('app.settings.basic.autoBackup.fri'), t('app.settings.basic.autoBackup.sat'), t('app.settings.basic.autoBackup.sun'),
])

interface AutoBackupRow {
  id: number
  filename: string
  created_at: string
  status: string
  size_bytes: number
  sections: string[]
  /** 行内 sections 列损坏（带外改写/旧版本遗留）时的说明：非空表示「范围未知」
   *  而不是「范围为空」——后端只在解析失败时给值，还原仍按包内 sections 走。 */
  sections_error?: string
  trigger_type: string
  message: string
  app_version: string
}

interface AutoBackupSettingsResponse {
  enabled: boolean
  frequency: string
  time: string
  day: number
  keep: number
  sections: string[]
  last_run: string | null
  last_success_at: string | null
  next_run_at: string | null
  catch_up_due: boolean
  /** 备份列表被窗口截断（后端 limit+1 探测）：true=还有更旧的备份未返回。
   *  正常态恒 false；旧后端缺省按 false（不冒充「已到最早」的确定结论也
   *  不得反过来谎报截断）。 */
  backups_truncated?: boolean
  backups: AutoBackupRow[]
}

const autoBackupVisible = ref(false)
const autoBackupLoading = ref(false)
// 读取失败/未完成时表单仍是默认值（enabled=false、daily/03:00/keep 7），
// 此时允许保存会用默认值覆盖服务端配置。
const autoBackupLoaded = ref(false)
// quiet 轮询失败 toast 节流水位（30s，对齐 usePollingErrorState 语义）
let lastAutoBackupErrorToastAt = 0
const autoBackupSaving = ref(false)
const autoBackupRunning = ref(false)
const autoBackupReadSession = createLatestReadSession()
const autoBackupForm = ref({ enabled: false, frequency: 'daily', time: '03:00', day: 1, keep: 7 })
// 频率切换必须重归 day：周视图上限 7、月视图上限 28（后端写侧门同值）。
// 月→周保留 20 会让下拉显示无匹配项的裸值，保存必 400「备份日期必须在 1-7 之间」。
watch(() => autoBackupForm.value.frequency, (frequency) => {
  const high = frequency === 'weekly' ? 7 : 28
  autoBackupForm.value.day = Math.min(Math.max(1, autoBackupForm.value.day), high)
})
const autoBackupSections = ref<string[]>(BACKUP_SECTIONS.map((s) => s.key))
const autoBackupRows = ref<AutoBackupRow[]>([])
// 立即备份只认最近一次成功读取/保存的服务端范围；未保存表单编辑不参与门控。
const autoBackupSavedSections = ref<string[]>([])
const autoBackupLastRun = ref<string | null>(null)
const autoBackupNextRunAt = ref<string | null>(null)
const autoBackupCatchUpDue = ref(false)
// 备份列表截断位（backups_truncated）：true 时列表上方提示「还有更旧的未返回」，
// 否则用户会把窗口裁剪误读为「这就是全部历史」。
const autoBackupTruncated = ref(false)
// 行级在途门（占位先于打开弹框/确认框，同 TaskMonitor/ClusterSettings 范式）：
// 双击或连点不同行不得叠出两个弹框、并发提交两次整库覆盖/删除。
const restoringBackupId = ref<number | null>(null)
const deletingBackupId = ref<number | null>(null)
const autoBackupActionBusy = computed(() => restoringBackupId.value !== null || deletingBackupId.value !== null)

const autoBackupLastRunLabel = computed(() => (autoBackupLastRun.value ? formatDate(autoBackupLastRun.value) : '—'))
const autoBackupNextRunLabel = computed<string | null>(() => {
  if (!autoBackupVisible.value || !autoBackupNextRunAt.value) return null
  const formatted = formatDate(autoBackupNextRunAt.value)
  if (!formatted) return null
  return autoBackupCatchUpDue.value ? t('app.settings.basic.autoBackup.catchUp', { time: formatted }) : formatted
})
const autoBackupCanRunNow = computed(() => !backupDisabled.value && autoBackupLoaded.value && !autoBackupLoading.value && autoBackupSavedSections.value.length > 0)
// 与导出按钮同口径：范围非空(users 恒有表,不存在不可还原形态)
const autoBackupSectionsValid = computed(() => autoBackupSections.value.length > 0)

const openAutoBackupDialog = (): void => {
  if (backupDisabled.value) return
  autoBackupNextRunAt.value = null
  autoBackupCatchUpDue.value = false
  autoBackupTruncated.value = false
  autoBackupVisible.value = true
}

const applyAutoBackupStatus = (d: AutoBackupSettingsResponse): void => {
  autoBackupNextRunAt.value = d.next_run_at ?? null
  autoBackupCatchUpDue.value = d.catch_up_due === true
  // 截断位=显式 true 才提示（缺省/旧后端 false，不臆测）。
  autoBackupTruncated.value = d.backups_truncated === true
  autoBackupRows.value = d.backups || []
  // last_run 是调度水位线（off→on=now），不是执行事实；「上次成功备份」
  // 只认最近一次 success 行（last_success_at）。
  autoBackupLastRun.value = d.last_success_at ?? null
}

const fetchAutoBackup = async (quiet = false): Promise<void> => {
  if (quiet) {
    try {
      const res = await request.get<{ data: AutoBackupSettingsResponse }>('/settings/auto-backup', { silent: true })
      // quiet=true 来自「立即备份」轮询：只刷新列表与执行时间，不覆盖表单或加载门。
      applyAutoBackupStatus(res.data)
    } catch {
      console.error('Failed to poll auto-backup status')
      const now = Date.now()
      if (shouldToastQuietPollError(autoBackupLoaded.value, now, lastAutoBackupErrorToastAt)) {
        lastAutoBackupErrorToastAt = now
        toast.error(t('app.settings.basic.autoBackup.refreshFail'))
      }
    }
    return
  }

  await autoBackupReadSession.run(
    (signal) => request.get<{ data: AutoBackupSettingsResponse }>('/settings/auto-backup', { silent: true, signal }),
    {
      onStart: () => {
        autoBackupLoading.value = true
        autoBackupLoaded.value = false
      },
      onSuccess: (res) => {
        const d = res.data
        autoBackupForm.value = {
          enabled: d.enabled,
          frequency: d.frequency || 'daily',
          time: d.time || '03:00',
          day: d.day || 1,
          keep: d.keep || 7,
        }
        const loadedSections = d.sections?.length ? normalizeBackupSectionKeys(d.sections) : BACKUP_SECTIONS.map((s) => s.key)
        autoBackupSections.value = loadedSections
        autoBackupSavedSections.value = [...loadedSections]
        applyAutoBackupStatus(d)
        autoBackupLoaded.value = true
      },
      onError: () => {
        // silent 模式全局拦截器不会提示：只让当前会话披露失败。
        toast.error(t('app.settings.basic.autoBackup.readFail'))
      },
      onFinally: () => { autoBackupLoading.value = false },
    },
  )
}

const onAutoBackupClosed = (): void => {
  autoBackupReadSession.invalidate()
  autoBackupLoading.value = false
  autoBackupLoaded.value = false
}
const onAutoBackupOpened = (): void => {
  void fetchAutoBackup()
}

const toggleAutoBackupSection = (key: string): void => {
  autoBackupSections.value = autoBackupSections.value.includes(key)
    ? autoBackupSections.value.filter((k) => k !== key)
    : [...autoBackupSections.value, key]
}

const saveAutoBackupSettings = async (): Promise<boolean> => {
  // 函数级纵深防御——角色/节点模式在弹框打开期间变化时不得仍发请求
  // （按钮禁用只是入口层，不能覆盖全部触发路径；backupDisabled 同时含节点模式门）。
  if (backupDisabled.value || !autoBackupSectionsValid.value || autoBackupSaving.value) return false
  if (!autoBackupLoaded.value || autoBackupLoading.value) {
    toast.warning(t('app.settings.basic.autoBackup.notLoaded'))
    return false
  }
  // 占位先于确认：确认框悬挂期按钮已进入在途态，第二击不会再叠一个确认框。
  autoBackupSaving.value = true
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.basic.autoBackup.saveConfirm', { mode: autoBackupForm.value.enabled ? t('app.settings.basic.autoBackup.saveConfirmEnable') : t('app.settings.basic.autoBackup.saveConfirmOff') }), t('app.settings.basic.autoBackup.saveConfirmTitle'), {
        type: 'warning', confirmButtonText: t('app.settings.basic.actions.confirmSave'), cancelButtonText: t('app.settings.basic.actions.cancel'),
      })
    } catch { return false }
    await request.put('/settings/auto-backup', { ...autoBackupForm.value, sections: autoBackupSections.value })
    autoBackupSavedSections.value = [...autoBackupSections.value]
    autoBackupNextRunAt.value = null
    await fetchAutoBackup(true)
    mfaAwareSuccess(t('app.settings.basic.autoBackup.saved'))
    return true
  } catch {
    // 全局拦截器已提示（含 428 MFA 弹码重试）
    return false
  } finally {
    autoBackupSaving.value = false
  }
}

// 「立即备份」只触发执行,不保存/修改设置(2026-09-20 用户裁定)——备份按
// 已保存的设置(频率/范围等)执行;弹框中未保存的表单改动对本次手动备份
// 不生效,避免每次手动备份都重写设置并产生多余的「备份设置」审计事件。
const runAutoBackupNow = async (): Promise<void> => {
  if (backupDisabled.value || autoBackupRunning.value) return
  if (!autoBackupCanRunNow.value) {
    toast.warning(t('app.settings.basic.autoBackup.runBlocked'))
    return
  }
  // 占位先于确认：确认框悬挂期按钮已进入在途态，第二击不会再叠一个确认框。
  autoBackupRunning.value = true
  // 异步契约：202 只代表已受理，不代表完成——记录基线 id，轮询
  // 备份列表直到出现本次新增的 manual 行（成功/失败都算落定）或 60s 超时。
  const baselineId = autoBackupRows.value.reduce((max, row) => Math.max(max, Number(row.id) || 0), 0)
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.basic.autoBackup.runNowConfirm'), t('app.settings.basic.autoBackup.runNow'), {
        type: 'warning', confirmButtonText: t('app.settings.basic.autoBackup.runNow'), cancelButtonText: t('app.settings.basic.actions.cancel'),
      })
    } catch { return }
    await request.post('/auto-backup/run')
    mfaAwareSuccess(t('app.settings.basic.autoBackup.started'))
    const deadline = Date.now() + 60000
    let completed: AutoBackupRow | undefined
    // 组件卸载（切到其它设置页/离开系统设置）后必须终止轮询——原只以
    // 弹框可见为门，卸载后仍会每 2s 拉取最多 30 次并在其它页面弹结果 toast。
    while (!disposed && autoBackupVisible.value && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 2000))
      if (disposed) break
      await fetchAutoBackup(true)
      completed = autoBackupRows.value.find((row) => Number(row.id) > baselineId && row.trigger_type === 'manual')
      if (completed) break
    }
    if (disposed) return
    if (completed?.status === 'success') {
      mfaAwareSuccess(t('app.settings.basic.autoBackup.manualDone'))
    } else if (completed) {
      toast.error(completed.message || t('app.settings.basic.autoBackup.manualFail'))
    } else if (!completed && autoBackupVisible.value) {
      toast.warning(t('app.settings.basic.autoBackup.resultTimeout'))
    }
  } catch {
    // 全局拦截器已提示（409=已有备份在执行）
  } finally {
    autoBackupRunning.value = false
  }
}

// 备份大小：零值占位 '-'，格式化走 formatBytes 单一事实源
const formatBackupSize = (bytes: number): string => (!bytes || bytes <= 0 ? '-' : formatBytes(bytes))

// 内容列只显备份范围；hover 明细=各表行数摘要+触发方式（2026-09-21 用户裁定）
const autoBackupScopeText = (row: AutoBackupRow): string => {
  // 范围损坏 ≠ 范围为空：行内 sections 列解析失败时显示「-」会被读成「不含任何
  // 分类的备份」而放弃一次内容完整的还原（还原按包内 sections 走，不读该列）。
  if (row.sections_error) return t('app.settings.basic.autoBackup.scopeBroken')
  const labels = normalizeBackupSectionKeys(row.sections || []).map((k) => BACKUP_SECTIONS.find((s) => s.key === k)?.label || k)
  return labels.length > 0 ? listJoin(labels) : '-'
}
const autoBackupDetailTip = (row: AutoBackupRow): string => {
  const trigger = row.trigger_type === 'manual' ? t('app.settings.basic.autoBackup.triggerManual') : t('app.settings.basic.autoBackup.triggerScheduled')
  return row.message ? parenNote(row.message, trigger) : parenNote(autoBackupScopeText(row), trigger)
}

const downloadAutoBackup = async (row: AutoBackupRow): Promise<void> => {
  try {
    // 备份含证书与私钥，体积可能较大，禁用 30s 默认超时
    const blob = await request.get<Blob>(`/auto-backup/${row.id}/download`, { responseType: 'blob', timeout: 0 })
    saveBlob(blob, row.filename)
  } catch {
    // 全局拦截器已提示（含 Blob 错误体解析）
  }
}

// 备份历史的「还原」：打开导入弹框，数据源是服务器上的这份备份——预览（告警/
// 冲突清单）、分类选择与最终确认全部复用导入弹框。
const restoreAutoBackup = (row: AutoBackupRow): void => {
  // 写动作函数级守卫（还原会覆盖配置，仅主节点管理员可执行）+ 行动作在途门
  // （双击不得叠两个弹框、并发提交两次整库覆盖）；在途态随导入弹框关闭释放。
  if (backupDisabled.value || autoBackupActionBusy.value) return
  restoringBackupId.value = row.id
  triggerImport(row)
}

const deleteAutoBackup = async (row: AutoBackupRow): Promise<void> => {
  // 写动作函数级守卫 + 行动作在途门（双击不得叠两个确认框/两次 DELETE）
  if (backupDisabled.value || autoBackupActionBusy.value) return
  deletingBackupId.value = row.id
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.basic.autoBackup.deleteConfirm', { name: row.filename }), t('app.settings.basic.autoBackup.deleteTitle'), {
        type: 'warning',
        confirmButtonText: t('app.settings.basic.autoBackup.delete'),
        cancelButtonText: t('app.settings.basic.actions.cancel'),
      })
    } catch {
      return
    }
    await request.delete(`/auto-backup/${row.id}`)
    mfaAwareSuccess(t('app.settings.basic.autoBackup.deleted'))
    // quiet=true：删除只影响列表——非 quiet 会用服务端值整体覆盖上方表单，
    // 把用户未保存的频率/时间/保留份数/范围静默回退（同保存与立即备份轮询口径）。
    await fetchAutoBackup(true)
  } catch {
    // 全局拦截器已提示
  } finally {
    deletingBackupId.value = null
  }
}

// —— 授权快照与可选云服务 ——
const emptyLicenseOverview = (): LicenseOverview => ({
  status: {
    edition: 'community', active: false, in_grace: false, activation_supported: false,
    features: [], feature_catalog: [], fingerprint: '',
  },
  crowd_telemetry: { opt_in: false, licensed: false, eligible: false, last_report_at: '', last_accepted: 0, last_skipped: 0 },
  ip_feed: { version: '', generated_at: '', sha256: '', tier1_count: 0, tier2_count: 0, synced_at: '' },
  rule_packs: [],
  managed_defense: {
    policy_version: '',
    rule_packs: { version: '', last_known_good_version: '', auto_update: false, auto_update_known: false },
    ip_feed: { version: '', last_known_good_version: '', auto_update: false, auto_update_known: false },
    schedule_days: [], schedule_time: '', schedule_known: false,
  },
  manifest_key_configured: false,
  cloud_url: '',
  cloud_opt_in: false,
  cloud_services_usable: true,
  cloud_backup_enabled: false,
  cloud_connection: { state: 'disabled', connected: false, last_heartbeat_at: '', last_error_key: '' },
})

const licenseOverview = ref<LicenseOverview>(emptyLicenseOverview())
interface LicenseDialogController {
  openLicenseDialog: () => void
  openCloudDialog: () => void
}
const licenseCard = ref<LicenseDialogController | null>(null)
const status = computed(() => licenseOverview.value.status)
const isProLicense = computed(() => status.value.edition === 'pro' && status.value.active === true)
const cloudManagementLicensed = computed(() => isProLicense.value && licenseFeatureEnabled(licenseOverview.value, 'cloud_mgmt'))
const managedDefenseLicensed = computed(() => isProLicense.value && (licenseFeatureEnabled(licenseOverview.value, 'commercial_waf') || licenseFeatureEnabled(licenseOverview.value, 'commercial_ip')))
// 云服务是云端功能的统一前置门：被开关关住时（在线节点关闭了云服务）云备份、威胁数据共享、
// Lazy 同步与引用、统计上报、版本检查、在线升级一律不可用；离线授权节点没有可用开关，不算关闭。
const cloudServicesOff = computed(() => licenseSnapshotConfirmed.value && licenseOverview.value.cloud_services_usable === false)
const cloudServiceLabel = computed(() => {
  if (!licenseSnapshotConfirmed.value) return t('app.settings.license.editionUnknown')
  if (!cloudManagementLicensed.value) return t('app.settings.cloudService.stateUnavailable')
  return licenseOverview.value.cloud_opt_in ? t('app.settings.cloudService.stateOn') : t('app.settings.cloudService.stateOff')
})
const licenseLoadFailed = ref(false)
const licenseSnapshotConfirmed = ref(false)
const licenseEditionLabel = computed(() => !licenseSnapshotConfirmed.value
  ? t('app.settings.license.editionUnknown')
  : isProLicense.value ? t('app.settings.license.editionPro') : t('app.settings.license.editionCommunity'))
let licenseSnapshotGeneration = 0

const loadLicenseSnapshot = async (): Promise<boolean> => {
  const generation = ++licenseSnapshotGeneration
  let pro = false
  licenseLoadFailed.value = false
  try {
    const res = await request.get<APIResponse<LicenseOverview>>('/license', { silent: true })
    if (generation !== licenseSnapshotGeneration) return isProLicense.value
    const defaults = emptyLicenseOverview()
    licenseOverview.value = {
      ...defaults,
      ...(res.data ?? {}),
      status: { ...defaults.status, ...(res.data?.status ?? {}) },
    }
    crowdState.value = licenseOverview.value.crowd_telemetry ?? emptyCrowdState()
    licenseSnapshotConfirmed.value = true
    pro = isProLicense.value
  } catch {
    if (generation !== licenseSnapshotGeneration) return isProLicense.value
    licenseLoadFailed.value = true
  }
  return pro
}

const activating = ref(false)
const licenseImporting = ref(false)
const syncing = ref(false)
const deactivating = ref(false)
const cloudOptInSaving = ref(false)
const licenseBusy = computed(() => activating.value || licenseImporting.value || syncing.value || deactivating.value || cloudOptInSaving.value)
const licenseKey = ref('')

// 云服务弹框里的连接状态：弹框只渲染当前这份快照，而「连接中」是开启后一两秒就出结果的过渡态——
// 弹框打开时重新读取，仍是「连接中」就每 5 秒读一次直到出结果，弹框关闭即停。
const CLOUD_CONNECTING_POLL_MS = 5000
const cloudDialogOpen = ref(false)
let cloudConnectionPollTimer: ReturnType<typeof setTimeout> | null = null
function stopCloudConnectionPoll(): void {
  if (cloudConnectionPollTimer !== null) {
    clearTimeout(cloudConnectionPollTimer)
    cloudConnectionPollTimer = null
  }
}
function scheduleCloudConnectionPoll(): void {
  stopCloudConnectionPoll()
  if (!cloudDialogOpen.value || licenseOverview.value.cloud_connection?.state !== 'connecting') return
  cloudConnectionPollTimer = setTimeout(() => { void pollCloudConnection() }, CLOUD_CONNECTING_POLL_MS)
}
async function pollCloudConnection(): Promise<void> {
  await loadLicenseSnapshot()
  scheduleCloudConnectionPoll()
}
const onCloudDialogVisible = (visible: boolean): void => {
  cloudDialogOpen.value = visible
  if (visible) void pollCloudConnection()
  else stopCloudConnectionPoll()
}
onUnmounted(stopCloudConnectionPoll)

const activate = async (): Promise<void> => {
  const key = licenseKey.value.trim()
  if (!key || licenseBusy.value || !status.value.activation_supported) return
  activating.value = true
  try {
    const res = await request.post<APIResponse<LicenseActivationResponse>>('/license/activate', { license_key: key })
    mfaAwareSuccess(t('app.settings.license.activated'))
    licenseKey.value = ''
    const activatedPro = await loadLicenseSnapshot()
    if (activatedPro) offerProOnboarding(res.data)
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    activating.value = false
  }
}

const onOfflineFile = async (file: File): Promise<void> => {
  if (licenseBusy.value || !status.value.activation_supported) return
  licenseImporting.value = true
  try {
    const body = await file.text()
    const res = await request.post<APIResponse<LicenseActivationResponse>>('/license/offline', body, { headers: { 'Content-Type': 'application/json' } })
    mfaAwareSuccess(t('app.settings.license.offlineImported'))
    const activatedPro = await loadLicenseSnapshot()
    if (activatedPro) offerProOnboarding(res.data)
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    licenseImporting.value = false
  }
}

// 「立即同步」是用户主动触发的操作：失败走全局拦截器的顶部动态提示框（服务端返回的
// 「云端同步失败：原因」），不在弹框里留行内错误块；逐类内容状态由下方刷新如实呈现。
const sync = async (): Promise<void> => {
  if (licenseBusy.value || !managedDefenseLicensed.value || status.value.update_service_expired || cloudServicesOff.value) return
  syncing.value = true
  try {
    await request.post('/license/sync')
    mfaAwareSuccess(t('app.settings.license.connTestDone'))
  } catch {
    /* 拦截器已按服务端消息在顶部提示 */
  } finally {
    await loadLicenseSnapshot()
    syncing.value = false
    scheduleCloudConnectionPoll()
  }
}

const deactivate = async (): Promise<void> => {
  if (licenseBusy.value || !isProLicense.value) return
  try {
    await ElMessageBox.confirm(t('app.settings.license.deactivateConfirm'), t('app.settings.license.deactivateTitle'), {
      type: 'warning',
      confirmButtonText: t('app.settings.license.deactivateBtn'),
      cancelButtonText: t('app.settings.oidc.actions.cancel'),
    })
  } catch {
    return
  }
  deactivating.value = true
  try {
    await request.post('/license/deactivate')
    mfaAwareSuccess(t('app.settings.license.deactivated'))
    await loadLicenseSnapshot()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    deactivating.value = false
  }
}

const cloudConsentVisible = ref(false)
const cloudConsentView = ref(false)
const proOnboardingCrowdPending = ref(false)

const openCloudConsentDialog = (view: boolean): void => {
  cloudConsentView.value = view
  cloudConsentVisible.value = true
}

const onCloudConsentVisibleChange = (visible: boolean): void => {
  cloudConsentVisible.value = visible
  if (!visible) proOnboardingCrowdPending.value = false
}

const persistCloudOptIn = async (enabled: boolean): Promise<void> => {
  cloudOptInSaving.value = true
  try {
    await request.put('/license/cloud-opt-in', enabled
      ? { enabled: true, consent_version: 'v1', locale: locale.value }
      : { enabled: false })
    cloudConsentVisible.value = false
    await loadLicenseSnapshot()
    scheduleCloudConnectionPoll()
    mfaAwareSuccess(t(enabled ? 'app.settings.license.cloudOptInSaved' : 'app.settings.license.cloudOffDone'))
  } finally {
    cloudOptInSaving.value = false
  }
}

const setCloudOptIn = async (value: string | number | boolean): Promise<void> => {
  const enabled = value === true
  if (!cloudManagementLicensed.value || cloudOptInSaving.value || licenseBusy.value) return
  if (enabled) {
    openCloudConsentDialog(false)
    return
  }
  // 关闭先经影响确认弹框（DS-DG-17）：按本节点实际状态列出会随之停止的功能，确认后才写开关。
  cloudOffVisible.value = true
}

const cloudOffVisible = ref(false)
const confirmCloudOff = async (): Promise<void> => {
  if (cloudOptInSaving.value || licenseBusy.value) return
  try {
    await persistCloudOptIn(false)
    cloudOffVisible.value = false
  } catch {
    /* 拦截器已按键提示；弹框保持打开，开关仍是服务端状态 */
  }
}

// 影响清单按 /license 快照计算：只列本节点具备的能力。状态标签只放状态词；后果说明以「关闭后将…」开头，
// 此刻未在用的项说明「当前未开启 / 未连接 / 未安装，不受影响」。
const cloudOffItems = computed<CloudOffImpactItem[]>(() => {
  const overview = licenseOverview.value
  const item = (key: string, name: string, effect: string, idleEffect: string, active: boolean, activeState: string, idleState: string): CloudOffImpactItem => ({
    key, name, effect: active ? effect : idleEffect, active, state: active ? activeState : idleState,
  })
  const idleEffects = {
    off: t('app.settings.cloudOff.idleEffects.off'),
    disconnected: t('app.settings.cloudOff.idleEffects.disconnected'),
    notInstalled: t('app.settings.cloudOff.idleEffects.notInstalled'),
  }
  const on = t('app.settings.cloudOff.states.on')
  const off = t('app.settings.cloudOff.states.off')
  const items = [item('connection', t('app.settings.cloudOff.items.connection'), t('app.settings.cloudOff.items.connectionEffect'), idleEffects.disconnected,
    overview.cloud_connection?.connected === true, t('app.settings.cloudOff.states.connected'), t('app.settings.cloudOff.states.disconnected'))]
  if (managedDefenseLicensed.value) {
    items.push(item('lazyLibrary', t('app.settings.cloudOff.items.lazyLibrary'), t('app.settings.cloudOff.items.lazyLibraryEffect'), idleEffects.notInstalled,
      overview.rule_packs.length > 0 || Boolean(overview.ip_feed.synced_at), t('app.settings.cloudOff.states.installed'), t('app.settings.cloudOff.states.notInstalled')))
  }
  if (cloudManagementLicensed.value) {
    items.push(item('cloudBackup', t('app.settings.cloudOff.items.cloudBackup'), t('app.settings.cloudOff.items.cloudBackupEffect'), idleEffects.off, overview.cloud_backup_enabled === true, on, off))
  }
  if (isProLicense.value && licenseFeatureEnabled(overview, 'crowd_telemetry')) {
    items.push(item('crowd', t('app.settings.cloudOff.items.crowd'), t('app.settings.cloudOff.items.crowdEffect'), idleEffects.off, overview.crowd_telemetry.opt_in, on, off))
  }
  if (isProLicense.value && (licenseFeatureEnabled(overview, 'commercial_waf') || licenseFeatureEnabled(overview, 'auto_update'))) {
    items.push(item('reports', t('app.settings.cloudOff.items.reports'), t('app.settings.cloudOff.items.reportsEffect'), '', true, t('app.settings.cloudOff.states.running'), ''))
  }
  return items
})

const confirmCloudConsent = async (): Promise<void> => {
  if (!cloudManagementLicensed.value || cloudOptInSaving.value || licenseBusy.value) return
  const openCrowdNext = proOnboardingCrowdPending.value
  proOnboardingCrowdPending.value = false
  try {
    await persistCloudOptIn(true)
    if (openCrowdNext) openCrowdConsentDialog(false)
  } catch {
    proOnboardingCrowdPending.value = openCrowdNext
    cloudConsentVisible.value = true
  }
}

const PRO_ONBOARDING_STORAGE_KEY = 'lb_pro_onboarding_v1'
const proOnboardingVisible = ref(false)
const proOnboardingSaving = ref(false)

const offerProOnboarding = (data?: LicenseActivationResponse | null): void => {
  if (!shouldOfferProOnboarding(data) || safeLocalStorageGet(PRO_ONBOARDING_STORAGE_KEY) === 'seen') return
  proOnboardingVisible.value = true
}

const confirmProOnboarding = async (choices: { cloud: boolean; crowd: boolean }): Promise<void> => {
  if (proOnboardingSaving.value) return
  proOnboardingSaving.value = true
  try {
    const cloudChanged = choices.cloud && !licenseOverview.value.cloud_opt_in
    const crowdChanged = choices.crowd && !crowdState.value.opt_in
    safeLocalStorageSet(PRO_ONBOARDING_STORAGE_KEY, 'seen')
    proOnboardingVisible.value = false
    proOnboardingCrowdPending.value = cloudChanged && crowdChanged
    if (cloudChanged) openCloudConsentDialog(false)
    else if (crowdChanged) openCrowdConsentDialog(false)
  } finally {
    proOnboardingSaving.value = false
  }
}

const dismissProOnboarding = (): void => {
  safeLocalStorageSet(PRO_ONBOARDING_STORAGE_KEY, 'seen')
  proOnboardingVisible.value = false
}

const emptyCrowdState = (): LicenseOverview['crowd_telemetry'] => ({
  opt_in: false, licensed: false, eligible: false, last_report_at: '', last_accepted: 0, last_skipped: 0,
})

// —— 威胁数据共享（授权弹框 › 隐私与数据共享；本宿主唯一写点）——
const crowdState = ref<LicenseOverview['crowd_telemetry']>(emptyCrowdState())
const crowdSaving = ref(false)
const crowdConsentVisible = ref(false)
const crowdConsentView = ref(false)
const crowdConsentInfo = ref<CrowdConsentInfo | null>(null)
const crowdConsentRecord = computed(() => crowdState.value.consent ?? crowdConsentInfo.value?.consented ?? null)
const crowdConsentTextVersion = computed(() => crowdConsentInfo.value?.text_version ?? crowdConsentRecord.value?.version ?? 'v1')
const crowdConsentRegion = computed(() => crowdConsentInfo.value?.region ?? 'global')

// 拉取授权文本版本与区域（打开弹框时一次；失败不阻塞——词条回退 v1/global 由 computed 兜底）。
const fetchCrowdConsentInfo = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<CrowdConsentInfo>>('/license/crowd-consent', { silent: true })
    crowdConsentInfo.value = res.data ?? null
  } catch {
    crowdConsentInfo.value = null
  }
}

const openCrowdConsentDialog = (view: boolean): void => {
  crowdConsentView.value = view
  crowdConsentVisible.value = true
  if (!crowdConsentInfo.value) void fetchCrowdConsentInfo()
}

// 开关变化：ON → 同意弹框（DS-DG-12 勾选后才可确认）；OFF → 二选一确认框。
const onCrowdToggle = (value: string | number | boolean): void => {
  if (value === true) {
    openCrowdConsentDialog(false)
    return
  }
  void crowdOptOutFlow()
}

const confirmCrowdConsent = async (): Promise<void> => {
  if (crowdSaving.value) return
  crowdSaving.value = true
  try {
    await request.put('/license/crowd-telemetry', { opt_in: true, consent_version: crowdConsentTextVersion.value, locale: locale.value })
    crowdConsentVisible.value = false
    await loadLicenseSnapshot()
    mfaAwareSuccess(t('app.settings.basic.security.crowdConsentedAt', { time: formatDate(crowdConsentRecord.value?.consented_at ?? ''), version: crowdConsentTextVersion.value }))
  } catch (error) {
    // 400 license.crowdConsentRequired（文本升版/未同意）：弹框保持打开重新确认
    if (error instanceof ApiRequestError && error.messageKey === 'license.crowdConsentRequired') {
      crowdConsentVisible.value = true
      void fetchCrowdConsentInfo()
      toast.warning(t('app.settings.basic.security.crowdConsentReopen'))
    } else {
      crowdConsentVisible.value = false
    }
  } finally {
    crowdSaving.value = false
  }
}

const crowdOptOutFlow = async (): Promise<void> => {
  // 占位先于确认：确认框悬挂期开关已在途，第二击不再叠一个确认框。
  crowdSaving.value = true
  let deleteReported = false
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.basic.security.crowdOffBody'), t('app.settings.basic.security.crowdOffTitle'), {
        type: 'warning',
        distinguishCancelAndClose: true,
        confirmButtonText: t('app.settings.basic.security.crowdOffOnly'),
        cancelButtonText: t('app.settings.basic.security.crowdOffDelete'),
        cancelButtonClass: 'el-button--danger',
      })
    } catch (action) {
      // confirm=仅关闭；cancel=关闭并请求删除；close/X=放弃本次操作（开关弹回原值）
      if (action !== 'cancel') {
        return
      }
      deleteReported = true
    }
    const res = await request.put<APIResponse<{ delete_requested?: number }>>('/license/crowd-telemetry', { opt_in: false, locale: locale.value, ...(deleteReported ? { delete_reported: true } : {}) })
    const deleted = res.data?.delete_requested
    if (deleteReported && typeof deleted === 'number') {
      mfaAwareSuccess(t('app.settings.basic.security.crowdDeleteRequested', { count: deleted }))
    } else {
      mfaAwareSuccess(t('app.settings.basic.security.crowdOffDone'))
    }
    await loadLicenseSnapshot()
  } catch {
    // 拦截器已按键提示；开关回当前授权真实值
  } finally {
    crowdSaving.value = false
  }
}

// 备份与还原弹框的两个页签；云端页签的动作按钮在页脚，经 CloudBackupPanel 暴露的方法调用。
const backupTab = ref<'local' | 'cloud'>('local')
const cloudBackupPanel = ref<InstanceType<typeof CloudBackupPanel> | null>(null)

// 授权快照进页拉一次；云备份只在切到「云备份」页签后读取，不为隐藏内容增加进页请求。
onMounted(() => {
  void loadLicenseSnapshot()
})


const importDialogVisible = ref(false)
const importServerBackup = ref<{ id: number; filename: string } | null>(null)

const triggerImport = (serverBackup: Pick<AutoBackupRow, 'id' | 'filename'> | null = null): void => {
  if (backupDisabled.value) return
  importServerBackup.value = serverBackup ? { id: serverBackup.id, filename: serverBackup.filename } : null
  importDialogVisible.value = true
}

const onLocalRestoreSuccess = (): void => {
  autoBackupVisible.value = false
  restoringBackupId.value = null
}

const onLocalRestoreFinished = (): void => {
  restoringBackupId.value = null
}

watch(importDialogVisible, (visible) => {
  if (!visible) restoringBackupId.value = null
})

// 本卡读写的配置键（父级传入完整配置对象；此处只声明本卡可能访问的字段，
// 缺失键由下方 computed 归一默认值——键本身已在 GlobalConfigData 声明）。
interface BasicSettingsConfig {
  log_level: string
  task_log_size_mb: number
  runtime_log_size_mb: number
  audit_retention_months: number
  notification_delivery_retention_days: number
  // 威胁大屏本站坐标（v3；父级未下发时为 undefined，由下方 computed 归一为 0）
  server_map_lat?: number
  threat_screen_mode?: string
  security_events_retention_days?: number
  security_events_row_cap?: number
  threat_traffic_sample_n?: number
  server_map_lon?: number
  jwt_expire_minutes: number
  timezone: string
  mfa_write_guard: boolean
  mfa_lockout_enabled: boolean
  github_proxy_url?: string
  has_github_token?: boolean
}

// GitHub 加速代理固定选项（CRS / IP2Region 下载）
interface GithubProxyOption {
  label: string
  value: string
}

// 留档：GitHub 代理与自动备份表单的展示默认值仅兼容正常读写路径。
// 正常写侧/读侧 COALESCE 保证库值非空；带外清空库值时不得把这些展示默认值当作真实配置，
// 否则一次无关保存会把默认值物化。若未来要严格守「渲染零写死兜底」，应改为显式
// 「未配置」占位并禁止保存该字段，而不是在这里继续扩大默认值表。
const DEFAULT_GITHUB_PROXY_URL = 'https://v4.gh-proxy.org/'
const githubProxyOptions: GithubProxyOption[] = [
  { label: 'Cloudflare (v4)', value: 'https://v4.gh-proxy.org/' },
  { label: 'AxisNow (v4)', value: 'https://axisnow.gh-proxy.org/' },
  { label: 'Fastly (v4)', value: 'https://cdn.gh-proxy.org/' },
]

interface ConfigPreviewResponse {
  data?: {
    changed: boolean
    section: string
    changes: string[]
  }
}

interface AdminTlsForm {
  mode: string
  certFile: File | null
  keyFile: File | null
  certInfo: AdminTlsCertInfo | null
  inspecting: boolean
  // /admin-tls/inspect 失败原因：弹框内必须可见（原实现只靠瞬态 toast，
  // 弹框只剩文件名 + 灰掉的「确定」，解析中/解析失败/配对缺失无法区分）
  inspectError: string
}

const mfaScopeVisible = ref(false)
// MFA「受保护操作范围」清单单源在 utils/mfaScopeGroups（与 middleware.go 的
// admin/business 组写路由逐族对齐；新增写端点族必须同步入列）。

const settings = defineModel<BasicSettingsConfig>('settings', { required: true })
// 时区选项目录（常用项）——写侧接受任意 IANA 时区名（后端 time.LoadLocation
// 校验），因此「启用 ∪ 当前值」：API/备份写入的非枚举值以自定义项原值回显，
// 否则下拉空白、用户一改选就无法再改回该值。
const PRESET_TIMEZONES = computed<readonly { label: string; value: string }[]>(() => [
  { label: 'Asia/Shanghai (UTC+8)', value: 'Asia/Shanghai' },
  { label: 'Asia/Hong_Kong (UTC+8)', value: 'Asia/Hong_Kong' },
  { label: 'Asia/Tokyo (UTC+9)', value: 'Asia/Tokyo' },
  { label: 'Asia/Singapore (UTC+8)', value: 'Asia/Singapore' },
  { label: 'Asia/Seoul (UTC+9)', value: 'Asia/Seoul' },
  { label: 'Asia/Bangkok (UTC+7)', value: 'Asia/Bangkok' },
  { label: 'Asia/Kolkata (UTC+5:30)', value: 'Asia/Kolkata' },
  { label: 'Asia/Dubai (UTC+4)', value: 'Asia/Dubai' },
  { label: t('app.settings.basic.tz.dst', { base: 'Europe/London (UTC+0', dst: 'UTC+1' }), value: 'Europe/London' },
  { label: t('app.settings.basic.tz.dst', { base: 'Europe/Paris (UTC+1', dst: 'UTC+2' }), value: 'Europe/Paris' },
  { label: t('app.settings.basic.tz.dst', { base: 'Europe/Berlin (UTC+1', dst: 'UTC+2' }), value: 'Europe/Berlin' },
  { label: 'Europe/Moscow (UTC+3)', value: 'Europe/Moscow' },
  { label: t('app.settings.basic.tz.dst', { base: 'America/New_York (UTC-5', dst: 'UTC-4' }), value: 'America/New_York' },
  { label: t('app.settings.basic.tz.dst', { base: 'America/Chicago (UTC-6', dst: 'UTC-5' }), value: 'America/Chicago' },
  { label: t('app.settings.basic.tz.dst', { base: 'America/Denver (UTC-7', dst: 'UTC-6' }), value: 'America/Denver' },
  { label: t('app.settings.basic.tz.dst', { base: 'America/Los_Angeles (UTC-8', dst: 'UTC-7' }), value: 'America/Los_Angeles' },
  { label: 'America/Sao_Paulo (UTC-3)', value: 'America/Sao_Paulo' },
  { label: t('app.settings.basic.tz.dst', { base: 'Australia/Sydney (UTC+10', dst: 'UTC+11' }), value: 'Australia/Sydney' },
  { label: 'UTC', value: 'UTC' },
])
const timezoneOptions = computed(() => {
  const options = PRESET_TIMEZONES.value.map((item) => ({ ...item }))
  const current = settings.value.timezone
  if (current && !options.some((item) => item.value === current)) {
    options.push({ label: t('app.settings.basic.tz.custom', { name: current }), value: current })
  }
  return options
})
// 时区前置校验：allow-create 允许任意输入，一次拼写错误会让整卡保存被后端
// （time.LoadLocation）400 拒绝，连带日志级别/保留策略/大屏坐标等无关项失败。
// 运行时 Intl 与 Go 共用 IANA 库，本地即可定位到字段。
const timezoneError = (value: string): string => {
  const tz = value.trim()
  if (!tz) return t('app.settings.basic.tz.empty')
  try {
    // 只借它做校验：构造即抛 RangeError 表示库中无此时区。
    new Intl.DateTimeFormat(undefined, { timeZone: tz })
    return ''
  } catch {
    return t('app.settings.basic.tz.invalid', { tz })
  }
}
// 父级 /config 加载完成前禁止保存：表单此刻仍是默认值。
const props = defineProps<{
  configLoaded: boolean
  /** 父级在保存成功后回填 /config；必须 await 完成再解冻表单。 */
  onSave: () => void | Promise<void>
  /** 服务端最近确认的大屏字段；用于区分展示归一与真实编辑。 */
  savedThreatScreenMode?: 'map' | 'globe'
  savedThreatTrafficSampleN?: number
  /** 父级每成功回填一次本卡字段即自增：用于刷新「已保存」基线快照。 */
  revision?: number
}>()

// 读取失败不得把默认值当可写值：原 getter 未加载时回退
// 默认代理、保存 payload 恒带该键——一次 /config 抖动 + 任一保存 = 把用户已选
// 的 AxisNow 静默改回默认。现以 githubProxyLoaded 门控编辑与提交。
// 加载态复用父级整包 /config（Settings.vue applyBasicKeys 已合并
// github_proxy_url / has_github_token）：卡片不再自拉第二份 /config，也不需
// 独立 seq 竞态守卫（父级已有 settingsRequestSeq 单一通道）。
const githubProxyLoaded = computed(() => props.configLoaded)
const githubProxyUrl = computed<string>({
  get: () => {
    if (!githubProxyLoaded.value) return ''
    return settings.value.github_proxy_url || DEFAULT_GITHUB_PROXY_URL
  },
  set: (value: string) => {
    settings.value.github_proxy_url = value
  },
})

// GitHub 令牌三态：省略=保持、显式空串（清除钮）=撤销、非空=覆盖；has_github_token 仅显隐占位
// 令牌输入与清除标记、安全事件 dirty、管理面板 HTTPS 暂存态统一由设置草稿
// （模块单例）持有——切分页重挂不丢（见 useSettingsDraft）。
const {
  githubTokenInput,
  githubTokenClearPending,
  securityEventsRetentionDirty,
  securityEventsRowCapDirty,
  adminTls,
  adminTlsSaved,
  adminTlsHasCert,
  adminTlsCertError,
  adminTlsUnavailable,
  stagedAdminTlsCert,
} = useSettingsDraft()
const clearGithubToken = () => {
  githubTokenInput.value = ''
  githubTokenClearPending.value = true
}

const saving = ref(false)
// 保存中冻结整卡表单：保存成功由父级重新取 /config 回填整卡，在途时的编辑
// 会被回填静默覆盖（且成功提示不披露被丢弃的字段）。
const formFrozen = computed(() => isReadOnly.value || saving.value)
// 大屏本站坐标：地点选择（中国城市/海外国家）→ 经纬度；替代按公网 IP
// 归属地自动检测（常落到省会/国家质心，无法精确到城市）。
const siteLocationKey = ref('')

// 站点位置下拉选项按 locale 映射(2026-11 用户需求):en 下中国省名走 provinces
// 词条(裸键 fallback 原名);国家名源表 COUNTRY_CENTROIDS 键为中文国名,en 下经
// country_names_cn 反查英文名(未收录回退原样);zh 下中文键原样展示。
// value 保持 item.key 不变,提交语义零改动。映射逻辑单源见
// composables/useSiteChoiceLabel（集群节点配置弹框同用一份）。
const { siteChoiceLabel } = useSiteChoiceLabel()
const applySiteLocation = (key: string): void => {
  if (!key) {
    settings.value.server_map_lat = 0
    settings.value.server_map_lon = 0
    return
  }
  const coords = coordsForSiteLocation(key)
  if (!coords) {
    toast.error(t('app.settings.basic.tz.locationMissing'))
    siteLocationKey.value = nearestSiteLocation(settings.value.server_map_lat ?? 0, settings.value.server_map_lon ?? 0)
    return
  }
  settings.value.server_map_lat = coords.lat
  settings.value.server_map_lon = coords.lon
}
watch(
  () => [settings.value.server_map_lat, settings.value.server_map_lon] as const,
  ([lat, lon]) => {
    const nearest = nearestSiteLocation(lat ?? 0, lon ?? 0)
    // 已有坐标回显最近地点；用户刚选择的地点坐标一致时不会被覆盖。
    if (nearest && siteLocationKey.value !== nearest && coordsForSiteLocation(siteLocationKey.value)?.lat !== lat) {
      siteLocationKey.value = nearest
    }
    if (!nearest) siteLocationKey.value = ''
  },
  { immediate: true },
)
// v2.3.8 威胁大屏中央视觉模式（map/globe）：直接写回父级共享模型——切分页
// 重挂不回退（原组件内 ref 卸载即复位），与同卡直绑 settings 的字段同口径。
// 展示归一由单源 helper 承担（库值非法时的回显口径不在此重复实现）。
// dirty 只在用户实际改过时置位，保存载荷按 dirty 携带（避免把展示归一值物化）。
const threatScreenMode = computed<'map' | 'globe'>({
  get: () => displayThreatScreenMode(settings.value.threat_screen_mode),
  set: (value) => {
    settings.value.threat_screen_mode = value
  },
})
const threatScreenModeDirty = computed(
  () => threatScreenMode.value !== displayThreatScreenMode(props.savedThreatScreenMode),
)
// 安全事件滚动保留：展示归一 90 天 / 1,000,000 行；库值 0=自动 的哨兵保持不变。
// 编辑值写回父级共享模型（切分页不丢），dirty 标记只在用户实际编辑时置位，
// 保存载荷按 dirty 携带字段（见 utils/configValues securityEventsWritePayload），
// 避免把展示归一值物化进库。
const seRetentionDays = computed<number>({
  get: () => displaySecurityEventsRetentionDays(settings.value.security_events_retention_days),
  set: (value) => {
    settings.value.security_events_retention_days = value
    securityEventsRetentionDirty.value = true
  },
})
const seRowCap = computed<number>({
  get: () => displaySecurityEventsRowCap(settings.value.security_events_row_cap),
  set: (value) => {
    settings.value.security_events_row_cap = value
    securityEventsRowCapDirty.value = true
  },
})
const trafficSampleN = computed<number>({
  get: () => normalizeTrafficSampleN(settings.value.threat_traffic_sample_n),
  set: (value) => {
    settings.value.threat_traffic_sample_n = value
  },
})
const trafficSampleNDirty = computed(
  () => trafficSampleN.value !== normalizeTrafficSampleN(props.savedThreatTrafficSampleN),
)
// 证书弹框表单（文件选择/校验）是临时态：随弹框关闭销毁，不随分页切换保留；
// 已确认的暂存材料（stagedAdminTlsCert）在设置草稿里存活。
const adminTlsForm = ref<AdminTlsForm>({ mode: 'selfsigned', certFile: null, keyFile: null, certInfo: null, inspecting: false, inspectError: '' })
const adminTlsDialogVisible = ref(false)
// 隐藏文件选择器代理（弹框 destroy-on-close，input 置于弹框外）
const tlsCertFileInput = ref<HTMLInputElement | null>(null)
const tlsKeyFileInput = ref<HTMLInputElement | null>(null)
const pickTlsFile = (kind: 'cert' | 'key'): void => {
  ;(kind === 'cert' ? tlsCertFileInput.value : tlsKeyFileInput.value)?.click()
}

// 存量 upload 证书损坏（含带外改库/旧版本导入形态）：以已保存的 mode 判定，
// 不受弹框内未提交的切换影响。
const adminTlsCertBroken = computed(() => adminTlsSaved.value.mode === 'upload' && adminTlsCertError.value !== '')
// 确认门判据单源 utils/adminTlsGate：已保存的上传证书可沿用（后端在未携带
// cert_file/key_file 时保留库内材料），保存成功后 staged 证书清空不得导致
// 「关闭强制加密 → 再开启」必须重传文件。
const adminTlsStoredCertState = computed(() => ({
  savedMode: adminTlsSaved.value.mode,
  hasSavedCert: adminTlsHasCert.value,
  certError: adminTlsCertError.value,
}))
const adminTlsReuseSaved = computed(() => adminTlsReusesSavedCert(adminTlsStoredCertState.value, adminTlsForm.value))
// 只选了一半材料时给出可见原因：inspecting 只在两个文件齐备时启动，缺一个时
// 弹框原本只有文件名 + 灰掉的「确定」，用户无法区分「还没选全」与「解析失败」。
const adminTlsMissingPairHint = computed(() => {
  if (adminTlsForm.value.mode !== 'upload') return ''
  const hasCert = adminTlsForm.value.certFile !== null
  const hasKey = adminTlsForm.value.keyFile !== null
  if (hasCert === hasKey) return ''
  return hasCert ? t('app.settings.basic.tls.needKeyFirst') : t('app.settings.basic.tls.needCertFirst')
})
const adminTlsConfirmBlocked = computed(() => adminTlsConfirmDisabled(adminTlsStoredCertState.value, adminTlsForm.value))
// 待提交判据单源 utils/adminTlsGate：暂存证书与 enabled 解耦（禁用态同样算
// 变更），否则关掉开关后材料既不提交也不提示，界面却回「保存成功」。
const adminTlsDirty = computed(() => adminTlsPendingChange({
  enabled: adminTls.value.enabled,
  mode: adminTls.value.mode,
  savedEnabled: adminTlsSaved.value.enabled,
  savedMode: adminTlsSaved.value.mode,
  hasStagedCert: stagedAdminTlsCert.value !== null,
}))

// —— 未保存改动判定（侧栏切页与 beforeunload 守卫共读） ——
// 本卡自有表单键全部直绑父级共享模型；另有三份只存在于设置草稿的暂存态
// （GitHub 令牌输入/清除标记、管理面板证书开关与暂存证书）。基线=最近一次
// 服务端确认值，由父级回填版本（revision）驱动刷新：重挂载时 initSaved 只在
// 无基线时初始化，不会把未保存编辑当成已保存基线。
const BASIC_FORM_KEYS = [
  'log_level',
  'task_log_size_mb',
  'runtime_log_size_mb',
  'audit_retention_months',
  'notification_delivery_retention_days',
  'jwt_expire_minutes',
  'timezone',
  'server_map_lat',
  'server_map_lon',
  'threat_screen_mode',
  'threat_traffic_sample_n',
  'security_events_retention_days',
  'security_events_row_cap',
  'mfa_write_guard',
  'mfa_lockout_enabled',
  'github_proxy_url',
] as const satisfies readonly (keyof BasicSettingsConfig)[]
const formTracker = useSettingsFormTracker('basic')
const formSnapshot = (): string => JSON.stringify(BASIC_FORM_KEYS.map((key) => settings.value[key]))
const dirty = computed(
  () =>
    formTracker.isDirty(formSnapshot()) ||
    githubTokenInput.value.trim() !== '' ||
    githubTokenClearPending.value ||
    adminTlsDirty.value,
)
watch(dirty, (value) => formTracker.setDirty(value), { immediate: true })
watch(() => props.revision, () => formTracker.markSaved(formSnapshot()))
onMounted(() => {
  if (props.configLoaded) formTracker.initSaved(formSnapshot())
})
defineExpose({ dirty })

// /admin-tls 读取失败不再静默吞错——开关禁用直到加载成功，
// 避免长期以默认关闭态误导「HTTPS 已关闭」。
const adminTlsLoaded = ref(false)
// 读取失败必须显性化——原仅 console.warn，
// 开关永久灰置且页面不解释（用户只能整页刷新碰运气）。内联错误 + 重试入口。
const adminTlsLoadFailed = ref(false)
const loadAdminTls = async () => {
  adminTlsLoadFailed.value = false
  adminTlsUnavailable.value = false
  try {
    const res = await request.get('/admin-tls')
    if (res.data) {
      const saved = { enabled: res.data.enabled, mode: res.data.mode || 'selfsigned' }
      // 暂存判定必须在写入新 saved 之前取：写入后 adminTls 与 saved 的差异会把
      // 「服务端状态刚变化」误判成「用户暂存」（首次进入且服务端已启用时开关
      // 会错显关闭）。有暂存时保留用户的编辑与暂存证书，无暂存时以服务端为准
      // （暂存证书只在保存成功后清空）。
      const wasStaged = adminTlsDirty.value
      adminTlsSaved.value = saved
      if (!wasStaged) adminTls.value = { ...saved }
      // 后端降级读（config_unavailable）：enabled/mode 是「未启用/自签名」的
      // 降级值而非真实状态。此时不得视为加载成功（开关保持禁用），证书派生
      // 态也不据此刷新——降级载荷不含可信的证书信息。
      adminTlsUnavailable.value = res.data.config_unavailable === true
      adminTlsLoaded.value = !adminTlsUnavailable.value
      if (!adminTlsUnavailable.value) {
        adminTlsHasCert.value = res.data.cert_info != null || saved.mode === 'selfsigned'
        adminTlsCertError.value = res.data.cert_info_error || ''
      }
    }
  } catch {
    // 第二次及以后的读取失败同样必须使已加载态失效：否则开关保持可编辑，
    // 而下方文案却声明「开关暂不可用」，界面自相矛盾。
    adminTlsLoaded.value = false
    adminTlsLoadFailed.value = true
    console.warn('管理 TLS 配置读取失败，强制加密开关暂不可用')
  }
}
const retryLoadAdminTls = (): void => { void loadAdminTls() }

const openAdminTlsDialog = () => {
  // 上传/校验走 admin-tls/inspect（后端写语义端点，非只读豁免）
  if (isReadOnly.value) return
  adminTlsForm.value = {
    mode: adminTls.value.mode === 'upload' ? 'upload' : 'selfsigned',
    certFile: stagedAdminTlsCert.value?.certFile ?? null,
    keyFile: stagedAdminTlsCert.value?.keyFile ?? null,
    certInfo: stagedAdminTlsCert.value?.certInfo ?? null,
    inspecting: false,
    inspectError: '',
  }
  adminTlsDialogVisible.value = true
}

const onAdminTlsDialogClose = () => {
  tlsInspectSeq++
  adminTlsForm.value = { mode: 'selfsigned', certFile: null, keyFile: null, certInfo: null, inspecting: false, inspectError: '' }
  // 由开关触发的弹窗若未点「确定」就关闭，开关回退到已保存状态
  if (tlsDialogFromToggle) {
    tlsDialogFromToggle = false
    adminTls.value.enabled = adminTlsSaved.value.enabled
  }
}

// 开关仅暂存，实际生效由底部「保存」统一提交（含关闭操作）
let tlsDialogFromToggle = false
const onAdminTlsToggle = (val: string | number | boolean) => {
  if (val) {
    tlsDialogFromToggle = true
    openAdminTlsDialog()
  }
}

const formDataOf = (fields: Record<string, string>): FormData => {
  const fd = new FormData()
  for (const [k, v] of Object.entries(fields)) fd.append(k, v)
  return fd
}

let tlsInspectSeq = 0
let tlsProtocolFallbackTimer: ReturnType<typeof setTimeout> | null = null
let disposed = false

// 组件卸载收尾引用上述 tls 态与 disposed，故置于声明之后
// （原位于 appLogTimer watch 附近、引用其后声明的 let——当前安全但形态脆弱）。
onUnmounted(() => {
  disposed = true
  autoBackupReadSession.invalidate()
  appLogTail.stop()
  if (tlsProtocolFallbackTimer) clearTimeout(tlsProtocolFallbackTimer)
  tlsProtocolFallbackTimer = null
})

const onTlsFile = async (e: Event, kind: 'cert' | 'key') => {
  const input = e.target as HTMLInputElement
  const file = input.files?.[0]
  // 读完即复位（与导入选择器同口径）——否则再次选择同一路径/同名文件
  // 不触发 change，换盘内容或重试同一证书时弹框停在旧状态。
  input.value = ''
  if (!file) return
  if (kind === 'cert') adminTlsForm.value.certFile = file
  else adminTlsForm.value.keyFile = file
  adminTlsForm.value.certInfo = null
  adminTlsForm.value.inspectError = ''
  if (adminTlsForm.value.certFile && adminTlsForm.value.keyFile) {
    const seq = ++tlsInspectSeq
    adminTlsForm.value.inspecting = true
    try {
      const fd = new FormData()
      fd.append('cert_file', adminTlsForm.value.certFile)
      fd.append('key_file', adminTlsForm.value.keyFile)
      const res = await request.post<{ data?: AdminTlsCertInfo }>('/admin-tls/inspect', fd)
      if (seq === tlsInspectSeq) {
        adminTlsForm.value.certInfo = res.data ?? null
        // 解析成功但无证书信息：同样要给出可见原因，避免「确定」无声变灰
        adminTlsForm.value.inspectError = adminTlsForm.value.certInfo ? '' : t('app.settings.basic.tls.parseEmpty')
      }
    } catch {
      if (seq === tlsInspectSeq) {
        adminTlsForm.value.certInfo = null
        // 具体原因（不匹配/损坏）由后端 message 经全局拦截器 toast 呈现；此处给出
        // 弹框内常驻解释 +「重新选择」动作，用户不必依赖一闪而过的 toast 试错。
        adminTlsForm.value.inspectError = t('app.settings.basic.tls.parseFail')
      }
    } finally {
      if (seq === tlsInspectSeq) {
        adminTlsForm.value.inspecting = false
      }
    }
  }
}

const notifyTlsRestarting = (toHttps: boolean) => {
  const target = `${toHttps ? 'https' : 'http'}://${location.host}/`
  // 不盲跳：新进程 HTTPS listener 在完整启动序列后才 bind，固定延时跳转必中连接拒绝窗口
  // 停留当前页，弹窗给出可点击的目标链接，由用户就绪后自行访问。
  // 用 h() 组合而非危险 HTML 字符串：本文件其余多行提示（还原完成/失败披露/
  // 导入完成）同范式，HTML 字符串汇点会把未来并入的节点名/后端 message 变成
  // 注入面（且 ESLint 不拦）。
  ElMessageBox.alert(
    h('div', [
      t('app.settings.basic.restart.savedRestarting'),
      h('a', { href: target, target: '_blank', rel: 'noopener noreferrer', style: 'word-break: break-all;' }, target),
    ]),
    t('app.settings.basic.restart.restarting'),
    {
      confirmButtonText: t('app.settings.basic.actions.gotIt'),
      type: 'success',
      showClose: false,
      closeOnClickModal: false,
      closeOnPressEscape: false,
    },
  )
    .catch((err) => { console.error('TLS restart notification failed:', err) })
  if (tlsProtocolFallbackTimer) clearTimeout(tlsProtocolFallbackTimer)
  // 兜底提醒（不导航）：无论是否已关闭弹窗，15s 后提示一次手动访问新地址
  tlsProtocolFallbackTimer = setTimeout(() => {
    // 实现明确「不盲跳」（见上），文案不得再承诺自动跳转
    if (!disposed) toast.warning(t('app.settings.basic.restart.manualUrl', { target }))
  }, 15000)
}

// 弹窗「确定」仅暂存证书选择，不发请求；随底部「保存」统一提交
const confirmAdminTls = () => {
  if (adminTlsConfirmBlocked.value) return
  const { mode, certFile, keyFile, certInfo } = adminTlsForm.value
  tlsDialogFromToggle = false
  adminTls.value.mode = mode
  // 沿用库内证书时保持 null：保存载荷只发 enabled+mode，证书材料由后端保留
  stagedAdminTlsCert.value = mode === 'upload' && certFile && keyFile && certInfo
    ? { certFile, keyFile, certInfo }
    : null
  adminTlsDialogVisible.value = false
}

loadAdminTls()
// 草稿身份复位后，派生读态也必须换到新账号；null 中间态无需发未认证请求。
watch(() => authStore.user?.id, (userId, previousUserId) => {
  if (userId != null && userId !== previousUserId) void loadAdminTls()
})
const restarting = ref(false)

const handleRestart = async () => {
  if (isReadOnly.value || restarting.value) return
  restarting.value = true
  // 确认/重启/就绪轮询流程单源（utils/restart），与漂移恢复横幅同一实现
  const result = await restartServiceWithFeedback({
    confirmMessage: t('app.settings.basic.restart.confirmMessage'),
    confirmTitle: t('app.settings.basic.system.restart'),
    successMessage: t('app.settings.basic.restart.successMessage'),
    isDisposed: () => disposed,
  })
  if (result !== 'reloaded') restarting.value = false
}

const handleSave = async () => {
  if (!props.configLoaded) {
    toast.warning(t('app.settings.basic.messages.configNotLoaded'))
    return
  }
  if (isReadOnly.value) return
  if (saving.value) return
  const tlsPending = adminTlsDirty.value
  // 材料发送判据单源（与 enabled 解耦）：后端对禁用态新上传材料同样校验并落库。
  const tlsStaged = adminTlsSendsStagedCert({ mode: adminTls.value.mode, hasStagedCert: stagedAdminTlsCert.value !== null })
  if (tlsPending && adminTls.value.enabled && adminTls.value.mode === 'upload' && !stagedAdminTlsCert.value && !adminTlsHasCert.value) {
    toast.warning(t('app.settings.basic.messages.tlsUploadRequired'))
    return
  }
  const tzError = timezoneError(settings.value.timezone)
  if (tzError) {
    toast.warning(t('app.settings.basic.messages.tzErrorHint', { error: tzError }))
    return
  }
  settings.value.timezone = settings.value.timezone.trim()
  saving.value = true
  try {
    const payload = {
      log_level: settings.value.log_level,
      task_log_size_mb: settings.value.task_log_size_mb,
      runtime_log_size_mb: settings.value.runtime_log_size_mb,
      audit_retention_months: settings.value.audit_retention_months,
      notification_delivery_retention_days: settings.value.notification_delivery_retention_days,
      jwt_expire_minutes: settings.value.jwt_expire_minutes,
      timezone: settings.value.timezone,
      server_map_lat: settings.value.server_map_lat ?? 0,
      server_map_lon: settings.value.server_map_lon ?? 0,
      ...threatScreenWritePayload({
        mode: threatScreenMode.value,
        modeDirty: threatScreenModeDirty.value,
        sampleN: trafficSampleN.value,
        sampleDirty: trafficSampleNDirty.value,
      }),
      // 仅在用户实际编辑过时才提交保留/行数上限（未编辑省略键，
      // 后端 COALESCE 保持现值——库值 0=自动 不被展示归一值物化）。
      ...securityEventsWritePayload({
        retentionDays: seRetentionDays.value,
        retentionDirty: securityEventsRetentionDirty.value,
        rowCap: seRowCap.value,
        rowCapDirty: securityEventsRowCapDirty.value,
      }),
      mfa_write_guard: settings.value.mfa_write_guard,
      mfa_lockout_enabled: settings.value.mfa_lockout_enabled,
      // 未加载时省略该键（后端保持现值）——不得以默认值覆盖用户选择
      ...(githubProxyLoaded.value ? { github_proxy_url: githubProxyUrl.value } : {}),
      source: 'basic',
    }
    // 令牌三态：清除标记→显式空串撤销；有输入→覆盖；
    // 两者皆无→省略字段保持现值
    if (githubTokenClearPending.value) {
      ;(payload as Record<string, unknown>).github_token = ''
    } else if (githubTokenInput.value.trim() !== '') {
      ;(payload as Record<string, unknown>).github_token = githubTokenInput.value.trim()
    }
    const preview = await request.post<ConfigPreviewResponse>('/config/preview', payload)
    const changes = [...(preview.data?.changes ?? [])]
    if (tlsPending) {
      const source = adminTls.value.mode === 'upload' ? t('app.settings.basic.tls.upload') : t('app.settings.basic.tls.selfsigned')
      const head = adminTls.value.enabled ? t('app.settings.basic.tls.forceOn', { source }) : t('app.settings.basic.tls.forceOff')
      changes.unshift(t('app.settings.basic.tls.changeNote', { head, staged: tlsStaged ? t('app.settings.basic.tls.stagedCert') : '' }))
    }
    if (preview.data?.changed || tlsPending) {
      await ElMessageBox.confirm(changes.length > 0 ? changes.join('；') : t('app.settings.basic.messages.configChanged'), t('app.settings.basic.messages.confirmSaveSection', { section: preview.data?.section || t('app.settings.basic.title') }), {
        confirmButtonText: t('app.settings.basic.actions.confirm'),
        cancelButtonText: t('app.settings.basic.actions.cancel'),
        type: 'warning',
      })
    }
    const saveResp = await request.put('/config', payload)
    // 保存成功后同步令牌显隐态：清除→has_github_token=false；覆盖→置 true 并清空输入框
    if (githubTokenClearPending.value) {
      settings.value.has_github_token = false
      githubTokenClearPending.value = false
    } else if (githubTokenInput.value.trim() !== '') {
      settings.value.has_github_token = true
      githubTokenInput.value = ''
    }
    // 保存成功后清除编辑标记——后续保存继续省略未再编辑的字段，
    // 避免一次编辑把值永久物化为每次提交的显式载荷。
    securityEventsRetentionDirty.value = false
    securityEventsRowCapDirty.value = false
    // 保存成功后立即刷新全局配置，让 timezone 在 authStore 中立竿见影（date.ts formatDate 展示侧即时生效）；
    // silent：保存已成功，随后的 GET /config 刷新失败不应再弹误导性错误 toast
    try {
      await authStore.fetchConfig(true)
    } catch (refreshError) {
      // 刷新失败不等于保存失败——/config 已落库
      console.error('Failed to refresh global config after save:', refreshError)
    }
    // 父级刷新先于 TLS 段：两段写无跨表事务，TLS 段失败不得让基础设置
    // 看起来整单未生效（用户只需重试 TLS 段）。父级以必填 onSave 回调提供刷新
    // 时必须 await 完成：否则 finally 先解冻表单，用户新编辑会被迟到的 /config
    // 响应静默覆盖。
    await props.onSave()
    if (tlsPending) {
      try {
        const fd = formDataOf({ enabled: String(adminTls.value.enabled), mode: adminTls.value.mode })
        const staged = stagedAdminTlsCert.value
        if (tlsStaged && staged) {
          fd.append('cert_file', staged.certFile)
          fd.append('key_file', staged.keyFile)
        }
        // silent：失败文案由本段自报（全局「保存失败」会被读成整单未生效）
        await request.put('/admin-tls', fd, { silent: true })
        // 成功态以读路径回填（唯一真相）：后端新证书可解析时不再下发
        // cert_info_error，损坏横幅与「可复用已保存证书」确认门随之复位。
        // 手工补丁 saved/hasCert 会残留旧 error——修好证书后仍报「坏」，
        // 且确认门被旧 error 灰置到整页刷新。
        adminTlsSaved.value = { ...adminTls.value }
        stagedAdminTlsCert.value = null
        await loadAdminTls()
        notifyTlsRestarting(adminTls.value.enabled)
      } catch (tlsError) {
        // 部分成功必须显性披露：基础键已落库，证书与重启语义未生效
        console.error('Failed to save admin TLS config:', tlsError)
        const reason = tlsError instanceof Error && tlsError.message ? tlsError.message : t('app.settings.basic.messages.unknownError')
        toast.error(t('app.settings.basic.messages.tlsSaveFail', { reason }))
      }
    } else {
      // 无变化判定走语言无关 messageKey（caddy.configUnchanged）：原 zh 字面量 includes 在 en
      // 下恒失配 → 无变化被谎报为「保存成功」。无变化按 info 呈现后端如实文案。
      const message = (saveResp as unknown as { message?: string }).message ?? ''
      if (isConfigUnchanged(saveResp as unknown as { message?: string; messageKey?: string })) {
        toast.info(message || t('app.settings.basic.messages.noChanges'))
      } else {
        mfaAwareSuccess(message || t('app.settings.basic.messages.saved'))
      }
    }
  } catch (error) {
    // MessageBox 仅以 'cancel'/'close' 字符串 reject（用户取消），静默短路；
    // 其余错误（HTTP 等）已由全局拦截器 toast，此处仅记录。
    if (error === 'cancel' || error === 'close') return
    console.error('Failed to save basic settings:', error)
  } finally {
    saving.value = false
  }
}
</script>

<style scoped>
.basic-settings-layout { display: contents; }
.basic-settings-column {
  display: flex;
  flex-direction: column;
  gap: var(--page-gap);
  min-width: 0;
}
.basic-settings-form-card,
.basic-settings-upgrade-card,
.basic-settings-maintenance-card { min-width: 0; }
@media (max-width: 1280px) {
  .basic-settings-column { display: contents; }
  .basic-settings-form-card { grid-area: basic; }
  .basic-settings-upgrade-card { grid-area: upgrade; }
  .basic-settings-maintenance-card { grid-area: maintenance; }
}
.section-chips { display: flex; flex-wrap: wrap; gap: 8px; }
.section-chip {
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 0;
  background: var(--el-fill-color-blank);
  color: var(--el-text-color-regular);
  font-size: 12.5px;
  padding: 4px 16px;
  cursor: pointer;
  transition: all .15s ease;
}
.section-chip:hover { border-color: var(--el-color-primary-light-5); }
.section-chip.is-active {
  border-color: var(--el-color-primary);
  background: var(--el-color-primary-light-9);
  color: var(--el-color-primary);
  font-weight: 500;
}
.section-chip.is-disabled { cursor: not-allowed; opacity: .5; }
/* 全选/全不选与告警条之间留出间距;chips 单行不换行(弹框 720px) */
.backup-dialog-actions { display: flex; justify-content: flex-end; gap: 4px; margin-top: 8px; margin-bottom: 16px; }
.backup-dialog .section-chips { flex-wrap: wrap; }

.compact-select { width: var(--form-control-w-mid); max-width: 100%; } /* 时区等一般单选下拉 = 中档 320（§27.35） */
/* 旧式 el-text tip-inline/tip-block 已全量归一全局 form-tip-inline/
   form-tip-line（main.css 唯一事实源），scoped 重复定义删除 */
/* 维护行的标签列共用最小宽度 = 本组最长标签的宽度（标签 13px：中文 4 字 52px，
   英文 Restart service 92px）：每行是独立栅格，auto 列会随标签字数伸缩，
   值列在各行之间错位。更长的标签仍可撑开该列。 */
.info-list { --info-label-w: 52px; padding: 4px 0; }
:lang(en) .info-list { --info-label-w: 92px; }
.info-item {
  display: grid;
  grid-template-columns: minmax(var(--info-label-w), auto) minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  padding: 12px 0;
  border-bottom: 1px solid var(--border-subtle);
}
.info-item:last-child { border-bottom: none; }
.info-label { color: var(--text-secondary); font-size: 13px; }
.info-value { grid-column: 2; display: flex; align-items: center; flex-wrap: wrap; gap: 8px; min-width: 0; }
.info-value .el-input { max-width: 100%; }
.btn-text { margin-left: 4px; }
.backup-actions { display: flex; align-items: center; gap: 8px; }
.info-item > .backup-actions { grid-column: 2 / 4; justify-content: flex-start; }
.backup-tip { display: block; margin-top: 8px; line-height: 1.5; }
/* .log-toolbar / .log-viewer 已收敛 main.css（DS-LG 单源）。 */
/* 间距单源（§27.33）：容器已有 gap，行内说明不再叠 margin-left。 */
.auto-backup-chips-actions > .form-hint-inline { margin-left: 0; }

.mfa-scope-items {
  font-size: 12px;
  color: var(--text-regular);
  line-height: 1.8;
}

/* 「支持的操作」链接与描述文字同色（info），保留可点击/hover 链接语义*/
:deep(.tip-link.el-link) {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
:deep(.tip-link.el-link:hover) {
  color: var(--el-color-info);
}

/* 自动备份弹框 */
.auto-backup-form { padding: 4px 0; }
.auto-backup-form :deep(.el-form-item) { margin-bottom: 16px; }
.auto-backup-chips { flex-wrap: wrap; }
/* 全选/全不选与提示换行置于分类选项下方,左对齐(el-form-item__content 为
 * flex 行,flex-basis:100% 强制换行;2026-09-19 用户样式裁定) */
.auto-backup-list-section { margin-top: 16px; }
/* 页脚三段：辅助动作（立即备份）靠左，取消/保存靠右（§26-3） */
.auto-backup-footer { display: flex; align-items: center; justify-content: flex-end; gap: 8px; }
.auto-backup-footer__secondary { display: flex; gap: 8px; margin-right: auto; }
.auto-backup-footer__secondary .el-button + .el-button { margin-left: 0; }
.auto-backup-footer > .el-button:first-child { margin-right: auto; }
.auto-backup-footer .el-button + .el-button { margin-left: 0; }
.auto-backup-chips-actions { flex-basis: 100%; display: flex; align-items: center; gap: 8px; margin-top: 8px; }
.auto-backup-chips-actions .el-button + .el-button { margin-left: 0; }
/* 内容列只显范围标签，单行不换行（明细在 hover tooltip，2026-09-21 用户裁定） */
.auto-backup-scope-text { white-space: nowrap; }
.auto-backup-scope-text.is-warning { color: var(--el-color-warning); }
.auto-backup-list { min-height: 80px; }
/* 截断提示与列表的间距（el-alert 默认无底部外边距） */
.auto-backup-truncated { margin-bottom: 8px; }

/* 自管标签行族已退役（2026-10-11 用户裁定：对齐统一走原生 el-form-item，
 * Firefox label-for 控制台告警为 EP 上游已知形态、非用户可见）——
 * .form-radio-row / -label / -content 死 CSS 一并删除。 */

/* HTTPS 证书配置弹框：文件选择=按钮+文件名展示；证书信息使用共享详情面板。 */
.tls-file-field { display: flex; align-items: center; gap: 12px; width: 100%; }
.tls-file-name { font-size: 12px; color: var(--text-regular); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tls-file-name.is-empty { color: var(--text-muted); }
.tls-cert-info { display: flex; flex-direction: column; gap: 2px; width: 100%; font-size: 12px; line-height: 1.8; }
.tls-cert-info-row { display: flex; gap: 8px; }
.tls-cert-info-label { flex: 0 0 60px; color: var(--text-secondary); }
.tls-cert-info-row .is-expired { color: var(--el-color-danger); font-weight: 600; }

/* 检查更新：弹框发布说明（插值渲染，与 info-note-bar 的虚线 hairline 同族）。 */
.release-version-row { display: flex; align-items: center; gap: 8px; }
.release-version { font-size: 20px; font-weight: 600; color: var(--el-text-color-primary); }
.release-theme { margin: 6px 0 0; font-size: 12.5px; color: var(--el-text-color-secondary); line-height: 1.6; }
.release-notes { margin: 12px 0 0; padding: 0; list-style: none; max-height: 300px; overflow-y: auto; }
.release-notes li { padding: 8px 0; font-size: 12.5px; color: var(--el-text-color-regular); line-height: 1.65; border-bottom: 1px dashed var(--el-border-color-lighter, var(--border)); }
.release-notes li:last-child { border-bottom: none; }
.release-footer { display: flex; align-items: center; justify-content: space-between; }
</style>
