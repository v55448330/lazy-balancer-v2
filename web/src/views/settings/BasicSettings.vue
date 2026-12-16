<template>
  <div class="page-stack">
    <SectionCard :title="t('app.settings.basic.title')">
      <template #icon><el-icon><Setting /></el-icon></template>
        <!-- 页级设置卡内容栅格（§27.29.6）：字段与说明同一行；区域之间用独立分隔线，
             不在配置项与其说明之间画线。 -->
        <el-form label-position="left" label-width="auto" :model="settings" class="settings-form page-form settings-grid settings-grid--notes" :disabled="formFrozen">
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
          <div class="settings-region-divider" role="separator" />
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
          <div class="settings-region-divider" role="separator" />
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
          <div class="settings-region-divider" role="separator" />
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
          <el-form-item :label="t('app.settings.basic.security.mfaLabel')">
            <el-switch v-model="settings.mfa_write_guard" :disabled="formFrozen" />
            <FormNote :text="t('app.settings.basic.security.mfaHint')" />
            <AccessibleLink type="info" underline="never" size="small" class="tip-link" style="margin-left: 6px" @click="mfaScopeVisible = true">{{ t('app.settings.basic.security.mfaScopeLink') }}</AccessibleLink>
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.security.lockout')">
            <el-switch v-model="settings.mfa_lockout_enabled" :disabled="formFrozen" />
            <FormNote :text="t('app.settings.basic.security.lockoutHint')" />
          </el-form-item>
          <!-- 众包情报上报（自愿）：开关在基础设置 › 安全防护（§27.45 DS-P-10 一个概念一个入口）；
               开启必须先过同意弹框（DS-DG-12），关闭可选请求删除已上报记录。授权数据来自
               GET /license（crowd_telemetry 含 consent），文本版本与区域来自 GET /license/crowd-consent。 -->
          <el-form-item :label="t('app.settings.basic.security.crowdLabel')">
            <el-switch
              v-model="crowdOptIn"
              :disabled="formFrozen || !crowdState.eligible"
              :loading="crowdSaving"
              @change="onCrowdToggle"
            />
            <AccessibleLink
              v-if="crowdConsentRecord"
              type="info"
              underline="never"
              size="small"
              class="tip-link"
              style="margin-left: 6px"
              @click="openCrowdConsentDialog(true)"
            >{{ t('app.settings.basic.security.crowdViewConsent') }}</AccessibleLink>
            <FormNote :text="crowdHint" />
            <!-- 同意状态行：已于 {time} 同意《众包情报参与授权》{version} -->
            <FormNote v-if="crowdConsentRecord" block scope="field">
              <p>{{ t('app.settings.basic.security.crowdConsentedAt', { time: formatDate(crowdConsentRecord.consented_at), version: crowdConsentRecord.version }) }}</p>
            </FormNote>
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
          <el-form-item :label="t('app.settings.basic.appLog.label')" for="app-log-view-static">
            <input type="text" id="app-log-view-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <el-button size="small" :icon="View" @click="openAppLogDialog">{{ t('app.settings.basic.appLog.viewBtn') }}</el-button>
            <FormNote :text="t('app.settings.basic.appLog.viewHint')" />
          </el-form-item>
          <el-form-item class="settings-save-row">
            <el-button size="default" type="primary" :loading="saving" :disabled="isReadOnly || !props.configLoaded" @click="handleSave">
              <el-icon><Check /></el-icon>
              <span class="btn-text">{{ t('app.settings.basic.actions.save') }}</span>
            </el-button>
          </el-form-item>
        </el-form>
    </SectionCard>

    <SectionCard class="info-card" :title="t('app.settings.basic.system.title')">
      <template #icon><el-icon><InfoFilled /></el-icon></template>
      <el-alert v-if="licenseLoadFailed" type="error" :closable="false" show-icon class="error-banner" :title="t('app.settings.license.loadFailed')">
        <el-button size="default" link type="danger" @click="loadLicenseSnapshot">{{ t('app.settings.license.reload') }}</el-button>
      </el-alert>
      <el-alert v-if="status.update_service_expired === true" type="warning" :closable="false" show-icon class="mb12" :title="t('app.settings.license.updateServiceExpiredNotice')" />
      <div class="info-list">
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.basic.system.version') }}</span>
          <div class="info-value"><StatusTag tone="info">{{ appVersion }}</StatusTag></div>
          <div class="info-actions">
            <AccessibleLink v-if="updateAvailable" type="warning" size="small" @click="openUpdateDialog">{{ t('app.settings.basic.update.badgeHint', { title: t('app.settings.basic.update.title'), version: updateBadgeVersion }) }}</AccessibleLink>
          </div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.basic.system.runMode') }}</span>
          <div class="info-value">
            <StatusTag :tone="nodeModeTone(authStore.nodeMode)">
              {{ authStore.nodeMode === 'master' ? t('app.settings.basic.system.master') : authStore.nodeMode === 'slave' ? t('app.settings.basic.system.slave') : t('app.settings.basic.system.loading') }}
            </StatusTag>
          </div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.license.edition') }}</span>
          <div class="info-value license-state-value">
            <StatusTag :tone="licenseEditionTone(licenseEditionForTone, status.active)">{{ licenseEditionLabel }}</StatusTag>
            <span class="info-secondary">{{ stateNote }}</span>
          </div>
          <div v-if="isProLicense" class="info-actions">
            <el-button size="small" plain type="danger" :loading="deactivating" :disabled="licenseBusy" @click="deactivate">{{ t('app.settings.license.deactivateBtn') }}</el-button>
          </div>
        </div>
        <div v-if="isProLicense && status.customer" class="info-item">
          <span class="info-label">{{ t('app.settings.license.customer') }}</span>
          <div class="info-value">{{ status.customer }}</div>
        </div>
        <div v-if="isProLicense && status.license_key" class="info-item">
          <span class="info-label">{{ t('app.settings.license.licenseKey') }}</span>
          <div class="info-value license-code">{{ status.license_key }}</div>
        </div>
        <div v-if="isProLicense" class="info-item">
          <span class="info-label">{{ t('app.settings.license.termType') }}</span>
          <div class="info-value"><StatusTag tone="info">{{ termLabel }}</StatusTag></div>
        </div>
        <div v-if="isProLicense" class="info-item">
          <span class="info-label">{{ t('app.settings.license.expiresAt') }}</span>
          <div class="info-value">{{ expiryLabel }}</div>
        </div>
        <div v-if="isProLicense && status.update_service_until" class="info-item">
          <span class="info-label">{{ t('app.settings.license.updateServiceUntil') }}</span>
          <div class="info-value">{{ formatDate(status.update_service_until) }}</div>
        </div>
        <div class="info-item info-item--features">
          <span class="info-label">{{ t('app.settings.license.features') }}</span>
          <div class="license-features">
            <div v-for="feature in featureCatalog" :key="feature.key" class="license-feature">
              <span>{{ featureLabel(feature.key) }}</span>
              <StatusTag :tone="boolTone(feature.enabled)">{{ !licenseSnapshotConfirmed ? t('app.settings.license.featureUnknown') : feature.enabled ? t('app.settings.license.featureEnabled') : t('app.settings.license.featureDisabled') }}</StatusTag>
            </div>
          </div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.license.cloudOptInLabel') }}</span>
          <div class="info-value">
            <el-switch :model-value="cloudOptIn" :loading="cloudOptInSaving" :disabled="!isProLicense || cloudOptInSaving" :aria-label="t('app.settings.license.cloudOptInLabel')" @change="setCloudOptIn" />
          </div>
          <div class="info-actions">
            <el-button v-if="isProLicense" size="small" :loading="syncing" :disabled="licenseBusy" @click="sync">{{ t('app.settings.license.connTestBtn') }}</el-button>
          </div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.license.connLabel') }}</span>
          <div class="info-value"><StatusTag :tone="cloudConnectionTone(cloudConnection.state)">{{ cloudConnectionLabel }}</StatusTag></div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.license.lastHeartbeat') }}</span>
          <div class="info-value">{{ cloudConnection.last_heartbeat_at ? formatDate(cloudConnection.last_heartbeat_at) : '—' }}</div>
        </div>
        <div class="info-item info-item--activation">
          <span class="info-label">{{ t('app.settings.license.activateKeyLabel') }}</span>
          <div class="info-value">
            <el-input v-model="licenseKey" style="width: var(--form-control-w-long)" :placeholder="t('app.settings.license.activateKeyPlaceholder')" :disabled="licenseBusy || !status.activation_supported" clearable @keyup.enter="activate" />
          </div>
          <div class="info-actions">
            <el-button size="small" :loading="licenseImporting" :disabled="licenseBusy || !status.activation_supported" @click="offlineInput?.click()">{{ t('app.settings.license.offlineBtn') }}</el-button>
            <el-button size="small" type="primary" :loading="activating" :disabled="licenseBusy || !status.activation_supported || !licenseKey.trim()" @click="activate">{{ t('app.settings.license.activateBtn') }}</el-button>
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
            <el-button size="small" :icon="UploadFilled" :disabled="backupDisabled || !licenseSnapshotConfirmed" @click="openCloudBackupDialog">{{ t('app.settings.cloudBackup.card') }}</el-button>
          </div>
        </div>
        <div class="info-item">
          <span class="info-label">{{ t('app.settings.basic.system.restart') }}</span>
          <div class="info-actions"><el-button size="small" type="danger" plain :disabled="isReadOnly" :loading="restarting" @click="handleRestart">{{ t('app.settings.basic.system.restartBtn') }}</el-button></div>
        </div>
        <el-text type="info" size="small" class="backup-tip">{{ t('app.settings.basic.system.backupNote') }}</el-text>
      </div>
      <FormNote v-if="licenseSnapshotConfirmed && !status.activation_supported" block><p>{{ t('app.settings.license.activationUnsupported') }}</p></FormNote>
      <FormNote block><p>{{ t('app.settings.license.offlineHint') }}</p></FormNote>
      <input ref="offlineInput" type="file" accept=".lboffline,.json,application/json" class="license-file-input" @change="onOfflineFile" />
    </SectionCard>

    <el-dialog v-model="cloudBackupVisible" class="dlg-form" width="min(960px, 94vw)" destroy-on-close @opened="onCloudBackupOpened" @close="onCloudBackupClose">
      <template #header>
        <DialogHeader :icon="UploadFilled" :title="t('app.settings.cloudBackup.card')" :subtitle="t('app.settings.cloudBackup.dialogSubtitle')" />
      </template>
      <FormNote v-if="!isProLicense" block><p>{{ t('app.settings.cloudBackup.proHint') }}</p></FormNote>
      <template v-else>
      <el-alert v-if="cloudBackupLoadFailed" type="error" :closable="false" show-icon class="error-banner" :title="t('app.settings.cloudBackup.loadFailed')">
        <el-button size="default" link type="danger" @click="fetchCloudBackupStatus">{{ t('app.settings.basic.actions.retry') }}</el-button>
      </el-alert>
      <el-form label-position="left" label-width="auto" class="cloud-backup-form" @submit.prevent>
        <DialogSectionHeader :title="t('app.settings.cloudBackup.scheduleHeading')" />
        <el-form-item :label="t('app.settings.cloudBackup.enableLabel')">
          <el-switch v-model="cloudBackupForm.enabled" :disabled="cloudBusy || !cloudBackupLoaded" />
          <FormNote :text="t('app.settings.cloudBackup.enableHint')" />
        </el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.intervalLabel')">
          <el-select v-model="cloudBackupForm.interval_hours" :disabled="cloudBusy || !cloudBackupLoaded" style="width: var(--form-control-w-short)">
            <el-option v-for="hours in CLOUD_BACKUP_INTERVALS" :key="hours" :value="hours" :label="hours >= 24 && hours % 24 === 0 ? t('app.settings.cloudBackup.intervalDays', { n: hours / 24 }) : t('app.settings.cloudBackup.intervalHours', { n: hours })" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.keepLabel')">
          <el-select v-model="cloudBackupForm.keep" :disabled="cloudBusy || !cloudBackupLoaded" style="width: var(--form-control-w-short)">
            <el-option v-for="keep in CLOUD_BACKUP_KEEP" :key="keep" :value="keep" :label="t('app.settings.cloudBackup.keepCount', { n: keep })" />
          </el-select>
        </el-form-item>
        <DialogSectionHeader :title="t('app.settings.cloudBackup.statusHeading')" />
        <el-form-item :label="t('app.settings.cloudBackup.lastRunLabel')"><span>{{ cloudBackupLastRunLabel }}</span></el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.lastResultLabel')"><StatusTag :tone="backupResultTone(cloudBackupStatus?.last_result)">{{ cloudBackupLastResultLabel }}</StatusTag></el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.nextRunLabel')"><span>{{ cloudBackupNextRunLabel }}</span></el-form-item>
        <el-form-item v-if="cloudBackupUsageLabel" :label="t('app.settings.cloudBackup.usageLabel')"><span>{{ cloudBackupUsageLabel }}</span></el-form-item>
        <template v-if="recoveryKeyValue">
          <DialogSectionHeader :title="t('app.settings.cloudBackup.recoveryKeyTitle')" />
          <FormNote block tone="warning"><p>{{ t('app.settings.cloudBackup.recoveryKeyHint') }}</p></FormNote>
          <div class="recovery-key-panel">
            <span class="license-code">{{ recoveryKeyValue }}</span>
            <el-button size="small" type="primary" plain @click="copyRecoveryKey">{{ t('app.settings.cloudBackup.copyBtn') }}</el-button>
          </div>
        </template>
        <DialogSectionHeader :title="t('app.settings.cloudBackup.historyHeading')" />
        <div class="dialog-panel dialog-panel--flush cloud-restore-list">
          <el-table class="ds-table" v-loading="!cloudBackupLoaded || cloudRestoreListLoading" :data="cloudBackups" size="small" :max-height="360">
            <el-table-column class-name="is-time" :label="t('app.settings.cloudBackup.colTime')" width="176"><template #default="{ row }">{{ formatDate(row.created_at) }}</template></el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colNode')" min-width="140" show-overflow-tooltip><template #default="{ row }">{{ row.node_name || row.node_id || '—' }}</template></el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colVersion')" width="110"><template #default="{ row }">{{ row.lb_version || '—' }}</template></el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colSize')" width="100"><template #default="{ row }">{{ formatBackupSize(row.size_bytes) }}</template></el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.restoreAction')" width="90">
              <template #default="{ row }"><div class="row-actions"><el-button link type="primary" size="small" :disabled="cloudBusy" @click="previewCloudRestore(row as CloudBackupItem)">{{ t('app.settings.cloudBackup.restoreAction') }}</el-button></div></template>
            </el-table-column>
            <template #empty><EmptyState :description="cloudBackupEmptyText" :image-size="70" /></template>
          </el-table>
        </div>
        <template v-if="cloudRestorePreview">
          <DialogSectionHeader :title="t('app.settings.cloudBackup.restorePreviewHeading')" />
          <FormNote v-if="!cloudRestorePreview.valid" block tone="warning"><p>{{ cloudRestorePreviewErrorText }}</p></FormNote>
          <template v-else>
            <StatusTag :tone="importVersionTone(cloudRestorePreview.type)">{{ cloudRestorePreview.type === 'v1' ? t('app.settings.basic.import.v1Compat') : t('app.settings.basic.import.v2Full') }}</StatusTag>
            <div class="import-summary"><span v-for="(count, key) in cloudRestorePreview.summary" :key="key" class="import-summary-chip" :class="{ 'is-zero': !count }">{{ importSummaryLabel(String(key)) }}·{{ count }}</span></div>
            <ul v-if="cloudRestorePreview.warnings?.length" class="import-warnings"><li v-for="warning in cloudRestorePreview.warnings" :key="warning">{{ warning }}</li></ul>
          </template>
        </template>
        <el-form-item v-if="cloudRestoreBackupId" :label="t('app.settings.cloudBackup.restoreKeyLabel')" class="cloud-restore-key">
          <el-input v-model="cloudRestoreKey" type="password" show-password style="width: var(--form-control-w-long)" :placeholder="t('app.settings.cloudBackup.restoreKeyPlaceholder')" :disabled="cloudBusy" />
        </el-form-item>
        <div v-if="cloudRestorePreview?.valid" class="cloud-restore-actions">
          <el-button size="default" type="primary" :loading="cloudRestoring" :disabled="!cloudRestoreReady || cloudBusy" @click="confirmCloudRestore">{{ t('app.settings.cloudBackup.restoreStartBtn') }}</el-button>
        </div>
      </el-form>
      </template>
      <template #footer>
        <div class="cloud-backup-footer">
          <div v-if="isProLicense" class="cloud-backup-footer__secondary">
            <el-button size="default" plain :loading="cloudBackupRunning" :disabled="cloudBusy || !cloudBackupLoaded" @click="runCloudBackupNow">{{ t('app.settings.cloudBackup.runBtn') }}</el-button>
            <el-button size="default" :loading="cloudRecoveryLoading" :disabled="cloudBusy || !cloudBackupLoaded" @click="showRecoveryKey">{{ t('app.settings.cloudBackup.recoveryKeyBtn') }}</el-button>
          </div>
          <el-button size="default" @click="cloudBackupVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
          <el-button v-if="isProLicense" size="default" type="primary" :loading="cloudBackupSaving" :disabled="cloudBusy || !cloudBackupLoaded" @click="saveCloudBackupSettings">{{ t('app.settings.cloudBackup.saveBtn') }}</el-button>
        </div>
      </template>
    </el-dialog>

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

    <el-dialog v-model="importDialogVisible" width="min(640px, 94vw)" :close-on-click-modal="false" class="backup-dialog dlg-form" @close="onImportDialogClosed">
      <template #header>
        <DialogHeader :icon="Upload" :title="t('app.settings.basic.import.title')" :subtitle="t('app.settings.basic.import.subtitle')" />
      </template>
      <div class="import-picker">
        <el-button size="default" v-if="importBackupId === null" :icon="Upload" @click="chooseImportFile">{{ t('app.settings.basic.import.chooseFile') }}</el-button>
        <template v-if="importFileName">
          <span class="import-filename">{{ importFileName }}</span>
          <StatusTag v-if="importBackupId !== null" tone="info">{{ t('app.settings.basic.import.serverBackup') }}</StatusTag>
        </template>
        <FormNote v-else :text="t('app.settings.basic.import.formatsHint')" />
      </div>
      <input ref="importInput" type="file" accept="application/json,.json,.bak,.lbbak,application/gzip" class="import-input" @change="handleImportFile" />

      <div v-if="importValidating" v-loading="true" class="import-validating">{{ t('app.settings.basic.import.validating') }}</div>

      <template v-if="importValidation && !importValidating">
        <div v-if="!importValidation.valid && (importValidation.error_node || importValidation.error)" class="info-note-bar import-alert"><span class="info-note-desc">{{ importValidationErrorText(importValidation) }}</span></div>
        <!-- 预览无效且带有具体原因就显示原因，与已选分类数、数据源无关：服务器备份的
             可导入分类要等预览成功才知道；本地文件超过大小上限被拒时分类同样为空。
             预览无效时分类 chip 保持可见可用——取消勾选坏行分类后 revalidateImport
             自动重校验恢复 valid 即解锁确认；0 分类时保留校验对象与 chip，仅隐藏
             预览并禁用确认，用户可直接重新勾选，并由「未选择导入分类」替代上一轮
             预览留下的旧错误（toggleImportSection 清掉）。 -->
        <div class="import-result">
          <div class="import-sections">
            <div class="import-sections-label">{{ t('app.settings.basic.import.sectionsLabel') }}</div>
            <div class="section-chips">
              <button
                v-for="sec in BACKUP_SECTIONS" :key="sec.key"
                type="button" class="section-chip"
                :aria-pressed="importSections.includes(sec.key)"
                :class="{ 'is-active': importSections.includes(sec.key), 'is-disabled': !importSelectableSections.includes(sec.key) }"
                @click="toggleImportSection(sec.key)"
              >{{ sec.label }}</button>
            </div>
            <el-text v-if="importValidation.type === 'v1'" type="info" size="small" class="import-v1-hint">{{ t('app.settings.basic.import.v1OnlyHint') }}</el-text>
            <el-text v-else-if="!importValidation.valid && importPreviewSelected" type="warning" size="small" class="import-v1-hint">{{ t('app.settings.basic.import.revalidateHint') }}</el-text>
          </div>
          <!-- 0 选择时摘要/冲突/覆盖范围必须一并隐藏（否则与「本次不会
               覆盖任何数据」并存，展示的是上次选择的陈旧预览）。 -->
          <template v-if="importValidation.valid && importPreviewSelected">
            <StatusTag :tone="importVersionTone(importValidation.type)">
              {{ importValidation.type === 'v1' ? t('app.settings.basic.import.v1Compat') : t('app.settings.basic.import.v2Full') }}
            </StatusTag>
            <div class="import-summary">
              <span v-for="(count, key) in importValidation.summary" :key="key" class="import-summary-chip" :class="{ 'is-zero': !count }">
                {{ importSummaryLabel(key) }}·{{ count }}
              </span>
            </div>
            <!-- 勾选「安全防护」但备份无规则库文件时预览提示(后端兜底
                 跳过规则库版本记录表并在导入结果 warnings 中说明)
                 has_waf_files 已纳入威胁库名单条目，
                 本提示仅剩「CRS/IP2Region/威胁名单条目全无」形态——文案按真实能力
                 点明缺失的是规则库版本文件，避免与「导入将落盘名单文件」矛盾 -->
            <el-text
              v-if="importValidation.has_waf_files === false && importSections.includes('security')"
              type="warning" size="small" class="import-waf-hint"
            >{{ t('app.settings.basic.import.noRuleLibNote') }}</el-text>
            <ul v-if="importValidation.warnings?.length" class="import-warnings">
              <li v-for="warning in importValidation.warnings" :key="warning">{{ warning }}</li>
            </ul>
            <ul v-if="importValidation.disabled_conflicts.length" class="import-warnings import-conflicts">
              <li v-for="conflict in importValidation.disabled_conflicts" :key="conflict.caddy_id || conflict.name">
                {{ formatImportConflict(conflict) }}
              </li>
            </ul>
            <!-- 空分类选择不再拼出「将仅覆盖所选分类：，」残句
                 （0 选择的文案已由下方 v-else 分支承担，本块恒有 ≥1 分类） -->
            <div v-if="importValidation.type !== 'v1'" class="info-note-bar import-alert"><span class="info-note-desc">{{ importSections.length === BACKUP_SECTIONS.length ? t('app.settings.basic.import.coverAll') : t('app.settings.basic.import.coverSelected', { list: listJoin(importSections.map((k) => BACKUP_SECTIONS.find((s) => s.key === k)?.label || k)) }) }}</span></div>
            <FormNote v-else block><p>{{ t('app.settings.basic.import.v1Scope') }}</p></FormNote>
          </template>
          <div v-else-if="!importPreviewSelected" class="info-note-bar import-alert"><span class="info-note-desc">{{ t('app.settings.basic.import.noneSelected') }}</span></div>
        </div>
      </template>

      <template #footer>
        <el-button size="default" @click="importDialogVisible = false">{{ t('app.settings.basic.actions.cancel') }}</el-button>
        <!-- 未选分类、无有效校验、只读或非主节点一律置灰（函数级守卫见 confirmImport）-->
        <el-button size="default" type="primary" :disabled="!importValidation?.valid || !importPreviewSelected || backupDisabled" :loading="importing" @click="confirmImport">{{ t('app.settings.basic.import.confirmBtn') }}</el-button>
      </template>
    </el-dialog>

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
      <!-- 英文标签最长 14 字符 → 默认 112 档（§26-6） -->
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
      <template #footer>
        <!-- §26-3：辅助动作（立即备份）放左侧，右侧「取消 + 主操作」 -->
        <div class="auto-backup-footer">
          <el-button size="default" plain :loading="autoBackupRunning" :disabled="!autoBackupCanRunNow" :title="t('app.settings.basic.autoBackup.runNowTip')" @click="runAutoBackupNow">
            {{ t('app.settings.basic.autoBackup.runNow') }}
          </el-button>
          <el-button size="default" @click="autoBackupVisible = false">{{ t('app.settings.basic.actions.cancel') }}</el-button>
          <el-button size="default" type="primary" :loading="autoBackupSaving" :disabled="!autoBackupSectionsValid || !autoBackupLoaded || autoBackupLoading" @click="saveAutoBackupSettings">
            {{ t('app.settings.basic.autoBackup.saveSettings') }}
          </el-button>
        </div>
      </template>
    </el-dialog>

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

  <RestoreResultDialog
    :visible="restoreResult.visible"
    :kind="restoreResult.kind"
    :restored="restoreResult.restored"
    :notices="restoreResult.notices"
    :rule-warnings="restoreResult.ruleWarnings"
    :conflicts-summary="restoreResult.conflictsSummary"
    :conflicts="restoreResult.conflicts"
    :reauth="restoreResult.reauth"
    @close="onRestoreResultClose"
  />
</template>

<script setup lang="ts">
import EmptyState from '@/components/common/EmptyState.vue'
import LogToolbarActions from '@/components/common/LogToolbarActions.vue'
import { computed, h, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import FormNote from '@/components/common/FormNote.vue'
import { ElMessageBox } from 'element-plus'
import { request, mfaAwareSuccess, suspendSessionExpiredHandling, ApiRequestError } from '@/utils/api'
import { formatBytes } from '@/utils/formatBytes'
import { isConfigUnchanged } from '@/utils/saveResult'
import { isConnectionInterruption } from '@/utils/connectionInterruption'
import LogStorageBar from '@/components/LogStorageBar.vue'
import { useLogTailPolling } from '@/composables/useLogTailPolling'
import { useSettingsDraft, useSettingsFormTracker, type AdminTlsCertInfo } from '@/composables/useSettingsDraft'
import { confirmLeavingSettingsPage } from '@/composables/useSettingsLeaveGuard'
import { restartServiceWithFeedback } from '@/utils/restart'
import { adminTlsConfirmDisabled, adminTlsPendingChange, adminTlsReusesSavedCert, adminTlsSendsStagedCert } from '@/utils/adminTlsGate'
import { formatDate, formatDateShort } from '@/utils/date'
import { normalizeTrafficSampleN } from '@/utils/threatFlowRules'
import { shouldToastQuietPollError } from '@/utils/pollErrorToast'
import { displaySecurityEventsRetentionDays, displaySecurityEventsRowCap, displayThreatScreenMode, securityEventsWritePayload, threatScreenWritePayload } from '@/utils/configValues'
import { CHINA_SITE_CHOICES, COUNTRY_SITE_CHOICES, coordsForSiteLocation, nearestSiteLocation } from '@/utils/siteLocation'
import { useSiteChoiceLabel } from '@/composables/useSiteChoiceLabel'
import RestoreResultDialog from '@/components/settings/RestoreResultDialog.vue'
import { BACKUP_SECTIONS, backupSectionsInSummary, importConfirmMessage, normalizeBackupSectionKeys } from '@/utils/backupSections'
import { createImportPreviewSession, importPreviewFingerprint, invalidateImportPreviews, type ImportPreviewSession } from '@/utils/importPreview'
import { createLatestReadSession } from '@/utils/viewAsyncState'
import { importFailureLines, importFailureReport } from '@/utils/importFailure'
import { importSummaryLabel } from '@/utils/importSummaryLabels'
import { copyText } from '@/utils/copy'
import CrowdConsentDialog from '@/components/settings/CrowdConsentDialog.vue'
import ProOnboardingDialog from '@/components/settings/ProOnboardingDialog.vue'
import type { CloudBackupItem, CloudBackupSettingsResponse, CloudConnectionState, CloudConnectionStatus, CrowdConsentInfo, CloudRestorePreview, LicenseFeature, LicenseFeatureCatalogEntry, LicenseOverview } from '@/types/license'
import { normalizeCloudBackupStatus } from '@/utils/cloudBackupStatus'
import { MFA_SCOPE_GROUPS } from '@/utils/mfaScopeGroups'
import { renderMessageNode, type ApiMessageLocale, type MessageNode } from '@/utils/apiMessage'
import { saveBlob } from '@/utils/download'
import { Setting, InfoFilled, Check, View, Upload, Download, Timer, Lock, Document, RefreshRight, UploadFilled } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import { useUpdateCheck } from '@/composables/useUpdateCheck'
import type { APIResponse, SystemInfo } from '@/types'
import StatusTag from '@/components/common/StatusTag.vue'
import { backupResultTone, boolTone, cloudConnectionTone, importVersionTone, licenseEditionTone, nodeModeTone, successOrDangerTone } from '@/utils/statusTone'
import { toast } from '@/utils/feedback'
import { safeLocalStorageGet, safeLocalStorageSet } from '@/utils/safeWebStorage'

const { t, tm, locale } = useI18n()
// 列表拼接分隔符随语言(en 逗号/zh 顿号)
const listJoin = (arr: string[]): string => arr.join(locale.value === 'en' ? ', ' : '、')
// 分号分隔符随语言(en 「; 」/zh 「；」)——冲突对手列表拼接用。
const semiJoin = (arr: string[]): string => arr.join(locale.value === 'en' ? '; ' : '；')
// 括注随语言(en 半角括号带前空格/zh 全角括号)——冲突行与备份明细的
// 「主文（补充）」拼接用，en 界面不再渲染 zh 全角标点。
const parenNote = (main: string, note: string): string =>
  locale.value === 'en' ? `${main} (${note})` : `${main}（${note}）`

const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)
const backupDisabled = computed(() => isReadOnly.value || authStore.nodeMode !== 'master')
const exporting = ref(false)
const importing = ref(false)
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
const toggleImportSection = (key: string): void => {
  const validation = importValidation.value
  // 预览无效时分类开关保持可用——剔除坏行分类后重校验
  // 即恢复可导入，「未选分类坏行不误拒」契约方才 UI 可达
  if (!validation) return
  // 不可选分类（V1 的非规则分类、服务器备份未包含的分类）与 chip 的禁用态同门
  if (!importSelectableSections.value.includes(key)) return
  importSections.value = importSections.value.includes(key)
    ? importSections.value.filter((k) => k !== key)
    : [...importSections.value, key]
  // 取消到 0 个分类：上一轮预览的错误原因随之作废（含结构化节点 error_node 与
  // 中文母本 error 两个字段），改由「未选择导入分类」提示接管。没有预览会话的
  // 失败态（如文件超过大小上限被拒）不经此路径，原因继续显示。
  if (importSections.value.length === 0 && importPreviewSession) {
    importValidation.value = { ...validation, error: '', error_node: undefined }
  }
  void revalidateImport()
}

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

// —— 云备份（专业版）：设置/状态/立即备份/恢复密钥/从云端恢复 ——
// 数据源与写入走独立端点（GET/PUT /settings/cloud-backup 等），不参与本卡 /config
// 保存载荷与未保存守卫（cloudBackup 表单自管，随改随存）。
const CLOUD_BACKUP_INTERVALS = [6, 12, 24, 48, 168] as const
const CLOUD_BACKUP_KEEP = [7, 14, 30] as const

const emptyLicenseOverview = (): LicenseOverview => ({
  status: {
    edition: 'community', active: false, in_grace: false, activation_supported: false,
    features: [], feature_catalog: [], fingerprint: '',
  },
  crowd_telemetry: { opt_in: false, licensed: false, eligible: false, last_report_at: '', last_accepted: 0, last_skipped: 0 },
  ip_feed: { version: '', generated_at: '', sha256: '', tier1_count: 0, tier2_count: 0, synced_at: '' },
  rule_packs: [],
  manifest_key_configured: false,
  cloud_url: '',
  cloud_opt_in: false,
  cloud_connection: { state: 'disabled', connected: false, last_heartbeat_at: '', last_error_key: '' },
})

const licenseOverview = ref<LicenseOverview>(emptyLicenseOverview())
const status = computed(() => licenseOverview.value.status)
const isProLicense = computed(() => status.value.edition === 'pro' && status.value.active === true)
const licenseLoadFailed = ref(false)
const licenseSnapshotConfirmed = ref(false)
let licenseSnapshotGeneration = 0

const loadLicenseSnapshot = async (): Promise<boolean> => {
  const generation = ++licenseSnapshotGeneration
  const wasPro = isProLicense.value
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
    crowdOptIn.value = crowdState.value.opt_in
    licenseSnapshotConfirmed.value = true
    pro = isProLicense.value
    if (pro && !wasPro && safeLocalStorageGet(PRO_ONBOARDING_STORAGE_KEY) !== 'seen') openProOnboarding()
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
const offlineInput = ref<HTMLInputElement | null>(null)

const activate = async (): Promise<void> => {
  const key = licenseKey.value.trim()
  if (!key || licenseBusy.value || !status.value.activation_supported) return
  activating.value = true
  try {
    await request.post('/license/activate', { license_key: key })
    mfaAwareSuccess(t('app.settings.license.activated'))
    licenseKey.value = ''
    await loadLicenseSnapshot()
    openProOnboarding()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    activating.value = false
  }
}

const onOfflineFile = async (event: Event): Promise<void> => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || licenseBusy.value || !status.value.activation_supported) return
  licenseImporting.value = true
  try {
    const body = await file.text()
    await request.post('/license/offline', body, { headers: { 'Content-Type': 'application/json' } })
    mfaAwareSuccess(t('app.settings.license.offlineImported'))
    await loadLicenseSnapshot()
    openProOnboarding()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    licenseImporting.value = false
  }
}

const sync = async (): Promise<void> => {
  if (licenseBusy.value || !isProLicense.value) return
  syncing.value = true
  try {
    await request.post('/license/sync')
    mfaAwareSuccess(t('app.settings.license.connTestDone'))
    await loadLicenseSnapshot()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    syncing.value = false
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

const cloudOptIn = computed(() => licenseOverview.value.cloud_opt_in === true)
const setCloudOptIn = async (value: string | number | boolean): Promise<void> => {
  const enabled = value === true
  if (!isProLicense.value || cloudOptInSaving.value || licenseBusy.value) return
  cloudOptInSaving.value = true
  try {
    await request.put('/license/cloud-opt-in', { enabled })
    await loadLicenseSnapshot()
    mfaAwareSuccess(t('app.settings.license.cloudOptInSaved'))
  } catch {
    /* 拦截器已按键提示；model-value 保持服务端状态 */
  } finally {
    cloudOptInSaving.value = false
  }
}

const PRO_ONBOARDING_STORAGE_KEY = 'lb_pro_onboarding_v1'
const proOnboardingVisible = ref(false)
const proOnboardingSaving = ref(false)
const openProOnboarding = (): void => {
  if (isProLicense.value) proOnboardingVisible.value = true
}

const confirmProOnboarding = async (choices: { cloud: boolean; crowd: boolean }): Promise<void> => {
  if (proOnboardingSaving.value) return
  proOnboardingSaving.value = true
  try {
    const cloudChanged = choices.cloud && !licenseOverview.value?.cloud_opt_in
    if (cloudChanged) await request.put('/license/cloud-opt-in', { enabled: true })
    safeLocalStorageSet(PRO_ONBOARDING_STORAGE_KEY, 'seen')
    proOnboardingVisible.value = false
    await loadLicenseSnapshot()
    if (cloudChanged) mfaAwareSuccess(t('app.settings.proOnboarding.saved'))
    if (choices.crowd && !crowdState.value.opt_in) openCrowdConsentDialog(false)
  } catch {
    /* 写失败时保留弹框与当前选择，用户可重试或暂不设置 */
  } finally {
    proOnboardingSaving.value = false
  }
}

const dismissProOnboarding = (): void => {
  safeLocalStorageSet(PRO_ONBOARDING_STORAGE_KEY, 'seen')
  proOnboardingVisible.value = false
}

const licenseEditionLabel = computed(() => !licenseSnapshotConfirmed.value ? t('app.settings.license.editionUnknown') : isProLicense.value ? t('app.settings.license.editionPro') : t('app.settings.license.editionCommunity'))
const stateNote = computed(() => {
  if (!licenseSnapshotConfirmed.value) return t('app.settings.license.stateUnknown')
  if (!isProLicense.value) return t('app.settings.license.stateInactive')
  return status.value.in_grace ? t('app.settings.license.stateGrace') : t('app.settings.license.stateActive')
})
const termLabel = computed(() => (status.value.term_type === 'perpetual' ? t('app.settings.license.termPerpetual') : t('app.settings.license.termAnnual')))
const expiryLabel = computed(() => (status.value.expires_at ? formatDate(status.value.expires_at) : t('app.settings.license.noExpiry')))

const PRO_FEATURE_SCOPES: Record<LicenseFeature, 'node' | 'cloud'> = {
  unlimited_nodes: 'node', oidc: 'node', commercial_waf: 'node', commercial_ip: 'node',
  cloud_mgmt: 'cloud', security_audit: 'node', auto_update: 'node', crowd_telemetry: 'cloud',
}
const featureCatalog = computed<LicenseFeatureCatalogEntry[]>(() => {
  const licensed = new Set(status.value.features)
  return (Object.keys(PRO_FEATURE_SCOPES) as LicenseFeature[]).map((key) => {
    const item = status.value.feature_catalog?.find((entry) => entry.key === key)
    return {
      key,
      scope: item?.scope ?? PRO_FEATURE_SCOPES[key],
      enabled: isProLicense.value && (item?.enabled ?? licensed.has(key)),
    }
  })
})
const featureLabel = (feature: LicenseFeature): string => {
  const names = tm('app.settings.license.featureNames') as Record<string, string>
  return Object.prototype.hasOwnProperty.call(names, feature) ? names[feature] : feature
}
const licenseEditionForTone = computed(() => (licenseSnapshotConfirmed.value ? status.value.edition : null))
const cloudConnection = computed<CloudConnectionStatus>(() => {
  if (!licenseSnapshotConfirmed.value) return {
    state: 'not_configured' as CloudConnectionState, connected: false, last_heartbeat_at: '', last_error_key: '',
  }
  return licenseOverview.value.cloud_connection ?? {
    state: 'disabled' as CloudConnectionState, connected: false, last_heartbeat_at: '', last_error_key: '',
  }
})
const cloudConnectionLabel = computed(() => {
  const names = tm('app.settings.license.cloudStates') as Record<string, string>
  const state = cloudConnection.value.state
  return Object.prototype.hasOwnProperty.call(names, state) ? names[state] : state
})

const emptyCrowdState = (): LicenseOverview['crowd_telemetry'] => ({
  opt_in: false, licensed: false, eligible: false, last_report_at: '', last_accepted: 0, last_skipped: 0,
})

// —— 众包情报上报（基础设置 › 安全防护）——
const crowdState = ref<LicenseOverview['crowd_telemetry']>(emptyCrowdState())
const crowdOptIn = ref(false)
const crowdSaving = ref(false)
const crowdConsentVisible = ref(false)
const crowdConsentView = ref(false)
const crowdConsentInfo = ref<CrowdConsentInfo | null>(null)
const crowdConsentRecord = computed(() => crowdState.value.consent ?? crowdConsentInfo.value?.consented ?? null)
const crowdConsentTextVersion = computed(() => crowdConsentInfo.value?.text_version ?? crowdConsentRecord.value?.version ?? 'v1')
const crowdConsentRegion = computed(() => crowdConsentInfo.value?.region ?? 'global')

const crowdHint = computed(() => (!crowdState.value.eligible ? t('app.settings.basic.security.crowdUnavailable') : t('app.settings.basic.security.crowdHint')))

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
    crowdOptIn.value = false
    openCrowdConsentDialog(false)
    return
  }
  void crowdOptOutFlow()
}

const confirmCrowdConsent = async (): Promise<void> => {
  if (crowdSaving.value) return
  crowdSaving.value = true
  try {
    await request.put('/license/crowd-telemetry', { opt_in: true, consent_version: crowdConsentTextVersion.value })
    crowdOptIn.value = true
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
        crowdOptIn.value = crowdState.value.opt_in
        return
      }
      deleteReported = true
    }
    const res = await request.put<APIResponse<{ delete_requested?: number }>>('/license/crowd-telemetry', { opt_in: false, ...(deleteReported ? { delete_reported: true } : {}) })
    const deleted = res.data?.delete_requested
    if (deleteReported && typeof deleted === 'number') {
      mfaAwareSuccess(t('app.settings.basic.security.crowdDeleteRequested', { count: deleted }))
    } else {
      mfaAwareSuccess(t('app.settings.basic.security.crowdOffDone'))
    }
    await loadLicenseSnapshot()
    crowdOptIn.value = false
  } catch {
    // 拦截器已按键提示；开关回当前授权真实值
    crowdOptIn.value = crowdState.value.opt_in
  } finally {
    crowdSaving.value = false
  }
}

// —— 云备份设置与状态 ——
const cloudBackupVisible = ref(false)
const cloudBackupForm = ref({ enabled: false, interval_hours: 24, keep: 14 })
const cloudBackupStatus = ref<CloudBackupSettingsResponse | null>(null)
const cloudBackupLoaded = ref(false)
const cloudBackupLoadFailed = ref(false)
const cloudBackupSaving = ref(false)
const cloudBackupRunning = ref(false)
const cloudRecoveryLoading = ref(false)
const cloudBusy = computed(() => cloudBackupSaving.value || cloudBackupRunning.value || cloudRecoveryLoading.value || cloudRestoring.value || cloudRestoreListLoading.value)

const cloudBackupLastRunLabel = computed(() => (cloudBackupStatus.value?.last_run_at ? formatDate(cloudBackupStatus.value.last_run_at) : '—'))
const cloudBackupLastResultLabel = computed(() => {
  const result = cloudBackupStatus.value?.last_result
  if (!result) return t('app.settings.cloudBackup.lastNever')
  if (result === 'success') return t('app.settings.cloudBackup.lastSuccess')
  if (result === 'failed') return t('app.settings.cloudBackup.lastFailed')
  return result
})
const cloudBackupNextRunLabel = computed(() => (cloudBackupStatus.value?.next_run_at ? formatDate(cloudBackupStatus.value.next_run_at) : '—'))
const cloudBackupEmptyText = computed(() => cloudBackupLoadFailed.value ? t('app.settings.cloudBackup.restoreLoadFailed') : t('app.settings.cloudBackup.restoreEmpty'))
const cloudBackupUsageLabel = computed(() => {
  const used = cloudBackupStatus.value?.cloud_usage_bytes
  if (!used || used <= 0) return ''
  const quota = cloudBackupStatus.value?.cloud_quota_bytes
  const usedText = formatBytes(used)
  return quota && quota > 0 ? t('app.settings.cloudBackup.usageValue', { used: usedText, quota: formatBytes(quota) }) : usedText
})

const applyCloudBackupState = (data: CloudBackupSettingsResponse): void => {
  cloudBackupForm.value = {
    enabled: data.enabled === true,
    interval_hours: data.interval_hours || 24,
    keep: data.keep || 14,
  }
  cloudBackupStatus.value = normalizeCloudBackupStatus(data)
  cloudBackups.value = data.backups ?? []
  cloudBackupLoaded.value = true
}

const fetchCloudBackupStatus = async (): Promise<void> => {
  if (!isProLicense.value || !cloudBackupVisible.value) return
  cloudRestoreListLoading.value = true
  cloudBackupLoadFailed.value = false
  try {
    const res = await request.get<APIResponse<CloudBackupSettingsResponse>>('/settings/cloud-backup', { silent: true })
    if (res.data && res.data.licensed !== false) applyCloudBackupState(res.data)
    else {
      cloudBackupLoaded.value = false
      cloudBackupLoadFailed.value = true
    }
  } catch {
    cloudBackupLoaded.value = false
    cloudBackupLoadFailed.value = true
  } finally {
    cloudRestoreListLoading.value = false
  }
}

const openCloudBackupDialog = (): void => {
  if (backupDisabled.value || !licenseSnapshotConfirmed.value) return
  cloudBackupLoaded.value = false
  cloudBackupVisible.value = true
}

const onCloudBackupOpened = (): void => {
  if (isProLicense.value) void fetchCloudBackupStatus()
}

const saveCloudBackupSettings = async (): Promise<void> => {
  if (!isProLicense.value || backupDisabled.value || cloudBackupSaving.value || !cloudBackupLoaded.value) return
  cloudBackupSaving.value = true
  try {
    await request.put('/settings/cloud-backup', { ...cloudBackupForm.value })
    mfaAwareSuccess(t('app.settings.cloudBackup.saved'))
    await fetchCloudBackupStatus()
  } catch {
    // 拦截器已按键提示
  } finally {
    cloudBackupSaving.value = false
  }
}

// 立即备份：202=受理（任务引擎异步执行），刷新一次状态；进度与结果在任务监控可见。
const runCloudBackupNow = async (): Promise<void> => {
  if (!isProLicense.value || backupDisabled.value || cloudBackupRunning.value || !cloudBackupLoaded.value) return
  cloudBackupRunning.value = true
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.cloudBackup.runConfirm'), t('app.settings.cloudBackup.runBtn'), {
        type: 'info', confirmButtonText: t('app.settings.cloudBackup.runBtn'), cancelButtonText: t('app.settings.basic.actions.cancel'),
      })
    } catch { return }
    await request.post('/settings/cloud-backup/run')
    mfaAwareSuccess(t('app.settings.cloudBackup.runStarted'))
    await fetchCloudBackupStatus()
  } catch {
    // 拦截器已按键提示（409=已有备份在执行等）
  } finally {
    cloudBackupRunning.value = false
  }
}

const recoveryKeyValue = ref('')
let cloudRecoveryGeneration = 0

const showRecoveryKey = async (): Promise<void> => {
  if (!isProLicense.value || backupDisabled.value || cloudRecoveryLoading.value || !cloudBackupLoaded.value) return
  const generation = ++cloudRecoveryGeneration
  cloudRecoveryLoading.value = true
  try {
    // silent：409 cloudBackup.recoveryKeyShownOnce 由本组件按词条提示，不走全局 toast
    const res = await request.get<APIResponse<{ recovery_key: string }>>('/settings/cloud-backup/recovery-key', { silent: true })
    if (generation !== cloudRecoveryGeneration || !cloudBackupVisible.value) return
    recoveryKeyValue.value = res.data?.recovery_key ?? ''
  } catch (error) {
    if (generation !== cloudRecoveryGeneration || !cloudBackupVisible.value) return
    if (error instanceof ApiRequestError && error.status === 409 && error.messageKey === 'cloudBackup.recoveryKeyShownOnce') {
      toast.warning(t('app.settings.cloudBackup.shownOnceNotice'))
    }
  } finally {
    if (generation === cloudRecoveryGeneration) cloudRecoveryLoading.value = false
  }
}

const copyRecoveryKey = async (): Promise<void> => {
  if (await copyText(recoveryKeyValue.value)) mfaAwareSuccess(t('app.settings.cloudBackup.copied'))
}

// —— 从云端恢复 ——
const cloudBackups = ref<CloudBackupItem[]>([])
const cloudRestoreListLoading = ref(false)
const cloudRestoreBackupId = ref('')
const cloudRestoreKey = ref('')
const cloudRestorePreview = ref<CloudRestorePreview | null>(null)
const cloudRestoring = ref(false)

const onCloudBackupClose = (): void => {
  cloudRecoveryGeneration++
  cloudRecoveryLoading.value = false
  cloudRestoreBackupId.value = ''
  cloudRestoreKey.value = ''
  cloudRestorePreview.value = null
  recoveryKeyValue.value = ''
  cloudBackupLoaded.value = false
}

// 预览无效时的原因：与本地导入预览同口径——error_node 结构化节点优先按语言渲染，
// 渲染不出回落中文母本（数据层兜底），两者皆无给通用文案。
const cloudRestorePreviewErrorText = computed(() => {
  const preview = cloudRestorePreview.value
  if (!preview) return ''
  if (preview.error_node) {
    const text = renderMessageNode(preview.error_node as MessageNode, apiLocale())
    if (text !== null) return text
  }
  return preview.error || t('app.settings.basic.import.validateRequestFail')
})

// 确认门与本地导入弹框同口径：有效预览 + 已选备份；版本兼容判定在后端校验内完成。
const cloudRestoreReady = computed(() => cloudRestorePreview.value?.valid === true && cloudRestoreBackupId.value !== '')

const previewCloudRestore = async (item: CloudBackupItem): Promise<void> => {
  if (!isProLicense.value || backupDisabled.value || cloudRestoring.value || cloudRestoreListLoading.value) return
  cloudRestoreBackupId.value = item.backup_id
  cloudRestoreListLoading.value = true
  cloudRestorePreview.value = null
  try {
    const res = await request.post<APIResponse<CloudRestorePreview>>('/settings/cloud-backup/restore/preview', {
      backup_id: item.backup_id,
      ...(cloudRestoreKey.value.trim() ? { recovery_key: cloudRestoreKey.value.trim() } : {}),
    })
    cloudRestorePreview.value = res.data ?? null
  } catch {
    // 拦截器已按键提示；预览失败保持无预览态（确认按钮不可用）
    cloudRestorePreview.value = null
  } finally {
    cloudRestoreListLoading.value = false
  }
}

const confirmCloudRestore = async (): Promise<void> => {
  if (!isProLicense.value || backupDisabled.value || !cloudRestoreReady.value || cloudRestoring.value) return
  // 占位先于确认：确认框悬挂期按钮已进入在途态，第二击不会再叠一个确认框。
  cloudRestoring.value = true
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.cloudBackup.restoreConfirmDialog'), t('app.settings.cloudBackup.restoreDialogTitle'), {
        type: 'warning', confirmButtonText: t('app.settings.cloudBackup.restoreStartBtn'), cancelButtonText: t('app.settings.basic.actions.cancel'),
      })
    } catch { return }
    await request.post('/settings/cloud-backup/restore', {
      backup_id: cloudRestoreBackupId.value,
      ...(cloudRestoreKey.value.trim() ? { recovery_key: cloudRestoreKey.value.trim() } : {}),
    })
    mfaAwareSuccess(t('app.settings.cloudBackup.restoreDone'))
    cloudRestoreBackupId.value = ''
    cloudRestoreKey.value = ''
    cloudRestorePreview.value = null
    await fetchCloudBackupStatus()
  } catch {
    // 拦截器已按键提示
  } finally {
    cloudRestoring.value = false
  }
}

// 授权快照进页拉一次；云备份只在用户打开弹框后读取，不为隐藏内容增加进页请求。
onMounted(() => {
  void loadLicenseSnapshot()
})


interface ImportValidation {
  valid: boolean
  type?: string
  has_waf_files?: boolean
  error?: string
  /** 错误文案的结构化节点（后端 error_node）：按界面语言渲染，error 是中文母本兜底。 */
  error_node?: MessageNode
  summary?: Record<string, number>
  warnings?: string[]
  disabled_conflicts: DisabledRuleConflict[]
}

interface RuleConflictOpponent {
  name?: string
  caddy_id?: string
  reason: string
}

interface DisabledRuleConflict {
  name?: string
  caddy_id?: string
  reason: string
  conflicts_with: RuleConflictOpponent[]
}

// 导入/还原结果的界面数据源全部是结构化字段（后端 config_backup.go 的
// importResultPayload）：restored=统计徽章、notices=重要提示、rule_warnings=
// 规则级警告、reauth_required=会话已吊销。warnings/summary 是中文母本平铺
// （日志/兼容口径），界面不再解析。
interface ImportResult {
  restored?: { key: string; count: number }[]
  notices?: MessageNode[]
  rule_warnings?: MessageNode[]
  reauth_required?: boolean
  disabled_conflicts: DisabledRuleConflict[]
}

interface ImportResponse {
  data?: ImportResult
}

// 结果弹框（RestoreResultDialog）的状态：全部字段来自结构化响应，界面按键渲染。
interface RestoreResultState {
  visible: boolean
  kind: 'restore' | 'import'
  restored: { key: string; count: number }[]
  notices: MessageNode[]
  ruleWarnings: MessageNode[]
  reauth: boolean
  conflictsSummary: string
  conflicts: string[]
}

const importDialogVisible = ref(false)
const importFileName = ref('')
// 数据源：null=本地文件；非空=备份历史里的服务器备份行 ID（「还原」入口）——
// 文件在服务器上，预览与确认只带 backup_id，不上传、不换文件。
const importBackupId = ref<number | null>(null)
const importSections = ref<string[]>([])
const importFileIsLbbak = ref(false)
const IMPORT_MAX_BYTES = 128 * 1024 * 1024
const importFileContent = ref<string | Blob>('')
const importValidation = ref<ImportValidation | null>(null)
const importValidating = ref(false)
// 0 个分类 = 无可导内容。原实现 revalidateImport 早退，弹框却继续显示
// 上一次选择的校验摘要/冲突，按钮也可点（点了才提示）——预览与按钮必须同门。
const importPreviewSelected = computed<boolean>(() => importSections.value.length > 0)
const importInput = ref<HTMLInputElement | null>(null)
let importValidationSeq = 0
// 预览会话：按「内容指纹 + 所选分类」复用上一次校验结果，分类连续切换时取消
// 上一轮在途请求——勾选分类不再重传整份备份（上限 128MB）。
let importPreviewSession: ImportPreviewSession<ImportValidation> | null = null
// 服务器备份实际包含的分类：取自首轮（全部分类）预览的 summary——之后按所选
// 分类重校验时 summary 会随之收窄，不能再用它判断包含范围。
const importBackupSections = ref<readonly string[]>([])
// 当前可选的分类：V1 备份只开放负载规则；服务器备份只开放它实际包含的分类。
const importSelectableSections = computed<readonly string[]>(() => BACKUP_SECTIONS
  .map((sec) => sec.key)
  .filter((key) => !(importValidation.value?.type === 'v1' && key !== 'rules') && (importBackupId.value === null || importBackupSections.value.includes(key))))

// 摘要标签单源 utils/importSummaryLabels（后端表集完整覆盖由跨栈测试钉住）——
// 原页内表只覆盖 12 个键，其余按原键回退，用户会在预览里看到后端表名。

const conflictIdentifier = (conflict: { name?: string; caddy_id?: string }): string => conflict.name || conflict.caddy_id || t('app.settings.basic.import.unnamedRule')

const formatImportConflict = (conflict: DisabledRuleConflict, alreadyDisabled = false): string => {
  const opponents = semiJoin(conflict.conflicts_with
    .map((opponent) => parenNote(conflictIdentifier(opponent), opponent.reason)))
  return t('app.settings.basic.import.conflictLine', { rule: conflictIdentifier(conflict), state: alreadyDisabled ? t('app.settings.basic.import.alreadyDisabled') : t('app.settings.basic.import.willDisable'), opponents })
}

// showImportFailure 导入/还原失败响应的处置结果弹框。
//
// 全局拦截器只弹 message toast（阶段 + 真实错误），而失败分支的事实披露在
// data.warnings：规则库文件面三态判决（已回退一致/回退失败可能分裂/提交结果
// 不确定的人工核对指引）与软跳过/归一化清单。丢在 toast 之外等于只有审计库
// 可见——运维会按「已回滚、无需动作」处理，而 WAF 执行面可能已与库分裂。
// 无附加事实时不重复弹框（toast 已覆盖）。
const showImportFailure = async (error: unknown, fallbackMessage: string, title: string): Promise<void> => {
  const report = importFailureReport(error, fallbackMessage)
  if (report.warnings.length === 0 && report.conflictCount === 0) return
  const lines = importFailureLines(report)
  try {
    await ElMessageBox.alert(
      h('div', lines.map((line) => h('div', line))),
      title,
      { confirmButtonText: t('app.settings.basic.actions.gotIt'), type: 'error' },
    )
  } catch {
    // 弹框被关闭（X/ESC）不影响任何状态：失败已由后端回滚或文件面判决披露。
  }
}

// 导入/还原是分钟级同步请求（timeout:0）：断连时后端可能仍在提交，全局拦截器
// 的「网络连接失败」会被读成「没执行」。显式告知 + 操作日志入口，结果以审计为准。
const showTransferInterruption = async (message: string): Promise<void> => {
  try {
    await ElMessageBox.confirm(message, t('app.settings.basic.interruptedTitle'), {
      type: 'warning',
      confirmButtonText: t('app.settings.basic.gotoAuditLog'),
      cancelButtonText: t('app.settings.basic.actions.gotIt'),
    })
  } catch {
    return
  }
  // 该入口直接离开设置页：与侧栏同一守卫（有未保存改动先确认，留在本页不跳）。
  if (await confirmLeavingSettingsPage('audit-log', authStore.currentPage)) authStore.setCurrentPage('audit-log')
}

// 打开导入弹框。serverBackup 省略=本地文件数据源；给出=备份历史里的服务器备份
// （「还原」入口）：文件在服务器上，预览与确认只带 backup_id，不上传、不换文件。
const triggerImport = (serverBackup: Pick<AutoBackupRow, 'id' | 'filename'> | null = null): void => {
  if (backupDisabled.value) return
  importValidationSeq++
  importValidating.value = false
  importPreviewSession?.dispose()
  importPreviewSession = null
  // 预览结果依赖打开弹框时的库状态（冲突/悬挂告警/策略引用都会随配置变化），
  // 故每次打开都清空跨会话缓存——否则同一份备份在配置改变后仍返回旧预览。
  invalidateImportPreviews()
  importBackupId.value = serverBackup?.id ?? null
  importFileName.value = serverBackup?.filename ?? ''
  importFileContent.value = ''
  importFileIsLbbak.value = false
  importSections.value = []
  importValidation.value = null
  importDialogVisible.value = true
  // 服务器备份没有本地字节可采样：会话键取行 ID + 文件名（文件名带时间戳，
  // 行 ID 被复用时键随之分离）。
  if (serverBackup) void startImportValidation(`server-backup:${serverBackup.id}:${serverBackup.filename}`)
}

const onImportDialogClosed = (): void => {
  importValidationSeq++
  importValidating.value = false
  // 关闭即取消在途预览上传并丢弃会话（缓存按内容指纹留在会话层之外）
  importPreviewSession?.dispose()
  importPreviewSession = null
  // 关闭即释放备份内容(lbbak Blob/JSON 字符串),不驻留至下次选择
  importFileContent.value = ''
  importFileName.value = ''
  importFileIsLbbak.value = false
  importValidation.value = null
  importSections.value = []
  importBackupId.value = null
  importBackupSections.value = []
  // 服务器备份的行级在途态随弹框关闭释放（还原成功/取消/关闭均经此）
  restoringBackupId.value = null
}

const chooseImportFile = (): void => {
  importInput.value?.click()
}

const handleImportFile = async (event: Event): Promise<void> => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  const validationSeq = ++importValidationSeq
  // 上一份文件的预览会话随新文件作废：超大文件分支此后直接返回，会话若留着，
  // 点分类会用旧会话重新校验（缓存命中时把上一份文件的预览显示在新文件名下）；
  // dispose 同时中止仍在途的旧上传。
  importPreviewSession?.dispose()
  importPreviewSession = null
  importFileName.value = file.name
  // 新文件一选定即作废旧内容；任何后续拒绝分支都不能让旧字节配新文件名。
  importFileContent.value = ''
  importFileIsLbbak.value = false
  importSections.value = []
  importValidation.value = null
  importValidating.value = false
  if (file.size > IMPORT_MAX_BYTES) {
    // 先于全量读入内存拒绝(后端 413 同口径),防超大文件撑爆标签页
    importValidation.value = { valid: false, error: t('app.settings.basic.import.tooLarge'), disabled_conflicts: [] }
    return
  }
  importValidating.value = true
  // 同一弹框内换文件必须作废模块级预览缓存：缓存键只采样首尾各 512KiB + 长度，
  // 新旧备份长度相同且改动落在中段时指纹相同，会拿到上一份备份的预览结论
  // （「无冲突/校验正常」），与随后导入的真实结果不一致。缓存只对当前这份备份负责。
  invalidateImportPreviews()
  try {
    // v2.3.0 lbbak 为二进制 tar.gz——按魔数选择读取与提交方式。
    // 先剥 UTF-8 BOM 再做魔数检测（与后端 config_backup.go
    // 同口径——BOM \xef\xbb\xbf 与 gzip 魔数不冲突，剥 BOM 必须在魔数检测之前），
    // 否则带 BOM 的 lbbak 前端误判为 JSON、带 BOM 的 JSON 提交体解析失败
    const bomProbe = new Uint8Array(await file.slice(0, 3).arrayBuffer())
    const bomLen = bomProbe[0] === 0xef && bomProbe[1] === 0xbb && bomProbe[2] === 0xbf ? 3 : 0
    const head = new Uint8Array(await file.slice(bomLen, bomLen + 2).arrayBuffer())
    const isLbbak = head[0] === 0x1f && head[1] === 0x8b
    importFileIsLbbak.value = isLbbak
    if (isLbbak) {
      importFileContent.value = file.slice(bomLen)
    } else {
      importFileContent.value = await file.slice(bomLen).text()
    }
    // 为本次备份建立预览会话（内容指纹只在换文件时算一次；首尾采样，
    // 不把整份 Blob 复制成第二个 ArrayBuffer）
    const fingerprint = await importPreviewFingerprint(importFileContent.value)
    if (validationSeq !== importValidationSeq) return
    await startImportValidation(fingerprint)
  } catch {
    if (validationSeq === importValidationSeq) {
      importValidation.value = { valid: false, error: t('app.settings.basic.import.validateRequestFail'), disabled_conflicts: [] }
    }
  } finally {
    if (validationSeq === importValidationSeq) {
      importValidating.value = false
    }
  }
}

// 预览请求失败的弹框文案：两种数据源都在弹框内显示失败原因——全局提示几秒即逝，
// 而失败态下没有重试入口（服务器备份的分类还全禁用）。拦截器已把各类失败统一成带
// 本地化文案的 ApiRequestError；没有可用原因时回落通用文案。
const importValidateFailureText = (error: unknown): string =>
  error instanceof Error && error.message ? error.message : t('app.settings.basic.import.validateRequestFail')

const apiLocale = (): ApiMessageLocale => (locale.value === 'en' ? 'en' : 'zh-CN')

// 预览错误优先按结构化节点渲染（后端 error_node）。渲染不出时显性回落中文母本并
// 告警——后端已键化的错误不得在英文界面静默显示中文。
const importValidationErrorText = (validation: ImportValidation): string => {
  if (validation.error_node) {
    const text = renderMessageNode(validation.error_node, apiLocale())
    if (text !== null) return text
    console.warn('[import] error_node 渲染失败，回落中文母本', validation.error_node)
  }
  return validation.error ?? ''
}

// 为当前数据源建立预览会话并发起首轮校验（请求全部分类，后端按备份范围取交集）
// ——文件导入与服务器备份共用。响应回来时序号已推进（关闭/换源）则丢弃。
// 首轮默认选择=当前全部可选分类：V1 仅负载规则（锁定），服务器备份仅它实际
// 包含的分类，其余全选。无 WAF 规则库文件的备份不整类剔除「安全防护」(该分类
// 同时含策略表)——后端兜底:跳过规则库版本记录表,并在响应 warnings 中说明。
const startImportValidation = async (fingerprint: string): Promise<void> => {
  const validationSeq = importValidationSeq
  importValidating.value = true
  importPreviewSession?.dispose()
  importPreviewSession = createImportPreviewSession<ImportValidation>({
    fingerprint,
    send: (sections, signal) => postImportValidation(sections, signal),
  })
  try {
    const preview = await importPreviewSession.validate(BACKUP_SECTIONS.map((sec) => sec.key))
    const data = preview.value
    if (validationSeq !== importValidationSeq) return
    if (importBackupId.value !== null) importBackupSections.value = backupSectionsInSummary(data?.summary)
    importValidation.value = data ?? null
    importSections.value = [...importSelectableSections.value]
  } catch (error) {
    if (validationSeq === importValidationSeq) {
      importValidation.value = { valid: false, error: importValidateFailureText(error), disabled_conflicts: [] }
    }
  } finally {
    if (validationSeq === importValidationSeq) {
      importValidating.value = false
    }
  }
}

// 预览校验请求统一构造——携带当前分类选择（后端
// ValidateConfigImport 在校验前按 sections 过滤未选分类的表，坏行不误拒，
// summary/warnings 亦只含所选分类）。分类选择一律经 ?sections= query，请求体
// 保持原始字节：v3 纯 JSON 的体内 sections 参与校验和，改写会被判成「已篡改」。
// 请求可被 signal 取消：分类连续切换时旧轮次的上传不再占用带宽。
const postImportValidation = async (sections: readonly string[], signal: AbortSignal): Promise<ImportValidation> => {
  const isLbbak = importFileIsLbbak.value
  // 服务器备份的文件在服务器上：请求体为空，只带 backup_id。
  const backupId = importBackupId.value
  const endpoint = `/config/import/validate?sections=${encodeURIComponent(sections.join(','))}` + (backupId === null ? '' : `&backup_id=${backupId}`)
  const body: string | Blob | undefined = backupId === null ? importFileContent.value : undefined
  const res = await request.post<{ data: ImportValidation }>(endpoint, body, {
    headers: { 'Content-Type': isLbbak ? 'application/octet-stream' : 'application/json' },
    timeout: 0,
    signal,
  })
  return res.data
}

// 分类切换后按所选分类重校验——预览结果始终反映当前选择（与导入同参）。
// 面板保持显示（不闪 loading）；同一份备份的同一分类集合直接命中会话缓存，
// 不再重传备份；并发切换经 importValidationSeq 只取最新响应（在途请求同时被
// 会话层取消）。
const revalidateImport = async (): Promise<void> => {
  const sections = importSections.value
  // 从节点/只读会话的校验端点必然 403（master_required）：不重发，并清掉上一轮
  // 摘要——节点模式变化后旧结论不再可信，留着会让「可导入」的陈旧结论继续显示。
  if (backupDisabled.value) {
    importValidationSeq++
    importValidation.value = null
    return
  }
  // 校验不消费分类（仅负载规则）；空选择无可导内容（确认时拦截）——不重发。
  // 保留校验对象以维持分类 chip 可点；模板按 importPreviewSelected 隐藏旧摘要、
  // 冲突与错误并禁用确认。推进序号使在途旧响应失效，避免重新勾选前写回陈旧预览。
  if (sections.length === 0) {
    importValidationSeq++
    return
  }
  if (importValidation.value?.type === 'v1') return
  if (!importPreviewSession) return
  const session = importPreviewSession
  const validationSeq = ++importValidationSeq
  try {
    const data = (await session.validate(sections)).value
    if (validationSeq !== importValidationSeq) return
    importValidation.value = data ?? null
  } catch (error) {
    if (validationSeq === importValidationSeq) {
      importValidation.value = { valid: false, error: importValidateFailureText(error), disabled_conflicts: [] }
    }
  }
}

// 服务器备份的提交：按所选分类还原。请求发出之后的处置（结果弹框/断连/失败）
// 沿用还原分支。
const submitRestore = async (backupId: number): Promise<void> => {
  try {
    // 还原走导入 core(config_backup.go importConfigBackupCore),响应同样携带
    // 结构化结果(restored/notices/rule_warnings/reauth_required)与
    // data.disabled_conflicts——与导入弹框同口径展示：冲突自动禁用的规则若无
    // 提示，业务流量会在「还原成功」后静默切走。
    const res = await request.post<ImportResponse>(`/auto-backup/${backupId}/restore?sections=${encodeURIComponent(importSections.value.join(','))}`, undefined, { timeout: 0 })
    importDialogVisible.value = false
    autoBackupVisible.value = false
    // 完成统计走结构化弹框(2026-11 用户需求):统计徽章网格+全局提示+规则警告
    // 滚动区,替代轻量 alert(内容多时不可读)。会话吊销已发生(系统数据还原):
    // 挂起 401 处置,统计弹框不被过期框遮挡、不在用户读到结果前被踢回登录;
    // 弹框按钮 reload 后挂起态随整页重载消亡。
    suspendSessionExpiredHandling()
    restoreResult.value = resultStateFromResponse('restore', res)
  } catch (error: unknown) {
    // 分钟级同步请求断连：后端可能仍在提交，必须显性告知并给审计入口——
    // 全局「网络连接失败」会被读成「没执行」。
    if (isConnectionInterruption(error)) {
      await showTransferInterruption(t('app.settings.basic.restore.interrupted'))
      return
    }
    // 全局拦截器已弹 message toast；失败响应携带的文件面判决（回退失败=文件与
    // 版本记录可能分裂 / 提交结果不确定=需人工核对）必须展示——回滚只覆盖库侧，
    // 回退失败或提交不确定时执行面可能已与库分叉，不得按「已回滚即无需动作」处理。
    await showImportFailure(error, t('app.settings.basic.restore.failTitle'), t('app.settings.basic.restore.failShort'))
  }
}

const confirmImport = async (): Promise<void> => {
  // 入口按钮禁用只是呈现层：函数级再守一道（角色/节点模式在弹框打开期间可能
  // 已变化——主节点被降为从节点后两条端点必然 403 master_required）。
  // 判据与同卡其余写入口同源（backupDisabled = 只读 ∪ 非主节点）。
  if (backupDisabled.value) return
  const validation = importValidation.value
  if (!validation?.valid || importing.value) return
  // 未选分类先于最终确认弹框拦截（路径强制 ['rules']，不可达此分支）
  if (importSections.value.length === 0) { toast.warning(t('app.settings.basic.import.needSection')); return }
  // 全量导入是全仓破坏性最强的操作（覆盖规则、用户、密钥、证书任务与全部凭证），
  // 此前是唯一缺二次确认弹框的破坏性操作——「确认导入」按钮与警示文案不足以兜底误点。
  try {
    // 文案单源在 utils/backupSections（V1 仅覆盖规则及其策略绑定；V2 全量含
    // 节点拓扑）——预览与最终确认必须同一覆盖面口径。
    await ElMessageBox.confirm(
      importConfirmMessage(validation.type, importSections.value),
      t('app.settings.basic.import.finalConfirm'),
      { type: 'warning', confirmButtonText: t('app.settings.basic.import.confirmBtn'), cancelButtonText: t('app.settings.basic.actions.cancel') },
    )
  } catch {
    return
  }
  importing.value = true
  try {
    if (importBackupId.value !== null) {
      await submitRestore(importBackupId.value)
      return
    }
    let endpoint = validation.type === 'v1' ? '/config/import/v1' : '/config/import'
    // 分类选择一律经 query（v1 路径忽略该参数）：v3 纯 JSON 的体内 sections
    // 参与校验和，改写会被判成「已篡改」，请求体恒为原始字节。
    if (validation.type !== 'v1') {
      endpoint = `/config/import?sections=${encodeURIComponent(importSections.value.join(','))}`
    }
    const importBody: string | Blob = importFileContent.value
    const res = await request.post<ImportResponse>(endpoint, importBody, {
      headers: { 'Content-Type': importFileIsLbbak.value ? 'application/octet-stream' : 'application/json' },
      timeout: 0,
    })
    importDialogVisible.value = false
    // 完成统计走结构化弹框(与还原同款,2026-11 用户需求);导入含系统数据分类
    // 同样吊销全部会话——同还原挂起 401 处置,统计弹框不被过期框遮挡/踢回登录
    suspendSessionExpiredHandling()
    restoreResult.value = resultStateFromResponse('import', res)
  } catch (error: unknown) {
    // 分钟级同步请求断连：导入可能仍在后台提交，必须显式告知并给审计入口。
    if (isConnectionInterruption(error)) {
      await showTransferInterruption(t('app.settings.basic.import.interrupted'))
      return
    }
    // 全局拦截器只弹 message toast；失败响应的 data.warnings（规则库文件面
    // 三态判决/提交不确定的人工核对指引/软跳过清单）与冲突明细必须同框展示，
    // 与成功路径同口径。
    await showImportFailure(error, t('app.settings.basic.import.failTitle'), t('app.settings.basic.import.failShort'))
  } finally {
    importing.value = false
  }
}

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

// 还原完成结构化结果弹框状态(组件 RestoreResultDialog)
const onRestoreResultClose = (): void => {
  restoreResult.value.visible = false
  // 会话已吊销(还原含系统数据)或导入/还原成功后配置已变——关闭即刷新取新状态
  window.location.reload()
}

const restoreResult = ref<RestoreResultState>({
  visible: false, kind: 'restore', restored: [], notices: [], ruleWarnings: [], reauth: false, conflictsSummary: '', conflicts: [],
})

// 结果弹框状态：只取结构化字段（后端 config_backup.go 的 importResultPayload）——
// 统计徽章是「名词键 + 计数」、提示与警告是文案节点树，界面按键渲染；不再解析
// 后端 message 正文，也不再用文案子串判断按钮。冲突明细由前端渲染（数据：规则名
// + 原因，非界面文案）。
const resultStateFromResponse = (kind: 'restore' | 'import', res: ImportResponse): RestoreResultState => {
  const data = res.data
  const disabledConflicts = data?.disabled_conflicts ?? []
  return {
    visible: true,
    kind,
    restored: data?.restored ?? [],
    notices: data?.notices ?? [],
    ruleWarnings: data?.rule_warnings ?? [],
    reauth: data?.reauth_required === true,
    conflictsSummary: disabledConflicts.length > 0 ? t('app.settings.basic.conflictsDisabled', { count: disabledConflicts.length }) : '',
    // 结果响应到达时冲突行已随事务落库为禁用态（冲突禁用在校验链内完成）：
    // 还原与导入同一时态——完成时「已禁用」。预览路径（响应未到）才是将来时。
    conflicts: disabledConflicts.map((conflict) => formatImportConflict(conflict, true)),
  }
}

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
  // 卸载即取消在途的预览上传（组件销毁后响应无处落地）
  importPreviewSession?.dispose()
  importPreviewSession = null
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
.import-summary-chip {
  display: inline-flex; align-items: center;
  border-radius: 0; padding: 2px 8px; margin: 0 6px 6px 0;
  background: var(--el-fill-color); color: var(--el-text-color-regular);
  font-size: 12px; font-variant-numeric: tabular-nums;
}
.import-summary-chip.is-zero { opacity: .45; }
.import-v1-hint { margin-top: 6px; display: inline-block; }
/* 全选/全不选与告警条之间留出间距;chips 单行不换行(弹框 720px) */
.backup-dialog-actions { display: flex; justify-content: flex-end; gap: 4px; margin-top: 8px; margin-bottom: 16px; }
.backup-dialog .section-chips, .import-sections .section-chips { flex-wrap: wrap; }
.import-sections { border: 1px solid var(--el-border-color-lighter); border-radius: 0; padding: 12px 12px; margin-bottom: 12px; }
.import-sections-label { font-size: 13px; font-weight: 600; margin-bottom: 6px; }

.compact-select { width: var(--form-control-w-mid); max-width: 100%; } /* 时区等一般单选下拉 = 中档 320（§27.35） */
/* 旧式 el-text tip-inline/tip-block 已全量归一全局 form-tip-inline/
   form-tip-line（main.css 唯一事实源），scoped 重复定义删除 */
.info-list { padding: 4px 0; }
.info-item {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  padding: 12px 0;
  border-bottom: 1px solid var(--border-subtle);
}
.info-item:last-child { border-bottom: none; }
.info-label { color: var(--text-secondary); font-size: 13px; }
.info-value { grid-column: 2; display: flex; align-items: center; flex-wrap: wrap; gap: 8px; min-width: 0; }
.info-value .el-input { max-width: 100%; }
.info-actions { grid-column: 3; display: flex; align-items: center; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
.info-actions .el-button + .el-button { margin-left: 0; }
.info-secondary { color: var(--text-muted); font-size: 12px; }
.license-state-value { flex-wrap: nowrap; }
.info-item--features { align-items: start; }
.license-features { grid-column: 2 / 4; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 16px; }
.license-feature { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 28px; }
.license-code { overflow-wrap: anywhere; }
.license-file-input { display: none; }
.info-item--activation { grid-template-columns: auto minmax(0, 1fr); }
.info-item--activation .info-actions { grid-column: 2; justify-content: flex-start; }
.btn-text { margin-left: 4px; }
.backup-actions { display: flex; align-items: center; gap: 8px; }
.info-item > .backup-actions { grid-column: 2 / 4; justify-content: flex-start; }
.import-input { display: none; }
.backup-tip { display: block; margin-top: 8px; line-height: 1.5; }
/* .log-toolbar / .log-viewer 已收敛 main.css（DS-LG 单源）。 */
.import-picker { display: flex; align-items: center; gap: 8px; margin-bottom: 16px; }
/* 间距单源（§27.33）：容器已有 gap，行内说明不再叠 margin-left。 */
.import-picker > .form-hint-inline, .auto-backup-chips-actions > .form-hint-inline { margin-left: 0; }
.import-filename { font-size: 13px; color: var(--el-text-color-primary); }
.import-validating { padding: 24px 0; text-align: center; color: var(--el-text-color-secondary); font-size: 13px; }
.import-result { display: flex; flex-direction: column; gap: 12px; }
.import-summary { display: flex; flex-wrap: wrap; gap: 8px 16px; font-size: 13px; color: var(--el-text-color-primary); }
.import-warnings { margin: 0; padding-left: 16px; font-size: 12px; color: var(--el-text-color-secondary); line-height: 1.8; }
.import-conflicts { color: var(--el-color-warning-dark-2); }
.import-alert { margin-top: 4px; }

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
.import-waf-hint { display: block; }

/* 检查更新：弹框发布说明（插值渲染，与 info-note-bar 的虚线 hairline 同族）。 */
.release-version-row { display: flex; align-items: center; gap: 8px; }
.release-version { font-size: 20px; font-weight: 600; color: var(--el-text-color-primary); }
.release-theme { margin: 6px 0 0; font-size: 12.5px; color: var(--el-text-color-secondary); line-height: 1.6; }
.release-notes { margin: 12px 0 0; padding: 0; list-style: none; max-height: 300px; overflow-y: auto; }
.release-notes li { padding: 8px 0; font-size: 12.5px; color: var(--el-text-color-regular); line-height: 1.65; border-bottom: 1px dashed var(--el-border-color-lighter, var(--border)); }
.release-notes li:last-child { border-bottom: none; }
.release-footer { display: flex; align-items: center; justify-content: space-between; }

/* 云备份：历史与恢复预览同弹框；footer 左侧辅助动作、右侧关闭/保存。 */
.recovery-key-panel { display: flex; align-items: center; gap: 12px; }
.recovery-key-panel .license-code { flex: 1; }
.cloud-restore-list { margin-bottom: 12px; }
.cloud-restore-key { margin-top: 8px; }
.cloud-restore-actions { display: flex; justify-content: flex-end; margin-top: 12px; }
.cloud-backup-footer { display: flex; align-items: center; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
.cloud-backup-footer .el-button + .el-button { margin-left: 0; }
.cloud-backup-footer__secondary { display: flex; gap: 8px; margin-right: auto; }
.cloud-backup-footer__secondary .el-button + .el-button { margin-left: 0; }
</style>
