// Defense slice locale tree. Main integrator deep-merges app into settings/common/security dictionaries.
export default {
  app: {
    taskNames: {
      managedDefenseUpdate: '专业版威胁库更新',
    },
    taskDesc: {
      managedDefenseUpdate: '按定时更新排程协调威胁规则库与威胁地址库；两个自动更新开关都关闭时不运行，逐类保留稳定版本、错误与 last-known-good',
    },
    views: {
      secRules: {
        lib: {
          managedDefenseService: '托管防护服务',
          managedLibrary: '专业版威胁库',
          managedLibraryScope: '威胁规则库与威胁地址库共用同一更新任务与更新入口',
          cloudServicesOffNote: '云服务已关闭：威胁数据共享、云备份与云端远程管理已停用；专业版威胁库更新不受影响。',
          managedWafLibrary: '威胁规则库',
          managedWafLibraryScope: '按策略选用规则包并逐规则排除',
          managedIpLibrary: '威胁地址库',
          managedIpLibraryScope: '按策略引用一级/二级签名地址名单',
          managedRuleCount: '{count} 条规则',
          managedIpAddressCount: '{count} 条',
          managedSourceSection: '内容来源',
          managedDialogSubtitle: '查看专业版威胁库的共享排程、两类内容摘要与任务日志，或立即更新',
          managedAutoUpdateOffConfirm: '关闭后，专业版威胁库不再按定时更新排程自动更新；仍可在更新详情中立即更新。',
          managedSourceAutoUpdateOffConfirm: '关闭后，{name}不再按定时更新排程自动更新；另一内容源与共享任务保持原设置，仍可立即更新。',

          managedAutoUpdateOnConfirm: '开启后，专业版威胁库将按共享定时更新排程自动检查并更新已开启自动更新的内容。',

          managedSourceAutoUpdateOnConfirm: '开启后，{name}将按共享定时更新排程自动拉取更新。',
          managedSourceAutoUpdateAria: '{name}自动更新',
          managedContentStatus: '内容状态',
          managedContentLoading: '正在读取托管内容版本与状态',
          managedContentLoadFailed: '托管内容读取失败，无法确认安装版本；请稍后重试',
          managedContentRefreshFailed: '托管内容刷新失败，以下展示的是最近一次成功读取的版本与状态',
          managedLogLoadFailed: '任务日志读取失败，请稍后重试',
          managedUpdateLog: '专业版威胁库更新日志',
          notInstalled: '未安装',
        },
      },
    },
    settings: {
      license: {
        dialogTitle: '授权管理',
        dialogSubtitle: '管理授权状态、激活与完整专业能力目录',
        manageEntry: '授权管理',
        cloudEntry: '云服务与共享',
        cloudDialogTitle: '云服务与共享',
        cloudDialogSubtitle: '管理云端连接、内容同步与隐私数据共享',
        cloudOptInUnavailable: '当前授权不含云端管理，开关保持只读',
        managedDefenseUnavailable: '当前授权不含托管规则包或 IP 情报',
        crowdUnavailable: '当前授权不含威胁数据共享；保持关闭，不会外发观测数据',
        capabilityNames: {
          cloud_backup: '云备份',
          managed_nodes: '托管节点',
          cloud_connection: '云端连接',
        },
        featureNames: {
          commercial_waf: '威胁规则库',
          commercial_ip: '威胁地址库',
          cloud_mgmt: '多集群云管理',
          security_audit: '云端安全检查',
          crowd_telemetry: '威胁情报共享',
        },
        managedDefense: {
          title: '托管防护服务',
          rulePacks: '威胁规则库',
          ipFeed: '威胁地址库',
          lastKnownGood: '可用版本',
          syncNow: '立即同步',
          syncFailed: '云端同步失败',
          errors: {
            not_activated: '未激活',
            offline_no_credentials: '离线授权无云端凭据',
            manifest_key_missing: '缺少验签公钥',
            cloud_not_configured: '云端源未配置',
            role_skipped: '当前节点角色不执行',
            cloud_unreachable: '云端暂不可达',
            reload_failed: '内容已安装，配置重下发失败（将自动重试）',
            sync_failed: '同步或验签失败',
            update_service_expired: '内容更新服务已到期',
            cloud_services_off: '云服务已关闭',
          },
        },
      },
    },
    security: {
      policies: {
        lazyAddressRefs: {
          optionTier1: 'Lazy 地址库（一级）',
          optionTier2: 'Lazy 地址库（二级）',
          optionUnlicensed: '未授权',
          optionRamDiskMissing: '内存盘未挂载',
          optionNotInstalled: '未更新',
          optionCloudServicesOff: '云服务已关闭',
          optionUnavailable: '状态未知',
        },
        waf: {
          rulePacksLabel: '防护规则包',
          rulePacksProRequired: '托管防护服务需要相应授权；可在授权与云端弹框查看能力。激活后在此选择规则范围、仅检测与逐规则排除。',
          managedRulePackTip: '按规则组或单条规则选择；可整包仅检测，也可按规则号叠加路径前缀与来源 IP 排除。阶段 0 信任与 allow 豁免顺序不变；此处只展示规则元数据，不提供明文规则。',
        },
      },
    },
  },
}
