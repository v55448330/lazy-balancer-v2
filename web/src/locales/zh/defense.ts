// Defense slice locale tree. Main integrator deep-merges app into settings/common/security dictionaries.
export default {
  app: {
    taskNames: {
      managedDefenseUpdate: '托管防护服务更新',
    },
    taskDesc: {
      managedDefenseUpdate: '每 6 小时协调托管规则包与全局 IP 情报；只有明确开启调度才运行，逐类保留稳定版本、错误与 last-known-good',
    },
    views: {
      secRules: {
        lib: {
          managedDefenseService: '托管防护服务',
          managedWafLibrary: 'Lazy 情报规则库',
          managedIpLibrary: 'Lazy 威胁地址库',
          managedIpLibraryScope: '主节点下发到每条 HTTP 规则与 IP 预检；逐规则信任与 allow 豁免保持不变，从节点经集群同步使用同一版本',
          policyUsage: '策略使用与排除',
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
        privacyTitle: '隐私与数据共享',
        privacyHint: '这是自愿的数据外发选择，不是获得本地防护能力的前提。关闭本地共享不会影响已安装的规则包或 IP 情报。',
        crowdDataLabel: '威胁数据共享',
        crowdDataHint: '开启后向云端外发已拦截公网来源 IP（脱敏）、攻击类别、规则号、命中数与时间；不含域名、URI 与请求内容。可随时撤回，并可请求删除已上报记录。',
        crowdUnavailable: '当前授权不含威胁数据共享；保持关闭，不会外发观测数据',
        viewConsent: '查看数据共享授权',
        capabilityNames: {
          cloud_backup: '云备份',
          managed_nodes: '托管节点',
          cloud_connection: '云端连接',
        },
        featureNames: {
          commercial_waf: 'Lazy 情报规则库',
          commercial_ip: 'Lazy 威胁地址库',
          cloud_mgmt: '多集群云管理',
          security_audit: '云端安全检查',
          crowd_telemetry: '威胁情报共享',
        },
        managedDefense: {
          title: '托管防护服务',
          policyVersion: '策略版本',
          rulePacks: 'Lazy 情报规则库',
          ipFeed: 'Lazy 威胁地址库',
          lastKnownGood: '可用版本',
          syncNow: '立即同步',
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
          },
        },
      },
      proOnboarding: {
        crowdLabel: '威胁数据共享',
        crowdHint: '自愿外发脱敏拦截观测；选择后仍需阅读并同意数据共享授权，未同意不会上报。',
      },
      crowdConsent: {
        title: '威胁数据共享授权',
        intro: '请确认你理解以下数据外发、接收方、用途与撤回方式。本地防护不依赖此选择。',
        bulletReport: '外发：已拦截公网来源 IP（脱敏）、攻击类别、规则号、命中数与观测时间。',
        bulletNever: '不外发：域名、URI、请求头、请求体、响应内容或你的配置备份。',
        bulletPurpose: '用途：由云端安全服务验证威胁情报质量并处理共享观测，不作为本地能力解锁条件。',
        bulletRecipient: '接收方：LazySoft 云端安全服务（区域：{region}），仅保留完成该处理所需的记录。',
        bulletScope: '范围：仅当前节点、仅开启期间；每个节点独立选择，不随集群同步开启。',
        bulletWithdraw: '撤回：随时关闭；可同时请求删除本节点已上报的观测记录。',
        ack: '我已阅读并同意威胁数据共享授权（{version}）',
        agreeBtn: '同意并开启共享',
        viewClose: '关闭',
        regions: {
          global: '全球',
        },
      },
    },
    security: {
      policies: {
        common: {
          cloudFeedScopeLine: '托管 IP 情报由主节点统一下发到每条 HTTP 规则与 IP 预检，并从集群同步到从节点；此处信任只作用于当前规则绑定的站点。',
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
