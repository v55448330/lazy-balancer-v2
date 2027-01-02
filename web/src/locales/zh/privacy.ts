// 授权后的服务引导与两类独立隐私确认文案；由 i18n 主聚合器深合并。
// 隐私确认正文按「要点 + 字段明细」组织：items 每项是 小标题 / 一两句摘要 / 字段名清单 / 补充说明，
// 由共享的 PrivacyConsentDialog 渲染；字段清单与补充说明默认收起。改写措辞不改语义时 text_version 不变。
export default {
  app: {
    settings: {
      privacyConsent: {
        showDetails: '查看字段明细',
        hideDetails: '收起字段明细',
      },
      proOnboarding: {
        title: '专业版后续配置',
        subtitle: '云服务与威胁数据共享分别确认，默认均不开启',
        intro: '专业版已就绪。以下服务不是本地专业版功能的前提，可以稍后再配置。',
        cloudLabel: '云服务',
        cloudHint: '选择后先查看云服务隐私说明；确认前不会连接云代理。',
        crowdLabel: '威胁数据共享',
        crowdHint: '选择后先查看共享字段与撤回方式；确认前不会上报观测。',
        privacyNote: '保存选择只打开对应的隐私确认，不会直接开启服务。威胁数据共享依赖云服务开启：需先或同时开启云服务，云服务关闭时威胁数据共享不可用且不会上报。',
        dismiss: '暂不设置',
        confirm: '继续配置',
        saved: '后续配置选择已保存',
      },
      license: {
        privacyTitle: '隐私与数据共享',
        privacyHint: '云连接与威胁数据共享分别确认、分别开关；本地防护不依赖它们。',
        crowdDataLabel: '威胁数据共享',
        crowdDataHint: '开启后上报完整公网来源 IPv4、归一化 /64 的 IPv6、攻击类别、规则 ID、聚合计数与观测时间；不含域名、URI、请求头、请求体或完整请求。可撤回并请求删除已上报记录。',
        viewConsent: '查看数据共享授权',
      },
      cloudConsent: {
        title: '云服务隐私确认',
        intro: '开启云服务前，请先了解本节点与云端之间会传输什么、用途是什么、如何保护、如何撤回。',
        introUpdated: '隐私说明已更新。请重新阅读并确认：确认前云服务保持暂停，确认后云备份、同步与共享按原设置恢复。',
        items: {
          identity: {
            title: '身份与激活',
            summary: '连接云端时上报本节点的身份、版本与授权状态，用于节点注册与认证。',
            fields: 'node_name, node_key, cluster_id, machine_fingerprint, lb_version, edition, features, license_active, license_key',
            detail: '在线激活会额外发送 license_key；节点凭据用于云端认证。',
          },
          telemetry: {
            title: '运行与纳管',
            summary: '定期（约每 15 秒）上报运行指标、节点与集群状态、版本、规则命中统计与资产摘要，供云端集中监控、拓扑展示与远程管理。',
            fields: 'node_name, cluster_role, command_caps, cluster_id, node_key, nodes, slave_count, slave_nodes, lb_version, cpu_percent, memory_percent, cpu_cores, arch, hostname, os_version, caddy_version, local_ips, active_connections, rps, bytes_in, bytes_out, active_rules, requests_24h, blocked_24h, rule_pack_version, rule_packs, ip_feed_version, rule_hits, cert_summary, proxy_summary, ip_lists, certs, proxy_rules, cloud_backup_plan, backup_last_at, sync_status, last_sync_at, applied_version, cluster_version, crowd_opt_in, consent_version',
            detail: 'nodes 含 node_key / name / role / state / last_seen / lb_version / health / ip_address；slave_nodes 含 name / version；cloud_backup_plan 含 enabled / frequency / time / day / keep / sections；rule_hits 含 day / rule_id / hits / false_positives / action。按保存方式分三类说明：① 随每次心跳覆盖更新、保存在云端节点记录且不保留历史状态轨迹的数据：IP 地址（含本机 IP local_ips）、CPU 与内存等运行指标、证书与反代数量汇总（cert_summary / proxy_summary）以及 ip_lists 名单标签；② 按日累计落库保存的数据：规则命中计数（rule_hits）按日写入独立规则统计表用于规则效果分析，保留按日汇总而非单次覆盖；③ 仅上传供实时查看、不写入数据库的数据：证书明细（certs）与反代业务明细（proxy_rules，含业务域名 domain 与关联策略名）仅供云端界面实时查看和下发选择，仅暂存于云端运行内存，绝不写入数据库持久保存，服务重启后不再保留，下一次心跳到达后自动恢复。心跳不上传证书 PEM、私钥、DNS 凭据或上游服务器地址明文（反代仅上报上游数量）。',
          },
          backup: {
            title: '云备份',
            summary: '独立开关：另行开启后才上传配置备份的密文与元数据；备份在本节点加密，云端无法解密。',
            fields: 'backup_id, node_id, tenant_id, lb_version, created_at, sections, size_bytes, plaintext_sha256, plaintext_size, chunk_size, chunk_count, wrap_device, wrap_tenant',
            detail: '明文可含规则、用户、凭据和私钥，但只以密文形式离开本节点。',
          },
          purpose: {
            title: '用途',
            summary: '节点注册与心跳、云端管理指令及回执、托管规则与 IP 情报分发。',
            fields: '',
            detail: '云代理可执行面板已有的配置重载、重启、名单和策略同步。',
          },
          diagnostics: {
            title: '云端诊断回执',
            summary: '云端下发的诊断指令会返回一次运行状态快照，用于远程排障；只在收到该指令时发送一次。',
            fields: 'version, node_name, uptime_seconds, node_mode, edition, features, license_active, rule_packs, ip_feed, ip_feed.version, ip_feed.generated_at, ip_feed.tier1_count, ip_feed.tier2_count, ip_feed.synced_at, metrics, tasks, tasks.total, tasks.running, tasks.stopped_by_engine, command_caps, go_version, goroutines, mem_alloc_mb, load_avg, disk_free_mb, caddy_version, cluster_sync, cluster_sync.status, cluster_sync.last_sync_at, cluster_sync.slaves, cloud_link, cloud_link.connected, cloud_link.last_error, cloud_link.last_heartbeat_at, cert_summary, cert_summary.total, cert_summary.expiring_14d, cert_summary.expired, recent_errors',
            detail: 'metrics 与 ip_feed 的子项含义同“运行与纳管”要点（metrics 内嵌运行指标，因此含本机 IP、版本与各类计数）；其中证书明细（certs）与反代业务明细（proxy_rules）虽随回执传输，但云端在写入指令记录前即予剥离，不写入数据库。指令数值结果与状态摘要作为回执记录在云端保存 30 天，到期自动清除回执详情。',
          },
          security: {
            title: '传输与保留',
            summary: '云端交互使用 HTTPS，下发的授权与内容经签名校验；运行指标与节点状态在云端覆盖更新保存，业务域名与证书明细仅作内存暂存、不写入数据库。',
            fields: '',
            detail: '心跳与诊断回执中的证书明细、反代业务明细均不写入数据库；诊断回执的数值与状态结果保留 30 天。云备份按你设置的份数保留并滚动删除最旧密文；关闭云服务不会自动删除已保存在云端的节点运行记录。',
          },
          withdraw: {
            title: '撤回',
            summary: '关闭后停止云代理心跳与远程指令，云备份与威胁数据共享一并关闭；专业版规则库与威胁地址库的更新和本地生效不受影响。',
            fields: '',
            detail: '保留本机历史确认记录，再次开启需重新确认；既有云端记录不自动删除。',
          },
        },
        ack: '我已阅读并确认云服务隐私说明（{version}）',
        agreeBtn: '确认并开启云服务',
        viewClose: '关闭',
      },
      crowdConsent: {
        title: '威胁数据共享',
        intro: '把本节点拦下的攻击来源告诉 LazySoft 云端，全网节点一起把恶意地址库养得更准。一个来源要被至少 3 个节点在 24 小时内都拦到，才会进入 Lazy 地址库，所有已授权节点都能在自己的 IP 访问控制策略里引用。',
        items: {
          gain: {
            title: '你能得到什么',
            summary: '云端把各节点的拦截记录交叉印证：一个来源被多个节点同时拦到才算可靠，参与的节点越多，名单越全。别的节点遇到的攻击来源，也会出现在你可引用的 Lazy 地址库里。',
            fields: '',
            detail: '',
          },
          report: {
            title: '只报攻击来源',
            summary: '只有被本节点拦截的公网地址和攻击特征：地址、类别、规则编号、命中次数、观测时间。',
            fields: '公网来源 IPv4（完整地址）, 归一化 /64 的 IPv6 网络地址, 攻击类别（category）, 规则 ID（rule_id）, 聚合命中次数（hit_count）, 观测时间（observed_at）',
            detail: '',
          },
          never: {
            title: '不出本机的内容',
            summary: '域名、URI、请求头、请求体、响应内容都不会上报，云端无法从上报内容得知你的站点和业务。',
            fields: '域名（domain）, URI, 请求头（headers）, 请求体（body）, 响应内容, 完整请求, 配置备份',
            detail: '',
          },
          recipient: {
            title: '传输与接收方',
            summary: '全程 HTTPS 加密发往 LazySoft 云端（区域：{region}）；共享的观测与确认记录保留用于上述印证与地址库更新。',
            fields: '',
            detail: '可请求删除本节点已上报的记录。',
          },
          scope: {
            title: '生效范围',
            summary: '只上报开启之后新发生的拦截，不追溯之前的事件；各节点单独开启，不随集群同步。不开启也不影响本地防护和 Lazy 地址库的使用。',
            fields: '',
            detail: '',
          },
          withdraw: {
            title: '随时可关',
            summary: '关闭即停止上报，可同时请求删除本节点已上报的记录。',
            fields: '',
            detail: '历史确认记录保留在本机，再次开启仍需重新确认。',
          },
        },
        ack: '我已阅读并同意威胁数据共享授权（{version}）',
        agreeBtn: '同意并开启共享',
        viewClose: '关闭',
        regions: {
          global: '全球',
          cn: '中国',
        },
      },
    },
  },
}
