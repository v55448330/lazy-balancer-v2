#!/usr/bin/env bash
# 发布产物包含性验证（R-17）：构建推送后、宣告发布成功前，必须在运行容器内
# 逐项核验本批次每个用户可感知修复的特征串。任何一项零命中 = 发布失败。
# 用法: scripts/verify-release-artifacts.sh <容器名> [期望 commit]
# 期望 commit 缺省取当前仓库 HEAD（终验容器必须由该提交构建）；显式传入可用于
# 在异机核对（如 CI 产物）。特征串清单随每批次更新（来源=该批次 diff 中用户
# 可感知的改动）。
set -u
CONTAINER="${1:?usage: $0 <container> [expected-commit]}"
EXPECTED_COMMIT="${2:-$(git rev-parse HEAD 2>/dev/null || true)}"
fail=0

check_asset() { # $1=特征串 $2=说明
  if docker exec "$CONTAINER" sh -c "grep -rls '$1' /app/ui/assets/ 2>/dev/null" | grep -q .; then
    echo "  ✓ ui: $2"
  else
    echo "  ✗ ui 缺失: $2（特征串 $1）"; fail=1
  fi
}
check_bin() { # $1=特征串 $2=说明
  if docker exec "$CONTAINER" sh -c "grep -aq '$1' /app/lazy-balancer 2>/dev/null || grep -aq '$1' /usr/local/bin/lazy-balancer 2>/dev/null"; then
    echo "  ✓ bin: $2"
  else
    echo "  ✗ bin 缺失: $2（特征串 $1）"; fail=1
  fi
}
check_asset_absent() { # $1=特征串 $2=说明（「已移除」类改动：产物里不得再出现）
  if docker exec "$CONTAINER" sh -c "grep -rls '$1' /app/ui/assets/ 2>/dev/null" | grep -q .; then
    echo "  ✗ ui 仍存在: $2（特征串 $1 应已移除）"; fail=1
  else
    echo "  ✓ ui 已移除: $2"
  fi
}

echo "R-17 发布产物包含性验证（${CONTAINER}）"
# 统一镜像的运行产物必须实际带 lbpro Caddy 模块；只在 Dockerfile 写 --with
# 而无法注册时，商业规则 Include 会在运行期才暴露缺模块。
if docker exec "$CONTAINER" /usr/local/bin/caddy list-modules 2>/dev/null | grep -q '^lbpro\.rulesfs'; then
  echo "  ✓ caddy: lbpro.rulesfs 已编译并注册"
else
  echo "  ✗ caddy 缺少 lbpro.rulesfs（统一镜像未包含 Pro 模块）"; fail=1
fi
check_asset "today_detected_tcp" "总览检测列 TCP 拆分字段"
# 二进制特征核验（R-17 第 2 条：UI 资产 + 二进制逐项 grep）：后端 JSON 键是
# 产线构建幸存的字面量（struct tag 不受压缩影响），与 UI 侧同一特征串互为印证。
check_bin "today_detected_tcp" "总览检测列 TCP 拆分字段（后端 struct tag）"
check_asset "引用的 IP 名单已删除" "触发详情：已删除名单提示（audit158 B01；文案经 2026-11-24 复核裁定由「地址列表」改名「IP 名单」）"
check_bin "认证网关地址" "forward_auth 地址写入门（audit158 B11）"
check_bin "生成自签名证书序列号失败" "自签证书熵源错误上抛（audit158 B10）"
# 2026-12-04 修复批：选串=产线构建幸存的字面量（后端稳定键、用户可见词条、SQL
# 文本）；压缩混淆会改写的局部标识符不选。
check_asset "测试消息已发送，但投递记录写入失败" "通道测试：投递记录写失败回执词条（audit165 H07-P3-03）"
check_asset "Threat intelligence lists updated" "集群同步审计明细：威胁库段英文词条（audit165 S04-P3-01）"
check_bin "notify.testDeliveryRecordFailed" "通道测试：投递记录写失败稳定键（audit165 H07-P3-03）"
check_bin "audit.syncedThreatUpdated" "集群同步审计明细：威胁库段键（audit165 S04-P3-01）"
check_bin "DisconnectMCPSession query session" "断开 MCP 会话预查询走统一分判（audit165 H06-P3-01）"
check_bin "目录外事件已丢弃" "主端丢弃目录外集群事件的留痕日志（audit165 LINKCLUSTER-P3-01）"
check_bin "DELETE FROM notification_daily WHERE user_id = ?" "删除用户连带清理日报配置（audit165 B06-P3-01）"
# 2026-12-04 界面批（DESIGN_SPEC §27.40）：选串=产线构建幸存的字面量（i18n 键名、
# API 查询参数名、CSS 声明、Go 函数名）。
check_asset "scopeHintSuspicion" "自动封禁口径说明按组各归字段（DS-IN-17）"
check_asset "with_location" "当前封禁列表按需带归属地（DS-TB-25）"
check_bin "enrichIPLocationOfEntry" "名单条目归属地富化，CIDR 取掩码前地址（DS-TB-25）"
check_asset "overflow-wrap:anywhere" "键值详情长值在单元格内折行（DS-DG-8）"
# v2.5.1 界面批（DESIGN_SPEC §27.48–§27.54，2026-12-20 用户裁定）：选串=产线构建
# 幸存的字面量（模板静态类名、用户可见文案、路由登记）。
check_asset "privacy-point-title" "隐私确认弹框：要点两列 + 字段明细（DS-DG-12）"
check_asset "按规模填入下方各条件的推荐值" "CC 防护推荐配置（DS-CC-5）"
check_asset "Leave it empty for backups uploaded by this node" "云备份下载说明英文词条（DS-IM-9）"
check_asset "Response stage" "处理流程的响应阶段小节（DS-RH-6）"
check_bin "/settings/cloud-backup/download" "云备份下载接口路由登记（DS-IM-9）"
# 2026-12-20 备份与还原统一、界面调整（授权弹框两栏等宽、关闭云服务弹框标签只留状态、
# 威胁数据共享授权文案、策略向导各步骤去分隔线）、镜像依赖钉版：选串=产线构建幸存的
# 字面量（模板静态类名、稳定键、路由、列名、CSS 声明、用户可见文案、二进制 buildinfo）。
check_asset "backup-history-scope-text" "备份与还原：本地与云端两个页签共用历史表（DS-IM-11）"
check_asset "cloudbackup.notFound" "云备份删除：云端没有这份备份时的稳定键（DS-IM-11）"
check_bin "/settings/cloud-backup/:id" "云备份删除接口路由登记（DS-IM-11）"
check_bin "cloud_backup_frequency" "云备份计划列（频率）随迁移落库（DS-IM-11）"
check_asset "grid-template-columns:minmax(280px,1fr) minmax(0,1fr)" "授权弹框两栏等宽"
check_asset "关闭后将停止自动云备份与云端恢复；本地备份不受影响" "关闭云服务弹框：后果写在说明里，标签只留状态"
check_asset "别的节点遇到的攻击来源，也会出现在你可引用的 Lazy 地址库里" "威胁数据共享授权文案重写"
check_asset_absent "settings-region-divider" "策略向导与设置弹框不再画分区分隔线（DS-DG-8）"
check_bin "go1.27.5" "构建工具链 Go 1.27.5（二进制 buildinfo）"
check_bin "golang.org/x/net@v0.64.0" "x/net v0.64.0（二进制 buildinfo）"
check_bin "modernc.org/sqlite@v1.64.0" "内嵌 SQLite 引擎 v1.64.0（二进制 buildinfo）"
# 2026-12-21 起的能力与修复（按钮触发的在线升级与签名目录、节点升级入口、任务合并与
# 场景分组、自动封禁严格档与从节点证据、认证网关与 TCP 绑定写门、默认订阅标识、目录
# 剔除不可解析条目）：选串=产线构建幸存的字面量（用户可见文案、模板静态类名、
# 环境变量名、JSON 键、日志文本）。
check_asset "升级到此版本" "检查升级弹框：按通道列出可选版本与升级结论"
check_asset "未通过验签" "检查升级弹框：清单未通过验签的版本不给在线升级"
check_asset "升级版本" "集群节点列表的应用版本列与升级入口"
check_asset "tm-category-tabs" "任务监控按场景分组（分类页签）"
check_asset "光可疑不会封" "自动封禁新增严格档（证据分层）"
check_asset "认证网关地址端口须为 1-65535" "认证网关端口与身份头名写门校验"
check_asset "该策略含 TCP 不支持的能力" "TCP 绑定不支持能力的拒绝原因走稳定键"
check_asset "默认订阅中" "默认订阅事件显示标识"
check_bin "LAZYSOFT_CATALOG_URL" "版本目录地址可指向内网镜像"
check_bin "autoban_evidence_truncated" "从节点自动封禁证据按批上报（截断标记键）"
check_bin "运行态巡检" "配置漂移看门狗并入运行参数热刷新"
check_bin "请求面清扫" "两个 60 秒清扫任务合并"
check_bin "官网版本目录条目版本不可解析" "官网版本目录剔除不可解析条目并留痕"
# 2026-12-25 起（OIDC 登录限制、强制安全任务的停止守卫、到期检查归位、外部库更新后的
# 策略对账、登录页动态背景、任务监控 24 小时图）：选串=产线构建幸存的字面量（模板静态
# 类名、词条键与文案、JSON 键、稳定键、日志文本）。
check_asset "oidc-body" "OIDC 设置弹框：主开关在表单之外的包裹层"
check_asset "oidcLoginRestriction" "OIDC 登录限制：名单表单词条键"
check_asset "允许全体" "OIDC 登录限制：允许全体开关词条"
check_asset "auth.oidcFirstLoginMasterOnly" "OIDC 首次登录须在主节点：回调页映射键"
check_bin "auth.oidcFirstLoginMasterOnly" "OIDC 首次登录须在主节点：后端稳定键"
check_bin "denied_email_domains" "OIDC 登录限制：拒绝邮箱域（后端 json tag）"
check_asset "OIDC 新用户待启用" "OIDC 新用户待启用通知事件词条"
check_bin "auth.oidc_user_pending" "OIDC 新用户待启用通知事件类型"
check_asset "mandatory_safety" "强制安全任务：调度开关与重启按钮禁用的依据字段"
check_bin "system.taskMandatorySafety" "强制安全任务：关调度 / 停止 / 重启统一拒绝键"
check_bin "授权到期检查与 API 密钥临期预警" "授权到期检查并入运行态巡检的启动行"
check_bin "手动证书到期巡检未完成" "证书到期类子步骤挂证书签发泵"
check_asset "policy-stale-tag" "策略列表：规则库更新后的失效选择标记"
check_bin "crs_stale_selections" "规则库更新后的失效选择标记（后端 json tag）"
check_bin "地域规则引用的条目已不在当前地址库" "地址库更新后的地域策略对账留痕"
check_bin "该部分保护不再生效，排除的规则恢复拦截" "规则库更新后的策略对账留痕"
check_asset "login-sweep" "登录页动态背景：流光层"
check_asset "lineStyle:{width:0}" "任务监控 24 小时图：失败序列只画面积不描边"
# 特征串选串规则：只允许产线构建幸存的字面量（API JSON 键、用户可见文案）；
# 压缩混淆会改写局部标识符（todayDetectedSplit/heatLegendTicks 即误选例）。
# 批次身份由 build-info.json 的 commit 字段承载（必须=本批次 commit）。

# 构建戳必须存在且非空（stale dist 探测：无 build-info = dist 未随批次重建）
if docker exec "$CONTAINER" sh -c 'test -s /app/ui/build-info.json'; then
  echo "  ✓ build-info.json 在场: $(docker exec "$CONTAINER" cat /app/ui/build-info.json | head -c 120)"
  # commit 必须等于期望提交（旧脚本只确认文件存在/非空：旧 dist 或错批次
  # 产物同样「在场」，R-17 批次身份核验形同虚设）。比较 12 位短 hash。
  ACTUAL_COMMIT="$(docker exec "$CONTAINER" cat /app/ui/build-info.json 2>/dev/null \
    | grep -o '"commit"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | grep -o '[0-9a-f]\{12\}' | head -1 || true)"
  if [[ -z "$EXPECTED_COMMIT" ]]; then
    echo "  ✗ 无法确定期望 commit（非 git 工作树且未显式传入），无法核对批次身份"; fail=1
  elif [[ "$ACTUAL_COMMIT" != "${EXPECTED_COMMIT:0:12}" ]]; then
    echo "  ✗ build-info commit=${ACTUAL_COMMIT:-MISSING} ≠ 期望 ${EXPECTED_COMMIT:0:12}（dist 非本批次构建）"; fail=1
  else
    echo "  ✓ build-info commit == ${EXPECTED_COMMIT:0:12}"
  fi
else
  echo "  ✗ build-info.json 缺失（dist 疑似过期/未构建）"; fail=1
fi

exit "$fail"
