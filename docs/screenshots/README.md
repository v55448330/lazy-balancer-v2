# docs/screenshots — README 截图清单

本目录存放 `README.md` / `README.en.md` 引用的界面截图，全部来自**官网**（`lazy-balancer-site` 仓库的 `assets/shot-*`），
文件名与官网保持一致。两份 README 引用的截图与本清单一一对应：改名、增删截图时同步三处（两份 README + 本清单），
并从官网仓复制同名文件，不在本目录单独制图。

## 统一规格（由官网仓维护）

- **来源**：官网截图，官网与 README 共用同一批文件——用当前提交构建的实例截取，截图前做一遍 DOM 级文本替换（人名、域名、邮箱、公网 IP 替换为示例值），逐张核对无敏感内容；
- **窗口**：3200×2000（视口 1600×1000、像素密度 2），浏览器 100% 缩放，浅色主题，中文界面（`README.en.md` 复用同一批图）；
  表格列多、1600 宽度下会被卡片右缘裁切的页面（规则集）改用视口 1920×1200、像素密度 5/3，输出尺寸不变；
- **格式**：`.webp`（质量 88），个别标注图为 `.png`；
- **不得出现**：真实域名、公网 IP、证书私钥、授权密钥（`LBPRO-…`）、API Key（`lb_sk_…`）、JWT、真实用户邮箱、容器主机名。

## 清单

顶部首图（宽 920）：

| # | 文件名 | 页面 |
|---|---|---|
| 1 | `shot-threat.webp` | 安全威胁大屏 |

图集（两列，宽 440，按功能域排序）：

| # | 文件名 | 页面 |
|---|---|---|
| 2 | `shot-dashboard.webp` | 仪表盘 |
| 3 | `shot-overview.webp` | 安全防护 › 安全总览 |
| 4 | `shot-policies.webp` | 安全防护 › 安全策略 |
| 5 | `shot-ruleset.webp` | 安全防护 › 规则集 |
| 6 | `shot-customrule.png` | 自定义规则编辑 |
| 7 | `shot-events.webp` | 安全防护 › 事件日志 |
| 8 | `shot-blockpages.webp` | 拦截页面管理与拦截效果 |
| 9 | `shot-rules.webp` | 负载均衡规则 |
| 10 | `shot-flow.webp` | 规则「处理流程」弹框 |
| 11 | `shot-certs.webp` | 系统设置 › 免费证书 |
| 12 | `shot-cluster.webp` | 系统设置 › 集群管理 |
| 13 | `shot-users.webp` | 系统设置 › 用户认证 |
| 14 | `shot-auditlog.webp` | 操作日志 |
| 15 | `shot-login.webp` | 登录页 |
| 16 | `shot-geo.png` | 地域拦截配置 |
| 17 | `shot-quickip.png` | 事件日志 IP 快捷处置弹框 |
| 18 | `shot-doc-iplist.webp` | IP 名单编辑 |
| 19 | `shot-doc-ruleset.webp` | 规则库 |
| 20 | `shot-doc-threat.webp` | 威胁情报库更新 |
| 21 | `shot-doc-trustedproxy.webp` | 受信代理 |

## 更新步骤

1. 官网仓更新截图后，把同名文件复制到本目录；
2. 核对两份 README 的引用与本清单（增删截图时同步三处）；
3. 跑下面的核对命令。

## 核对口径

README 引用的截图 = 本清单条目 = 目录内图片，当前应恰好 21 个：

```bash
grep -o 'docs/screenshots/shot-[a-z-]*\.\(webp\|png\)' README.md | sort -u | wc -l
grep -o 'docs/screenshots/shot-[a-z-]*\.\(webp\|png\)' README.en.md | sort -u | wc -l
ls shot-*.webp shot-*.png | wc -l
```

三个数字都应是 21。
