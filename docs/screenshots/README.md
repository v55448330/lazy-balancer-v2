# docs/screenshots — README 截图清单

本目录存放 `README.md` / `README.en.md` 引用的界面截图。两份 README 引用的截图与本清单**一一对应**：改名、增删截图时必须同步修改三处（两份 README + 本清单）。

## 统一规格

- **来源**：用当前代码构建的镜像起**隔离空实例**（全新数据卷），只灌占位数据后截取——截图里不出现任何真实部署的数据；
- **窗口**：1920×1080，浏览器 100% 缩放，浅色主题；页面内容超出一屏时滚动到该页的主体区域再截；
- **格式**：`.webp`（质量 88），宽度 1920；
- **语言**：中文界面截图（README.en.md 复用同一批图）；
- **页面就绪后再截**：等页面数据加载完成（骨架屏 / 加载态消失），不留 toast / 弹框；
- **脱敏**（两道：数据本身即占位值；截图前再做一遍 DOM 级文本替换）：
  - 域名 → `app.example.com`
  - 内网 IP → `10.0.0.x`
  - 节点主机名 / 节点名 → `lb-node-01` / `lb-node-02`
  - 邮箱 → `admin@example.com`
- **不得出现**：真实域名、公网 IP、证书私钥、授权密钥（`LBPRO-…`）、API Key（`lb_sk_…`）、JWT、真实用户邮箱、容器主机名。

## 清单

| # | 文件名 | 页面（侧边栏菜单路径） | 截取范围 | 页面上的占位数据 |
|---|---|---|---|---|
| 1 | `dashboard.webp` | 仪表盘 | 关键指标卡 + 系统资源 + 流量监控 + 负载均衡规则表头 | 一条规则产生的少量流量 |
| 2 | `rules.webp` | 负载均衡 | 规则列表整页，含一条启用的 HTTPS 规则 | 域名 app.example.com；手动证书 |
| 3 | `security-policies.webp` | 安全防护 › 安全策略 | 「阶段 3 · 内容防护」页签 | 一条策略关联 1 条规则、24h 触发 54 |
| 4 | `security-events.webp` | 安全防护 › 事件日志 | 事件列表首屏 | 对占位站点发起的扫描 / SQL 注入 / XSS 等拦截记录 |
| 5 | `rule-sets.webp` | 安全防护 › 规则集 | 规则库卡片整页 | 各库的空库初始状态 |
| 6 | `certificates.webp` | 系统设置 › 免费证书 | ACME 设置 + CA 提供商 + DNS 提供商配置 | DNS 提供商为空 |
| 7 | `cluster.webp` | 系统设置 › 集群管理 | 节点列表（主节点 + 1 从节点） | 从节点 lb-node-02，地址 10.0.0.x |
| 8 | `tasks.webp` | 系统设置 › 任务监控 | 任务列表（按场景分组，运行状态列可见） | 28 个任务族的初始状态 |

## 复现步骤

1. 用当前代码构建镜像，按 README「Docker Desktop」命令起两个隔离实例（主 / 从），各自 `POST /api/v1/auth/setup` 建管理员；
2. 主节点：建一条 `app.example.com` 规则（上游随意），`POST /security/policies/apply-defaults` 建默认策略，把规则关联到「手动黑名单」「WAF 请求防护」「基础响应安全头」；对规则发一批攻击请求产生事件；从节点 `POST /cluster/mode` 加入并在主节点审批；
3. 浏览器 1920×1080 登录主节点，切到中文，按清单逐页截图，截图前做 DOM 级文本替换。

## 核对口径

README 引用的截图 = 本清单条目，当前应恰好 8 个：

```bash
grep -o 'docs/screenshots/[a-z-]*\.webp' README.md | sort -u
grep -o 'docs/screenshots/[a-z-]*\.webp' README.en.md | sort -u
ls *.webp
```

三者应完全一致。
