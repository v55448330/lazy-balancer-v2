package middleware

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/services"
)

func readOnlyGuard(database *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		routePath := c.FullPath()
		if routePath == "" {
			routePath = path
		}
		// 写方法判定收敛至包级 writeMethods
		// （middleware.go）——与原 switch 四形态同义集合。
		if !writeMethods[c.Request.Method] {
			c.Next()
			return
		}
		if services.IsReadOnlyWriteRoute(c.Request.Method, routePath) {
			c.Next()
			return
		}
		// 角色读取单源（COALESCE 兜底语义在 services.RoleOf 内；读失败
		// 仍按 500 fail-closed，与写闸原语义一致）。
		isMaster, err := services.RoleOf(c.Request.Context(), database)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, apimsg.Envelope(500, "cluster.roleQueryFailed"))
			return
		}
		if !isMaster {
			// 从节点仅放行集群管理与认证路径
			if isReadOnlyGuardWhitelisted(path) {
				c.Next()
				return
			}
			recordAuthenticationRejection(c, "slave_write_denied")
			c.AbortWithStatusJSON(http.StatusForbidden, apimsg.Envelope(403, "cluster.slaveReadOnly"))
			return
		}
		if c.GetString("role") != "admin" {
			// 主节点非管理员仅放行自管理：个人资料、自己的 API 密钥、用户管理页的
			// 本人编辑/重置密码（重置语义，无当前密码），以及自己的通知事件
			// （订阅 / 规则 / 日报 / 重发——属主校验在各 handler）。
			if isSelfServicePath(path) || isSelfServiceUserWrite(c) ||
				isNotificationSelfServiceWrite(c.Request.Method, routePath) {
				c.Next()
				return
			}
			recordAuthenticationRejection(c, "non_admin_write_denied")
			c.AbortWithStatusJSON(http.StatusForbidden, apimsg.Envelope(403, "system.nonAdminReadOnly"))
			return
		}
		c.Next()
	}
}

func isReadOnlyGuardWhitelisted(path string) bool {
	// verify-step 入白名单——MFA 写守卫开启的
	// 从节点 JWT 用户此前 428(需验码)↔403(verify-step 被只读拒)互封,
	// promote/forget-pins 补救通道不可达;verify-step 仅写非同步簿记列
	// (users 触发器 OF 列表不含 mfa_last_timestep),从节点本地执行无
	// 同步副作用,与 /auth/logout 同理放行。
	// login 公开路由、logout 挂 v1 级，当前均不经
	// 本守卫（仅 admin/business 组级）——两条目为挪组防御（若日后路由
	// 挪入组级，白名单仍须放行，对齐 middleware.go mfaStepUpGuard 同款
	// 防御性豁免）。
	return path == "/api/v1/license/cloud-opt-in" ||
		path == "/api/v1/auth/login" ||
		path == "/api/v1/auth/logout" ||
		path == "/api/v1/auth/mfa/verify-step" ||
		// 原「path == /api/v1/cluster 精确匹配」已删——
		// 生产路由面无精确注册（全部经 /cluster/ 前缀分支覆盖），永假死分支。
		strings.HasPrefix(path, "/api/v1/cluster/")
}

// isSelfServicePath 是主节点上非管理员用户可自助维护资源的路径
// isSelfServiceUserWrite 报告当前写请求是否为「用户管理页本人行」操作：
// PUT /api/v1/users/<自己的 id> 或 POST /api/v1/users/<自己的 id>/reset-password。
// 方法必须显式限定——不能只依赖「当前没有 POST/DELETE /api/v1/users/<id> 路由」
// 这条隐式前提（新增自助/管理路由时会把别的语义误判成自助写）。
// 只接受数字 id，不接受 :id 模板——工具可见性枚举（按路由模板）不会因此把
// update_user 暴露给非管理员。
func isSelfServiceUserWrite(c *gin.Context) bool {
	path := strings.TrimPrefix(c.Request.URL.Path, "/api/v1/users/")
	if path == c.Request.URL.Path {
		// 前缀不匹配（TrimPrefix 原样返回）：不是用户资源路径。
		return false
	}
	if i := strings.IndexByte(path, '/'); i >= 0 {
		if path[i:] != "/reset-password" || c.Request.Method != http.MethodPost {
			return false
		}
		path = path[:i]
	} else if c.Request.Method != http.MethodPut {
		return false
	}
	_, self := selfServiceUserTarget(c, path)
	return self
}

func isSelfServicePath(path string) bool {
	return path == "/api/v1/users/me" ||
		path == "/api/v1/users/me/api-keys" ||
		strings.HasPrefix(path, "/api/v1/users/me/api-keys/") ||
		// MFA 自助端点（setup/activate/disable/recovery-codes/
		// verify-step）——仅操作调用者本人第二因子，与 /users/me 同属自助维护，
		// 此前漏白名单致非 admin 用户 403（UI 却对全体展示卡片）。
		strings.HasPrefix(path, "/api/v1/auth/mfa/") ||
		// logout 属自助语义。当前路由注册于 v1 组
		// 不经本守卫(行为已正确),此处收录为防御性对齐——未来若挪入
		// business 组,非管理员登出不因守卫误拒(与从节点白名单 :69 同理)。
		path == "/api/v1/auth/logout"
}

// notificationSelfServiceWrites 是通知中心「管理自己的通知及事件」里对非管理员放行的
// 写路由（2026-12-07 用户裁定）：
//   - 事件与日报 7 条（订阅、规则更新与测试、日报保存/预览/测试、重发自己的投递）——
//     只决定「发到用户已有的通道」；
//   - 通道与绑定 9 条（通道的新建/修改/删除/测试、绑定会话的发起与取消、QQ 绑定码、
//     飞书配对的发起与取消）——
//     在出站与凭据防护落地后放开（2026-12-07 第二步）：属主不是管理员的 webhook 通道
//     只能指向公网地址（保存时校验 + 发送时拨号闸，见 notify/outbound_guard.go）；机器人
//     凭据键非管理员不得提交（由保存路径从本人扫码钉入），列表对非管理员属主隐藏；
//     每人通道数有上限；测试与重发按
//     用户限流。
//
// 逐条登记「方法 + 路由模板」而不用前缀：同域的 settings / admin/* /
// daily/trigger 是管理动作（admin 组）。属主校验在各 handler：订阅、日报、重发、
// 通道恒作用于本人；规则更新与测试仅管理员可经 ?user_id 代管。清单与路由表的对应由
// TestNotificationWriteRoutes_areAllClassified 钉住（新增通知写路由必须先归类——
// 通知中心上线时正是漏了这一步，非管理员的保存请求全部 403）。
// 从节点与非管理员只读 Key 不受本表影响：前者仍只读，后者由 apiKeyReadOnlyGuard
// 先行拦下。
var notificationSelfServiceWrites = map[string]struct{}{
	http.MethodPut + " /api/v1/notification/subscriptions":          {},
	http.MethodPost + " /api/v1/notification/deliveries/:id/resend": {},
	http.MethodPost + " /api/v1/notification/rules/:id":             {},
	http.MethodPost + " /api/v1/notification/rules/:id/test":        {},
	http.MethodPut + " /api/v1/notification/daily":                  {},
	http.MethodPost + " /api/v1/notification/daily/preview":         {},
	http.MethodPost + " /api/v1/notification/daily/test":            {},
	http.MethodPost + " /api/v1/notification/channels":              {},
	http.MethodPut + " /api/v1/notification/channels/:id":           {},
	http.MethodDelete + " /api/v1/notification/channels/:id":        {},
	http.MethodPost + " /api/v1/notification/channels/:id/test":     {},
	http.MethodPost + " /api/v1/notification/bind-session":          {},
	http.MethodDelete + " /api/v1/notification/bind-session":        {},
	http.MethodPost + " /api/v1/notification/qq/bind-code":          {},
	http.MethodPost + " /api/v1/notification/feishu/pair":           {},
	http.MethodDelete + " /api/v1/notification/feishu/pair":         {},
}

// isNotificationSelfServiceWrite 报告「方法 + 路由模板」是否属于通知中心的自助写。
func isNotificationSelfServiceWrite(method, routePath string) bool {
	_, ok := notificationSelfServiceWrites[method+" "+routePath]
	return ok
}
