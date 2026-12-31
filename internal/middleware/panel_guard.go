package middleware

// 面板管理端口守卫（后台保护场景落地物的中间件面）：允许地址之外的面板请求
// 403。挂载点在 SetupRouter 最前（Recovery 之后、鉴权之前）——面板 8000 由
// 本路由直服，ClientIP 恒为 RemoteAddr（SetTrustedProxies(nil)），与登录限流/
// API Key 白名单同一源地址口径。判定与形态见 services（security_panelguard.go）：
// 未启用/回环恒放行；观察档（每场景档位覆盖 detection）只记日志放行；
// 拦截档 /api/ 前缀回键化 JSON，其余纯 403 文本。

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/services"
)

func panelGuardMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		snapshot := services.CurrentPanelGuardSnapshot()
		if !snapshot.Enabled {
			c.Next()
			return
		}
		if services.PanelGuardAllows(snapshot, c.Request.RemoteAddr) {
			c.Next()
			return
		}
		if snapshot.Observe {
			// 观察档：名单外来源只记录并放行，不影响访问。
			services.Logf("warn", "面板守卫观察：来源 %s 不在允许名单（仅记录）", c.ClientIP())
			c.Next()
			return
		}
		services.Logf("warn", "面板守卫拦截：来源 %s 不在允许名单", c.ClientIP())
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.AbortWithStatusJSON(http.StatusForbidden, apimsg.Envelope(403, "security.panelGuardBlocked"))
			return
		}
		c.String(http.StatusForbidden, "forbidden")
		c.Abort()
	}
}
