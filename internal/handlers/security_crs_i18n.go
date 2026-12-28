package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// GetCRSI18nZh 返回节点已缓存的云端中文规则标题快照（内置表由前端本地兜底）。
// 非阻塞触发后台节流刷新，接口本身恒快速 200 返回当前缓存。
func (h *Handlers) GetCRSI18nZh(c *gin.Context) {
	ver := services.CachedCRSI18nVersion()
	services.MaybeRefreshCRSI18nZhAsync(ver)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"crs_version": ver,
		"messages":    services.CachedCRSI18nZh(),
	}})
}
