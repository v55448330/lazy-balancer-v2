package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

type lazyBuiltinThreatListView struct {
	Name        string `json:"name"`
	ListID      int    `json:"list_id"`
	EntryCount  int    `json:"entry_count"`
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	SyncedAt    string `json:"synced_at"`
}

// ListBuiltinThreatLists GET /security/threat-lists/builtin：策略编辑器读取两个
// Lazy 分级的稳定引用 ID、真实条数与原始版本。列表恒为两项；未安装时 list_id=0，
// 引用名单据 licensed/installed 决定两级名单可选与否而不伪造可引用行——installed
// 同时要求库内有同步状态与本地名单文件（密文信封）在位。blocked_reason 是引用被拦下的
// 原因标识：本地有数据、也有授权，但内存盘未挂载时为 ram_disk_missing，其余为空。
func (h *Handlers) ListBuiltinThreatLists(c *gin.Context) {
	ids, err := loadSystemListIDs()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.builtinThreatListLoadFailed", err))
		return
	}
	feed, err := services.CommercialIPFeedState()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.builtinThreatListLoadFailed", err))
		return
	}
	counts := services.CommercialTierEntryCounts()
	lists := make([]lazyBuiltinThreatListView, 0, 2)
	for i, item := range db.CommercialSystemLists() {
		name := "lazysoft-cloud-tier1"
		if i == 1 {
			name = "lazysoft-cloud-tier2"
		}
		lists = append(lists, lazyBuiltinThreatListView{
			Name: name, ListID: ids[item.Name], EntryCount: counts[item.Name],
			Version: feed.Version, GeneratedAt: feed.GeneratedAt, SyncedAt: feed.SyncedAt,
		})
	}
	status := entitlement.CurrentStatus()
	licensed := entitlement.FeatureEnabled(entitlement.FeatureCommercialIP)
	installed := feed.Version != "" && feed.SyncedAt != "" && services.CommercialIPFeedDataPresent()
	// 有授权、有数据，但内存盘未挂载：名单暂时不能引用——下发语言无关的原因标识，
	// 展示文案归前端词条。
	blockedReason := ""
	switch {
	case licensed && installed && !services.CloudServicesUsable():
		// 有授权、有数据，但本节点关闭了云服务：已安装的地址库不再进入策略。
		blockedReason = services.CommercialAddressBlockedCloudServicesOff
	case licensed && installed && !services.CommercialAddressStorageReady():
		blockedReason = services.CommercialAddressBlockedRAMDiskMissing
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"professional":   status.Active && status.Edition == "pro",
		"licensed":       licensed,
		"installed":      installed,
		"blocked_reason": blockedReason,
		"lists":          lists,
	}})
}
