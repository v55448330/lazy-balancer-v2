package handlers

import (
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 专业版节点的备份携带 Lazy 地址库两级名单行（system=1）。导入校验的内置
// 名单名称白名单此前只含威胁名单、自动封禁与爬虫名单——商业名单缺席，导致
// 专业版节点自己做的备份在任何节点都无法导入（400「内置名单名称不受支持」）。
// 判别性：白名单不含商业名单时，下面的用例对旧实现失败。

// Given 备份里带 Lazy 地址库两级名单行（system=1，名称 = 商业名单注册表名）
// When 导入初检
// Then 通过（不得以「内置名单名称不受支持」拒绝）
func TestImportBackup_acceptsCommercialAddressListRows(t *testing.T) {
	for _, seed := range db.CommercialSystemLists() {
		rows := []map[string]any{{
			"id": 931, "name": seed.Name, "system": 1,
			"category": "恶意 IP", "entries": `[{"value":"198.51.100.10","remark":""}]`,
		}}
		if err := validateImportedSystemIPLists(rows); err != nil {
			t.Fatalf("Lazy 地址库名单行 %q 被导入初检拒绝: %v", seed.Name, err)
		}
	}
}

// Given 备份里带一个不在任何播种注册表里的 system=1 名单行
// When 导入初检
// Then 仍然 400 拒绝并点名（放开商业名单不得顺手放开任意内置行）
func TestImportBackup_stillRejectsUnknownSystemListRows(t *testing.T) {
	rows := []map[string]any{{
		"id": 932, "name": "LazySoft 托管威胁情报库（一级）", "system": 1,
		"category": "恶意 IP", "entries": `[]`,
	}}
	err := validateImportedSystemIPLists(rows)
	if err == nil {
		t.Fatal("未登记的 system=1 名单行必须被拒绝")
	}
	if !strings.Contains(err.Error(), "不受支持") {
		t.Fatalf("拒绝原因应点名「不受支持」，实际: %v", err)
	}
	for _, name := range []string{"伪造的内置名单", "自动封禁名单（假）"} {
		if err := validateImportedSystemIPLists([]map[string]any{{"id": 933, "name": name, "system": 1, "entries": `[]`}}); err == nil {
			t.Errorf("伪造的内置名单 %q 不应通过导入初检", name)
		}
	}
}

// 用户自建名单（system=0）不受内置名称白名单约束：与内置名单同名的用户行
// 由后续的占名处理负责，不在初检里拒绝。
func TestImportBackup_userRowsAreNotSubjectToTheSystemListWhitelist(t *testing.T) {
	rows := []map[string]any{{
		"id": 934, "name": "我自己建的名单", "system": 0,
		"category": "其他", "entries": `[]`,
	}}
	if err := validateImportedSystemIPLists(rows); err != nil {
		t.Fatalf("用户名单行不应被内置名称白名单拒绝: %v", err)
	}
}
