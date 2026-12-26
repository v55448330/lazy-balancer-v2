package appupgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// last-check.json 持久化最近一次「检查升级」的结论，供面板「版本检查」行显示上次
// 检查的时间与结论。只有检查本身到达结论才落盘（最新 / 有新版本两种都写）；检查
// 失败（目录取不到等）不写、不改动已有文件；主节点替从节点检查（OptionsFor）不落盘。
const lastCheckFile = "last-check.json"

// LastCheck.Result 的取值。语言无关标识，一经发布不得改：前端按它映射文案与色调。
const (
	LastCheckResultLatest    = "latest"
	LastCheckResultAvailable = "available"
)

// LastCheck is the language-neutral record of the most recent successful version
// check. Versions are the upgradeable ones found at check time, empty per channel
// when none was found; the panel re-compares them against the running version.
type LastCheck struct {
	CheckedAt      string `json:"checked_at"`
	Result         string `json:"result"`
	StableVersion  string `json:"stable_version"`
	BetaVersion    string `json:"beta_version"`
	CurrentVersion string `json:"current_version"`
}

// recordLastCheck 落盘一次检查结论；写失败只告警，不影响检查结果本身。
func (s *Service) recordLastCheck(record LastCheck) {
	raw, err := json.Marshal(record)
	if err != nil {
		catalogWarnLog("版本检查结论序列化失败: %v", err)
		return
	}
	if err := writeAtomic(filepath.Join(s.root, lastCheckFile), raw); err != nil {
		catalogWarnLog("版本检查结论落盘失败: %v", err)
	}
}

// LastCheck 读取最近一次检查结论；没有记录返回零值与 ok=false，文件损坏按不存在
// 处理并记告警（保留现场，不替用户删文件）。
func (s *Service) LastCheck() (LastCheck, bool) {
	raw, err := os.ReadFile(filepath.Join(s.root, lastCheckFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			catalogWarnLog("版本检查结论读取失败: %v", err)
		}
		return LastCheck{}, false
	}
	var record LastCheck
	if err := json.Unmarshal(raw, &record); err != nil {
		catalogWarnLog("版本检查结论损坏，按尚未检查处理: %v", err)
		return LastCheck{}, false
	}
	return record, true
}
