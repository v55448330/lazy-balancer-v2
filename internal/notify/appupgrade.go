package notify

// 应用升级事件（三条）的发布封装：upgrade.succeeded / upgrade.failed /
// upgrade.available。目录模板参数序契约（catalog.go 头注）在构造函数钉死：
//   - succeeded：1=节点 2=升级前版本 3=新版本
//   - failed：  1=节点 2=目标版本 3=原因与后果
//   - available：1=节点 2=版本列表
// 节点标识由调用方传入（本机用 LocalNodeName，主节点替从节点检查用
// SlaveNodeLabel），与正文「节点 %s」一一对应。

import "strings"

// AppUpgradeSucceededEvent 构造升级成功事件（纯函数，便于单测断言级别/字段/正文）。
func AppUpgradeSucceededEvent(node, fromVersion, toVersion string) Event {
	return Event{
		Type:  EvtUpgradeSucceeded,
		Level: LevelInfo,
		Fields: map[string]string{
			"1": node,
			"2": fromVersion,
			"3": toVersion,
		},
	}
}

// AppUpgradeFailedEvent 构造升级失败事件。目标版本取不到时传空串，占位避免
// 正文出现「升级到  失败」的空洞。
func AppUpgradeFailedEvent(node, targetVersion, reason string) Event {
	if strings.TrimSpace(targetVersion) == "" {
		targetVersion = "未知"
	}
	if strings.TrimSpace(reason) == "" {
		reason = "详见升级状态"
	}
	return Event{
		Type:  EvtUpgradeFailed,
		Level: LevelWarn,
		Fields: map[string]string{
			"1": node,
			"2": targetVersion,
			"3": reason,
		},
	}
}

// AppUpgradeAvailableEvent 构造「发现新版本」事件。
func AppUpgradeAvailableEvent(node, options string) Event {
	return Event{
		Type:  EvtUpgradeAvailable,
		Level: LevelInfo,
		Fields: map[string]string{
			"1": node,
			"2": options,
		},
	}
}

// AppUpgradeAvailableOptions 版本列表文案：正式版在前、测试版在后，没有的不列。
func AppUpgradeAvailableOptions(stableVersion, betaVersion string) string {
	parts := make([]string, 0, 2)
	if stableVersion != "" {
		parts = append(parts, "正式版 "+stableVersion)
	}
	if betaVersion != "" {
		parts = append(parts, "测试版 "+betaVersion)
	}
	return strings.Join(parts, "；")
}

// PublishAppUpgradeSucceeded 发布升级成功。
func PublishAppUpgradeSucceeded(node, fromVersion, toVersion string) {
	Publish(AppUpgradeSucceededEvent(node, fromVersion, toVersion))
}

// PublishAppUpgradeFailed 发布升级失败（交接失败与终态失败共用）。
func PublishAppUpgradeFailed(node, targetVersion, reason string) {
	Publish(AppUpgradeFailedEvent(node, targetVersion, reason))
}

// PublishAppUpgradeAvailable 发布「发现新版本」（检查升级给出可选项时）。
func PublishAppUpgradeAvailable(node, options string) {
	Publish(AppUpgradeAvailableEvent(node, options))
}
