package i18n

// 应用升级的结构化状态键、预检检查项与终态原因。后端只登记中文母本；
// 英文由 web/src/locales/apiMessages.en.json 提供，生成表由脚本同步。
func init() {
	// 主节点面板替从节点检查/启动升级，以及从节点接收升级工单时的稳定键。
	Register("cluster.nodeUpgradeOptionNotFound", "所选版本不在该节点的可选范围内，请重新检查后选择")
	Register("cluster.nodeVersionUnknown", "该节点尚未上报应用版本，请等它完成一轮同步后再检查")
	Register("cluster.nodeUpgradeFactsReadFailed", "读取该节点上报的版本与升级状态失败")
	Register("cluster.upgradeManifestRequired", "升级请求缺少签名清单")
	Register("cluster.upgradeNodeNotFound", "目标节点不存在（可能已被删除），请刷新节点列表后重试")
	Register("cluster.upgradeQueued", "升级已排队，目标版本 %s")
	Register("upgrade.checkRuntimeShape", "当前部署方式支持自动升级")
	Register("upgrade.checkSignedManifest", "版本清单签名验证通过")
	Register("upgrade.checkNewerVersion", "目标版本高于当前版本")
	Register("upgrade.checkSingleJob", "没有其他升级在途")
	Register("upgrade.checkManagementPort", "维护页仅使用节点的管理端口")
	Register("upgrade.checkWritableSpace", "备份目录可写且空间满足预检")
	Register("upgrade.downtimeNotice", "升级存在短暂中断")
	Register("upgrade.hostHelperRequired", "需要主机一次性更新器")
	Register("upgrade.noNewerVersion", "当前已是最新版本")
	Register("upgrade.active", "已有升级在途")
	Register("upgrade.planNotFound", "升级计划不存在或已失效")
	Register("upgrade.preflightInvalid", "升级前检查已失效，请重新检查并确认目标版本")
	Register("upgrade.manifestSignatureInvalid", "版本清单验签失败")
	Register("upgrade.manifestInvalid", "版本清单或镜像摘要无效")
	Register("upgrade.requestInvalid", "升级请求无效")
	Register("upgrade.storageUnavailable", "升级状态目录不可用")
	Register("upgrade.backupInvalid", "一致性备份创建或校验失败")
	Register("upgrade.catalogUnavailable", "暂时无法获取版本信息")
	Register("upgrade.updaterUnavailable", "主机更新器不可用")
	Register("upgrade.dockerUnavailable", "镜像拉取或容器操作失败")
	Register("upgrade.imageDigestMismatch", "本地镜像与签名摘要不符")
	Register("upgrade.healthGateFailed", "新版本健康门禁失败，已回滚原版本；请检查启动健康状态后重新预检")
	Register("upgrade.rollbackFailed", "自动回滚失败；请按主机恢复说明检查原容器与维护端口，不要重复执行请求")
	Register("upgrade.unavailable", "升级服务暂不可用")
}
