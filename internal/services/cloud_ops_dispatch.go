package services

// 云控新指令路由：CloudOpsHost 可选能力断言 + 配置写指令的主节点强校验。
// 错误信息以稳定 key 开头（如 config_write_master_only），不拼面向界面的中文长句。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"lazy-balancer-v2/internal/db"
)

var errConfigWriteMasterOnly = errors.New("config_write_master_only")

func requireCloudMasterWrite() error {
	database := db.GetDB()
	if database == nil {
		return fmt.Errorf("%w: database unavailable", errConfigWriteMasterOnly)
	}
	isMaster, err := RoleOf(context.Background(), database)
	if err != nil {
		return fmt.Errorf("%w: %v", errConfigWriteMasterOnly, err)
	}
	if !isMaster {
		return errConfigWriteMasterOnly
	}
	return nil
}

func executeCloudOpsCommand(commandType string, payload json.RawMessage) (any, func(), error) {
	ops, ok := currentCloudCommandHost().(CloudOpsHost)
	if !ok || ops == nil {
		return nil, nil, fmt.Errorf("%s: not supported by this host", commandType)
	}
	switch commandType {
	case "sync_ip_list":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		out, err := ops.SyncIPListTarget(payload)
		return out, nil, err
	case "apply_security_policy":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		out, err := ops.ApplySecurityPolicy(payload)
		return out, nil, err
	case "proxy_rule_action":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		out, err := ops.ProxyRuleAction(payload)
		return out, nil, err
	case "cert_action":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		out, err := ops.CertAction(payload)
		return out, nil, err
	case "run_cloud_backup":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		out, err := ops.RunCloudBackupNow(payload)
		return out, nil, err
	case "preview_cloud_backup":
		pv, ok := ops.(CloudBackupPreviewOpsHost)
		if !ok || pv == nil {
			return nil, nil, fmt.Errorf("%s: not supported by this host", commandType)
		}
		out, err := pv.PreviewCloudBackup(payload)
		return out, nil, err
	case "precheck_security_policy":
		out, err := ops.PrecheckSecurityPolicy(payload)
		return out, nil, err
	}
	return nil, nil, fmt.Errorf("unsupported cloud ops command %q", commandType)
}
