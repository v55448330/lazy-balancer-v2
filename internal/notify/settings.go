package notify

// 通知中心管理设置 KV 存取（notify_settings 表：key/value；键清单见键常量）。
// 写入入口=handlers 通知设置端点（管理员）；读取方=本包连接器/聚合器与
// handlers 设置聚合。

import (
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"lazy-balancer-v2/internal/db"
)

// 设置键（notify_settings.key）。secret 类值仅落库，REST 响应只回「已配置」布尔。
const (
	KeySMTPHost         = "notify.smtp_host"
	KeySMTPPort         = "notify.smtp_port"
	KeySMTPUser         = "notify.smtp_user"
	KeySMTPPass         = "notify.smtp_pass"
	KeySMTPFrom         = "notify.smtp_from"
	KeySMTPTLS          = "notify.smtp_tls"      // TLS 启用（缺省启用；"0"=明文 SMTP）
	KeySMTPInsecure     = "notify.smtp_insecure" // 忽略证书校验（"1"=跳过，自签证书场景）
	KeyMCPEnabled       = "notify.mcp_enabled"
	KeyAPIEnabled       = "notify.api_enabled" // REST API 密钥接入全局开关（与 MCP 对称；缺省启用）
	KeyAttackWarnAt     = "notify.attack_warn_at"
	KeyAttackCriticalAt = "notify.attack_critical_at"
	KeyAttackInfoAt     = "notify.attack_info_at"
)

// GetSetting 取单键值（未配置/库不可用返回空串）。
func GetSetting(key string) string {
	if db.DB == nil {
		return ""
	}
	var v string
	if err := db.DB.QueryRow(`SELECT value FROM notify_settings WHERE key=?`, key).Scan(&v); err != nil {
		return ""
	}
	return openSecretSetting(key, v)
}

// openSecretSetting 敏感键解密（遗留明文透传）；解密失败留痕并返回空串
// （视为未配置，不崩溃；fail-loud 经 WARN 日志 + 发送侧认证失败暴露）。
func openSecretSetting(key, stored string) string {
	if !isSecretSettingKey(key) {
		return stored
	}
	plain, err := OpenSecret(stored)
	if err != nil {
		log.Printf("WARN: notify 凭据 %s 解密失败（视为未配置）: %v", key, err)
		return ""
	}
	return plain
}

// GetSettings 批量取键值（返回存在的键；库不可用返回空映射）。
func GetSettings(keys ...string) map[string]string {
	out := map[string]string{}
	if db.DB == nil || len(keys) == 0 {
		return out
	}
	rows, err := db.DB.Query(`SELECT key, value FROM notify_settings WHERE key IN (`+placeholders(len(keys))+`)`, toArgs(keys)...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		out[k] = openSecretSetting(k, v)
	}
	return out
}

// SetSettings 批量写入（事务 UPSERT；空串=清除配置）。
func SetSettings(kv map[string]string) error {
	if db.DB == nil {
		return errors.New("数据库不可用")
	}
	tx, err := db.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range kv {
		if isSecretSettingKey(k) {
			sealed, err := SealSecret(v)
			if err != nil {
				return fmt.Errorf("凭据 %s 加密失败: %w", k, err)
			}
			v = sealed
		}
		if _, err := tx.Exec(`INSERT INTO notify_settings (key, value) VALUES (?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func placeholders(n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('?')
	}
	return b.String()
}

func toArgs(keys []string) []any {
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = k
	}
	return out
}

// MCPEnabled MCP 推送通道全局开关（notify.mcp_enabled，'1'=开）。显示与执行
// 的同一单源：GET /notification/settings 显示侧直接读本函数，执行侧
// mcpserver.MCPSwitchEnabled 委托本函数——两侧必须对同一键给出同值。表/行
// 缺失或读失败按启用（全新库出厂稳态=启用；开关是便利层，故障不得让面板
// 谎报「已停用」而 /mcp 实际放行）。命中行时仅 '1' 启用（'0'/异常字符串
// 一律停用，与写侧只落 '1'/'0' 对称，避免意外值 fail-open）。
func MCPEnabled() bool {
	if db.DB == nil {
		return true
	}
	var value string
	if err := db.DB.QueryRow(`SELECT value FROM notify_settings WHERE key=?`, KeyMCPEnabled).Scan(&value); err != nil {
		return true
	}
	return value == "1"
}

// APIEnabled REST API 密钥接入全局开关（notify.api_enabled，'1'=开；
// 缺行/读失败按启用——与 MCPEnabled 同为缺行启用语义，停用只影响 API Key
// 认证的 REST 请求，JWT 面板会话不受影响）。
func APIEnabled() bool {
	v := GetSetting(KeyAPIEnabled)
	return v == "" || v == "1"
}

// BlockedThresholdsAll 拦截聚合三档阈值（窗末判级：count < infoAt 不发布、
// infoAt≤count<warnAt → info、warnAt≤count<criticalAt → warn、
// count≥criticalAt → critical）。带 info 键的配置按三档严格递增校验
// （1 ≤ info < warn < critical），非法整体回落内置默认 10/50/200——阈值失效
// 不得让告警静默消失或全部升级；拒绝而非静默抬升（写侧同口径校验，GET 回读
// 与保存值必须一致）。
func BlockedThresholdsAll() (infoAt, warnAt, criticalAt int) {
	m := GetSettings(KeyAttackInfoAt, KeyAttackWarnAt, KeyAttackCriticalAt)
	if _, hasInfo := m[KeyAttackInfoAt]; !hasInfo {
		// 两档口径时代落库的配置（无 info 键）：保持原语义——info 档=内置
		// 起点，warn 沿用旧下限（≥ 起点，允许等于：窗末按已达最高级别判级，
		// 与旧版「第 10 次同时达 info/warn」等价）。不得按新口径把 warn=10
		// 判非法而整体回落 50/200，那会把存量部署的警告阈值静默抬高。
		infoAt, warnAt, criticalAt = blockedInfoAt, blockedWarnAt, blockedCriticalAt
		if w, err := strconv.Atoi(m[KeyAttackWarnAt]); err == nil && w > 0 {
			warnAt = w
		}
		if c, err := strconv.Atoi(m[KeyAttackCriticalAt]); err == nil && c > 0 {
			criticalAt = c
		}
		if warnAt < MinBlockedWarnAt {
			warnAt = MinBlockedWarnAt
		}
		if criticalAt <= warnAt {
			return blockedInfoAt, blockedWarnAt, blockedCriticalAt
		}
		return infoAt, warnAt, criticalAt
	}
	// 起始=内置默认；带 info 键的配置数字照单全收后三档整体校验严格递增
	// ——存量脏值（0/负数/倒挂）不做逐键抬升，整体回落内置默认。
	infoAt, warnAt, criticalAt = blockedInfoAt, blockedWarnAt, blockedCriticalAt
	if v, err := strconv.Atoi(m[KeyAttackInfoAt]); err == nil {
		infoAt = v
	}
	if w, err := strconv.Atoi(m[KeyAttackWarnAt]); err == nil {
		warnAt = w
	}
	if c, err := strconv.Atoi(m[KeyAttackCriticalAt]); err == nil {
		criticalAt = c
	}
	if infoAt < MinBlockedInfoAt || warnAt <= infoAt || criticalAt <= warnAt {
		return blockedInfoAt, blockedWarnAt, blockedCriticalAt
	}
	return infoAt, warnAt, criticalAt
}
