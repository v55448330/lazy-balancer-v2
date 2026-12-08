package notify

// QQ 通道一律带属主自己绑定的机器人（2026-12-07 用户裁定）：发送不再回退全局凭据。
// 此前通道里没带凭据时用全局那一对发——全局是「第一个绑定的人」定义的，别人在不知情
// 的情况下用它发消息。全局凭据保留（仍参与入站连接枚举与「首 bot」在线态锚点），
// 只是不再用于发送；靠回退发送的存量通道由 pinLegacyQQChannels 在进程启动时
// （Bootstrap，不依赖投递任务是否启用）一次性钉入当前全局凭据，行为不变。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
)

// keyedSendError 发送器在任何请求发出之前就能判定的失败：封闭集合，逐个登记为稳定键。
// Error() 是中文母本（测试回执、通道结果行的原文不变）；SendFailureKey 取键，供投递行
// 落 error_key——前端有键就按界面语言渲染，英文界面的投递记录不出现中文。
type keyedSendError struct{ key string }

func (e keyedSendError) Error() string { return i18n.T(e.key) }

// errQQBotUnbound 通道没带机器人凭据：在任何请求发出之前失败，不回退全局。
var errQQBotUnbound error = keyedSendError{key: "notify.qqBotUnbound"}

// SendFailureKey 发送失败是否带稳定键（通道没带机器人凭据）；普通发送器错误返回空串。
func SendFailureKey(err error) string {
	var keyed keyedSendError
	if errors.As(err, &keyed) {
		return keyed.key
	}
	return ""
}

// qqTargetCredentialPair 通道 target 里的机器人凭据，解码方式与发送侧一致（结构体
// 标签，键不区分大小写）。
func qqTargetCredentialPair(raw string) (appid, secret string) {
	var cfg struct {
		AppID  string `json:"appid"`
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	return cfg.AppID, cfg.Secret
}

// qqCredentialsPaired 凭据是否成对齐全。
func qqCredentialsPaired(appid, secret string) bool {
	return appid != "" && secret != ""
}

// pinLegacyQQChannels 存量 QQ 通道的凭据迁移。进程启动时调用（Bootstrap）；幂等。两件事：
//   - 钉入：靠全局回退发送的行（凭据不成对——缺任一半都整体钉入：留下不配套的 appid
//   - 全局 secret 会鉴权失败）钉上当时的全局凭据；
//   - 修复：通道里的 secret 是密文（enc:v1:）的行解开写回——全局键 notify.qq_secret
//     自 8effa4a7 起密文落库，凭据退役批（407ecb6b）的迁移读的是不解密的内联值，
//     把密文原样钉进了通道再删全局键（audit167 A167-B06-P2-01）。
//
// 全局键按旧版写路径的形态读取：appid 明文、secret 经 OpenSecret（无前缀=遗留明文透传）。
// 解不开（主密钥丢失/换过）时返回错误、不改任何行——Bootstrap 据此**不删全局键**，
// 留给主密钥恢复后的下一次启动。
//
// 解析不了或内容为 null 的行跳过不动。直接改写通道行、不经 handler，因此不抬
// cluster_version：钉入与否只影响发送；从节点不外发。返回实际改写的行数（钉入 + 修复）。
//
// 全局键读取内联：本迁移必须在全局键删除（retireQQGlobalCredentials）之前完成钉入——
// Bootstrap 顺序 pin → retire；升级实例可能尚未钉过，同一次启动内先钉后删保证存量
// 通道不丢凭据。
func pinLegacyQQChannels(ctx context.Context) (int, error) {
	if db.DB == nil {
		return 0, nil
	}
	// 键常量已随全局凭据退役移除（字符串字面量：本迁移是这些键的最后一个读者）。
	// 读取带错误返回：读不出来（表缺失/读故障）不是「没有全局凭据」——当成没有就会
	// 在 Bootstrap 里照常删键，存量通道再也钉不上。
	kv, err := readLegacyQQGlobalKeys()
	if err != nil {
		return 0, fmt.Errorf("读取全局 QQ 凭据: %w", err)
	}
	appid := kv["notify.qq_appid"]
	secret, err := OpenSecret(kv["notify.qq_secret"])
	if err != nil {
		return 0, fmt.Errorf("全局 QQ 凭据解密失败: %w", err)
	}
	hasGlobal := appid != "" && secret != ""
	rows, err := db.DB.Query(`SELECT id, target FROM notification_channels WHERE type='qq' ORDER BY id`)
	if err != nil {
		return 0, fmt.Errorf("查询存量 QQ 通道: %w", err)
	}
	type pending struct {
		id     int64
		target string
	}
	var toPin, toRepair []pending
	for rows.Next() {
		var id int64
		var raw string
		if rows.Scan(&id, &raw) != nil {
			continue
		}
		a, s := qqTargetCredentialPair(raw)
		if strings.HasPrefix(s, secretPrefix) {
			toRepair = append(toRepair, pending{id: id, target: raw})
			continue
		}
		if hasGlobal && !qqCredentialsPaired(a, s) {
			toPin = append(toPin, pending{id: id, target: raw})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("读取存量 QQ 通道: %w", err)
	}
	// 先收完结果集再写：同一连接上边读边写会互相等待。
	_ = rows.Close()

	// 先确认每一行密文都解得开，再动库：解不开就整体不动。
	repaired := make([]string, len(toRepair))
	for i, p := range toRepair {
		_, s := qqTargetCredentialPair(p.target)
		plain, err := OpenSecret(s)
		if err != nil {
			return 0, fmt.Errorf("QQ 通道 %d 的 secret 解密失败: %w", p.id, err)
		}
		repaired[i] = plain
	}
	// 逐行写入：一行失败不拦其余行（成功的行不必下次重做），但失败必须让迁移整体
	// 报错——否则 Bootstrap 会在还有行没钉上时删掉全局键，这些行之后无法补钉。
	var writeErrs []error
	set := func(id int64, raw, appid, secret string) bool {
		ok, err := setChannelCredentials(ctx, id, raw, appid, secret)
		if err != nil {
			writeErrs = append(writeErrs, err)
		}
		return ok
	}
	pinned := 0
	for _, p := range toPin {
		if set(p.id, p.target, appid, secret) {
			pinned++
		}
	}
	if pinned > 0 {
		taskLogf(ctx, "delivery", "存量 QQ 通道钉入当前全局机器人凭据（%d 条）：QQ 发送不再回退全局", pinned)
	}
	fixed := 0
	for i, p := range toRepair {
		a, _ := qqTargetCredentialPair(p.target)
		if set(p.id, p.target, a, repaired[i]) {
			fixed++
		}
	}
	if fixed > 0 {
		taskLogf(ctx, "delivery", "存量 QQ 通道的密文凭据已解开并写回（%d 条）", fixed)
	}
	if err := errors.Join(writeErrs...); err != nil {
		return pinned + fixed, fmt.Errorf("存量 QQ 通道凭据写入失败（本次启动不删除全局凭据键）: %w", err)
	}
	return pinned + fixed, nil
}

// readLegacyQQGlobalKeys 读全局 QQ 凭据两键的落库原值（不解密）；一行都没有=空。
func readLegacyQQGlobalKeys() (map[string]string, error) {
	rows, err := db.DB.Query(`SELECT key, value FROM notify_settings WHERE key IN ('notify.qq_appid','notify.qq_secret')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// setChannelCredentials 把通道行的 appid/secret 换成给定值（其它键保留）。带原值做
// 条件：行在此期间被改过就不覆盖；返回是否真的改了。写入出错原样上抛（调用方据此
// 让迁移整体失败，Bootstrap 不删全局键）。
func setChannelCredentials(ctx context.Context, id int64, raw, appid, secret string) (bool, error) {
	var m map[string]any
	// 字面量 null 解码成 nil map 且不报错：往下就是向 nil map 赋值。
	if json.Unmarshal([]byte(raw), &m) != nil || m == nil {
		return false, nil
	}
	for k := range m {
		if strings.EqualFold(k, "appid") || strings.EqualFold(k, "secret") {
			delete(m, k)
		}
	}
	m["appid"], m["secret"] = appid, secret
	b, err := json.Marshal(m)
	if err != nil {
		return false, fmt.Errorf("通道 %d 凭据序列化失败: %w", id, err)
	}
	res, err := db.DB.Exec(`UPDATE notification_channels SET target=? WHERE id=? AND target=?`, string(b), id, raw)
	if err != nil {
		return false, fmt.Errorf("通道 %d 凭据写入失败: %w", id, err)
	}
	// 条件更新未命中=行在此期间被改过，不算失败（下一轮迁移按新值重判）。
	n, _ := res.RowsAffected()
	return n > 0, nil
}
