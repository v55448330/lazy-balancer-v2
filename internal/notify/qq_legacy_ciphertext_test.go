package notify

// 全局 QQ 凭据的密文口径（audit167 A167-B06-P2-01 回归）：notify.qq_secret 自
// 8effa4a7 起密文落库（enc:v1:），而全局凭据退役批把加密键集合里的该键删了、迁移
// 改走不解密的内联读——升级实例的启动迁移把**密文**钉进通道再删全局键，通道此后
// 全部鉴权失败且日志写「钉入成功」。本文件钉三件事：
//   - 钉入前解密（密文全局键 → 通道拿到明文）；
//   - 已被钉坏的行（通道里的 secret 是密文，v2.4.6-beta 的升级实例）由同一次迁移解开；
//   - 解不开（主密钥丢失）时迁移报错、不改任何行——Bootstrap 据此不删全局键。

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// seedEncryptedGlobalQQ 按旧版写路径的形态落库：appid 明文、secret 密文。
func seedEncryptedGlobalQQ(t *testing.T, appid, plainSecret string) {
	t.Helper()
	sealed, err := SealSecret(plainSecret)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if sealed == plainSecret {
		t.Fatalf("SealSecret 没有产生密文（%q），测试前提不成立", sealed)
	}
	mustExec(t, db.DB, `INSERT INTO notify_settings (key, value) VALUES ('notify.qq_appid', ?), ('notify.qq_secret', ?)`, appid, sealed)
}

func channelTargetByName(t *testing.T, name string) string {
	t.Helper()
	var raw string
	if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE name=?`, name).Scan(&raw); err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return raw
}

func TestPinLegacyQQChannels_decryptsEncryptedGlobalSecret(t *testing.T) {
	newNotifyConnectorDB(t)
	seedEncryptedGlobalQQ(t, "global-app", "global-sec")
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'legacy-no-cred', '{"openid":"o1"}', 1),
		(7, 'qq', 'legacy-partial', '{"openid":"o5","appid":"half-app"}', 1)`)

	n, err := pinLegacyQQChannels(context.Background())
	if err != nil {
		t.Fatalf("pin: %v", err)
	}
	if n != 2 {
		t.Fatalf("钉入 %d 条, want 2", n)
	}
	// Then 通道拿到的是明文 secret（发送侧原样当口令用）
	for _, name := range []string{"legacy-no-cred", "legacy-partial"} {
		a, s := qqTargetCredentialPair(channelTargetByName(t, name))
		if a != "global-app" || s != "global-sec" {
			t.Errorf("%s 凭据 = %q/%q, want global-app/global-sec（明文）", name, a, s)
		}
	}
}

// 已经跑过退役迁移的实例：全局键已删，通道行里留着密文。迁移把密文解开写回。
func TestPinLegacyQQChannels_repairsCiphertextSecretInRows(t *testing.T) {
	newNotifyConnectorDB(t)
	sealed, err := SealSecret("real-sec")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sealedTarget, err := json.Marshal(map[string]string{"openid": "o1", "appid": "app-1", "secret": sealed})
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'pinned-ciphertext', ?, 1),
		(8, 'qq', 'pinned-plaintext', '{"openid":"o2","appid":"app-2","secret":"plain-sec"}', 1)`, string(sealedTarget))

	n, err := pinLegacyQQChannels(context.Background())
	if err != nil {
		t.Fatalf("pin: %v", err)
	}
	// 返回值=实际改写的行数（这里只有修复的 1 行）
	if n != 1 {
		t.Fatalf("改写 %d 行, want 1（只修复密文行）", n)
	}
	if got := channelTargetByName(t, "pinned-ciphertext"); got != `{"appid":"app-1","openid":"o1","secret":"real-sec"}` {
		t.Errorf("密文行未被解开: %s", got)
	}
	if got := channelTargetByName(t, "pinned-plaintext"); got != `{"openid":"o2","appid":"app-2","secret":"plain-sec"}` {
		t.Errorf("明文行被改写: %s", got)
	}
	// 幂等
	if again, _ := pinLegacyQQChannels(context.Background()); again != 0 {
		t.Fatalf("第二次迁移又改了 %d 条", again)
	}
}

// 主密钥丢失：解不开就报错、不动任何行（全局键留给下一次启动；Bootstrap 据此不删键）。
func TestPinLegacyQQChannels_undecryptableReportsAndLeavesRowsAlone(t *testing.T) {
	newNotifyConnectorDB(t)
	seedEncryptedGlobalQQ(t, "global-app", "global-sec")
	// 换掉主密钥路径：原有密文再也解不开。
	oldPath := secretKeyPath
	secretKeyPath = func() string {
		p := filepath.Join(t.TempDir(), ".notify_secret_key")
		_ = os.WriteFile(p, make([]byte, 32), 0o600)
		return p
	}
	t.Cleanup(func() { secretKeyPath = oldPath })

	n, err := pinLegacyQQChannels(context.Background())
	if err == nil {
		t.Fatalf("解不开密文时应报错（pinned=%d）", n)
	}
	if n != 0 {
		t.Fatalf("解不开密文时不应钉入, got %d", n)
	}
	// Then 全局键仍在
	if GetSetting("notify.qq_appid") != "global-app" {
		t.Fatalf("迁移失败后全局键丢失")
	}
}

// 全局键读不出来（表缺失/读故障）不是「没有全局凭据」：迁移必须报错，Bootstrap
// 据此不删键——否则读故障窗口内删键后，存量通道再也钉不上。
func TestPinLegacyQQChannels_settingsReadFailureReportsError(t *testing.T) {
	newNotifyConnectorDB(t)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'legacy-no-cred', '{"openid":"o1"}', 1)`)
	if _, err := db.DB.Exec(`DROP TABLE notify_settings`); err != nil {
		t.Fatalf("drop notify_settings: %v", err)
	}
	if _, err := pinLegacyQQChannels(context.Background()); err == nil {
		t.Fatal("全局键读失败时迁移应报错（不能当成「没有全局凭据」）")
	}
	if got := channelTargetByName(t, "legacy-no-cred"); got != `{"openid":"o1"}` {
		t.Fatalf("读失败时仍改写了通道: %s", got)
	}
}

// 逐行写入失败（锁/只读/约束）必须让迁移整体报错：否则 Bootstrap 会在还有行没钉上
// 的时候删掉全局键，这些行之后恒报「未绑定机器人」且无法补钉。
func TestPinLegacyQQChannels_rowWriteFailureReportsError(t *testing.T) {
	newNotifyConnectorDB(t)
	seedEncryptedGlobalQQ(t, "global-app", "global-sec")
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'legacy-no-cred', '{"openid":"o1"}', 1)`)
	mustExec(t, db.DB, `CREATE TRIGGER block_pin BEFORE UPDATE ON notification_channels
		BEGIN SELECT RAISE(ABORT, 'injected write failure'); END`)
	n, err := pinLegacyQQChannels(context.Background())
	if err == nil {
		t.Fatalf("写入失败时迁移应报错（pinned=%d）", n)
	}
	if n != 0 {
		t.Fatalf("写入失败不应计为已改写, got %d", n)
	}
	// 全局键仍在（Bootstrap 不会走到删键）。
	if GetSetting("notify.qq_appid") != "global-app" {
		t.Fatal("迁移失败后全局键丢失")
	}
	// 解除阻塞后再跑：幂等补钉成功。
	mustExec(t, db.DB, `DROP TRIGGER block_pin`)
	if n, err := pinLegacyQQChannels(context.Background()); err != nil || n != 1 {
		t.Fatalf("解除阻塞后补钉: n=%d err=%v, want 1/nil", n, err)
	}
	if a, s := qqTargetCredentialPair(channelTargetByName(t, "legacy-no-cred")); a != "global-app" || s != "global-sec" {
		t.Fatalf("补钉后凭据 = %q/%q", a, s)
	}
}

// Bootstrap 只在迁移成功后才删全局键（R-15 契约同步）：删键调用必须位于
// 「pinLegacyQQChannels 出错」分支的 else 里。按源码钉（Bootstrap 会装配全局总线）。
func TestBootstrap_retiresGlobalKeysOnlyAfterPinSucceeds(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "bus.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Bootstrap" {
			continue
		}
		var retireInElse bool
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if stmt, ok := n.(*ast.IfStmt); ok && stmt.Else != nil {
				// 形态 `if _, err := pinLegacyQQChannels(...); err != nil { … } else { … }`
				text := nodeSource(stmt.Init) + " " + nodeSource(stmt.Cond)
				if strings.Contains(text, "pinLegacyQQChannels") && strings.Contains(nodeSource(stmt.Cond), "err != nil") {
					ast.Inspect(stmt.Else, func(m ast.Node) bool {
						if call, ok := m.(*ast.CallExpr); ok {
							if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "retireQQGlobalCredentials" {
								retireInElse = true
							}
						}
						return !retireInElse
					})
				}
			}
			return !retireInElse
		})
		if !retireInElse {
			t.Fatal("Bootstrap 的 retireQQGlobalCredentials 不在「pin 成功」分支里：迁移失败时不能删全局键")
		}
		return
	}
	t.Fatal("bus.go 里没有 Bootstrap 函数")
}

// nodeSource 把条件表达式还原成源码片段（只用于包含判断）。
func nodeSource(n ast.Node) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, token.NewFileSet(), n)
	return buf.String()
}
