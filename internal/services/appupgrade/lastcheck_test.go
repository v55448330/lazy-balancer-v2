package appupgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 「版本检查」行的数据层：检查到达结论（最新 / 有新版本）都落盘 last-check.json；
// 检查失败（目录取不到等）不写、不改动已有文件；读取容错——没有记录或文件损坏
// 都按「尚未检查」处理；落盘失败只告警，不影响检查结果本身。

func mustCheckKey(t *testing.T, err error, key string) {
	t.Helper()
	var uerr *Error
	if !errors.As(err, &uerr) || uerr.Key != key {
		t.Fatalf("应得到稳定键 %s，got %v", key, err)
	}
}

func TestServiceCheck_recordsAvailableConclusionWithVersions(t *testing.T) {
	// Given a compose-shaped node on v2.4.6 and a catalog with a newer stable and a newer beta.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url := serveCatalog(t, []map[string]any{
		signedCatalogEntry(t, private, "stable", "v2.5.0"),
		signedCatalogEntry(t, private, "beta", "v2.5.1-beta"),
	}, nil)
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", url, true)

	// When the user triggers the check.
	result, err := service.Check(context.Background())
	if err != nil {
		t.Fatalf("检查失败: %v", err)
	}
	if len(result.Options) != 2 {
		t.Fatalf("应有两个可选项: %+v", result)
	}

	// Then the conclusion is persisted as available, with each channel's newer version.
	record, ok := service.LastCheck()
	if !ok {
		t.Fatal("检查后应能读到最近一次检查记录")
	}
	if record.Result != LastCheckResultAvailable || record.StableVersion != "v2.5.0" || record.BetaVersion != "v2.5.1-beta" || record.CurrentVersion != "v2.4.6" {
		t.Fatalf("available 结论应带两个通道的版本与检查时当前版本: %+v", record)
	}
	at, err := time.Parse(time.RFC3339, record.CheckedAt)
	if err != nil || time.Since(at) > time.Minute {
		t.Fatalf("checked_at 应是 RFC3339 的最近时间: %q %v", record.CheckedAt, err)
	}
	// 落盘的字段名与 LastCheck 读取器一致（前端按 same 字段消费）。
	raw, err := os.ReadFile(filepath.Join(service.Root(), "last-check.json"))
	if err != nil {
		t.Fatalf("last-check.json 应存在: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("last-check.json 应是 JSON 对象: %v", err)
	}
	for _, name := range []string{"checked_at", "result", "stable_version", "beta_version", "current_version"} {
		if _, present := fields[name]; !present {
			t.Fatalf("last-check.json 缺字段 %s: %s", name, raw)
		}
	}
	if fields["result"] != LastCheckResultAvailable || fields["stable_version"] != "v2.5.0" {
		t.Fatalf("落盘内容不符: %s", raw)
	}
}

func TestServiceCheck_availableWithSingleChannelLeavesTheOtherEmpty(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "beta", "v2.5.0-beta")}, nil)
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", url, true)
	if _, err := service.Check(context.Background()); err != nil {
		t.Fatalf("检查失败: %v", err)
	}
	record, ok := service.LastCheck()
	if !ok || record.Result != LastCheckResultAvailable || record.BetaVersion != "v2.5.0-beta" || record.StableVersion != "" {
		t.Fatalf("只有 beta 更新时 stable_version 应为空串: ok=%v %+v", ok, record)
	}
}

func TestServiceCheck_recordsLatestConclusion(t *testing.T) {
	// Given a node already on the newest versions of both channels.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url := serveCatalog(t, []map[string]any{
		signedCatalogEntry(t, private, "stable", "v2.5.0"),
		signedCatalogEntry(t, private, "beta", "v2.5.1-beta"),
	}, nil)
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.5.1-beta", url, true)

	// When the check concludes there is nothing newer (the up-to-date toast path).
	_, err = service.Check(context.Background())
	mustCheckKey(t, err, ErrorNoNewerVersion)

	// Then the latest conclusion is still persisted: the panel must show a real last-check time.
	record, ok := service.LastCheck()
	if !ok {
		t.Fatal("已是最新也是一次完成的检查，应落盘")
	}
	if record.Result != LastCheckResultLatest || record.StableVersion != "" || record.BetaVersion != "" || record.CurrentVersion != "v2.5.1-beta" {
		t.Fatalf("latest 结论不带版本号: %+v", record)
	}
	if _, err := time.Parse(time.RFC3339, record.CheckedAt); err != nil {
		t.Fatalf("checked_at 应是 RFC3339: %q %v", record.CheckedAt, err)
	}
}

func TestServiceCheck_failureLeavesLastCheckUntouched(t *testing.T) {
	t.Run("从未检查过的节点检查失败后仍按尚未检查", func(t *testing.T) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		url := serveCatalog(t, nil, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		})
		service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", url, true)
		_, err = service.Check(context.Background())
		mustCheckKey(t, err, ErrorCatalogUnavailable)
		if record, ok := service.LastCheck(); ok {
			t.Fatalf("检查失败不得落盘: ok=%v %+v", ok, record)
		}
	})
	t.Run("已有记录时检查失败保留旧结论", func(t *testing.T) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public := private.Public().(ed25519.PublicKey)
		dir := t.TempDir()
		url := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0")}, nil)
		first, err := NewService(Config{DataDir: dir, CurrentVersion: "v2.4.6", ContainerName: DefaultContainerName, PublicKeyB64: base64.StdEncoding.EncodeToString(public), CatalogURL: url})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := first.Check(context.Background()); err != nil {
			t.Fatalf("首次检查失败: %v", err)
		}
		before, ok := first.LastCheck()
		if !ok || before.Result != LastCheckResultAvailable {
			t.Fatalf("首次检查应落盘 available: ok=%v %+v", ok, before)
		}
		// 同一数据目录、目录取不到的第二次检查：旧结论原样保留。
		dead, err := NewService(Config{DataDir: dir, CurrentVersion: "v2.4.6", ContainerName: DefaultContainerName, PublicKeyB64: base64.StdEncoding.EncodeToString(public), CatalogURL: "http://127.0.0.1:1/versions.json"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = dead.Check(context.Background())
		mustCheckKey(t, err, ErrorCatalogUnavailable)
		after, ok := dead.LastCheck()
		if !ok || after != before {
			t.Fatalf("检查失败不得改动已有记录: before=%+v after=%+v ok=%v", before, after, ok)
		}
	})
}

func TestServiceLastCheck_missingOrCorruptRecordIsNotOK(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	dir := t.TempDir()
	service, err := NewService(Config{DataDir: dir, CurrentVersion: "v2.4.6", ContainerName: DefaultContainerName, PublicKeyB64: base64.StdEncoding.EncodeToString(public)})
	if err != nil {
		t.Fatal(err)
	}
	if record, ok := service.LastCheck(); ok || record != (LastCheck{}) {
		t.Fatalf("没有记录应返回零值与 ok=false: ok=%v %+v", ok, record)
	}
	path := filepath.Join(dir, "app-upgrades", "last-check.json")
	for name, content := range map[string]string{"截断的JSON": `{"checked_at":`, "空文件": "", "非对象": "not-json"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if record, ok := service.LastCheck(); ok {
			t.Fatalf("%s 应按不存在处理: ok=%v %+v", name, ok, record)
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("损坏文件原样保留（不删用户的文件）: %v", err)
	}
}

func TestServiceCheck_recordWriteFailureDoesNotAffectCheckResult(t *testing.T) {
	// Given the last-check path cannot be written (an intruding directory occupies the name).
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0")}, nil)
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", url, true)
	if err := os.Mkdir(filepath.Join(service.Root(), "last-check.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	// When the user triggers the check.
	result, err := service.Check(context.Background())

	// Then the check itself still succeeds; the record write failure is a logged warning only.
	if err != nil {
		t.Fatalf("结论落盘失败不得影响检查结果: %v", err)
	}
	if len(result.Options) != 1 || result.Options[0].Version != "v2.5.0" {
		t.Fatalf("可选项应原样返回: %+v", result)
	}
	if _, ok := service.LastCheck(); ok {
		t.Fatal("落盘失败后不得谎报已有记录")
	}
}
