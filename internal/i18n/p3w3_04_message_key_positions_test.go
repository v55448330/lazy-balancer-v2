package i18n

// 消息键登记守卫扫描口径：EnvelopeKeyed、i18n.Text、i18n.MessageNode 的键实参位置
// 以及 apimsg / i18n 包导入别名调用同样纳入核对（含名字部分全小写的键）。

import (
	"os"
	"path/filepath"
	"testing"
)

func scanSyntheticSource(t *testing.T, src string) map[string]bool {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "synth.go")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	uses, _ := scanMessageKeyUses(map[string][]string{dir: {path}})
	found := make(map[string]bool, len(uses))
	for _, u := range uses {
		found[u.key] = true
	}
	return found
}

// Given 生产源码分别以 EnvelopeKeyed / i18n.Text / i18n.MessageNode 传入未登记的全小写键。
// When 运行消息键扫描器。
// Then 每个键位置上的未登记键都被检出（不因名字部分无大写字母而漏检）。
func TestP3W3ScanCoversAdditionalKeyPositions(t *testing.T) {
	t.Run("EnvelopeKeyed键下标", func(t *testing.T) {
		found := scanSyntheticSource(t, `package synth
import "lazy-balancer-v2/internal/apimsg"
func h() {
	_ = apimsg.EnvelopeKeyed(400, "p3w3probe.commonok", nil)
}
`)
		if !found["p3w3probe.commonok"] {
			t.Errorf("EnvelopeKeyed 第 2 个实参里的未登记全小写键未被扫描检出")
		}
	})

	t.Run("i18nText键下标", func(t *testing.T) {
		found := scanSyntheticSource(t, `package synth
import "lazy-balancer-v2/internal/i18n"
func h() {
	_, _ = i18n.Text("p3w3probe.textkey")
}
`)
		if !found["p3w3probe.textkey"] {
			t.Errorf("i18n.Text 第 1 个实参里的未登记全小写键未被扫描检出")
		}
	})

	t.Run("i18nMessageNode键下标", func(t *testing.T) {
		found := scanSyntheticSource(t, `package synth
import "lazy-balancer-v2/internal/i18n"
func h() {
	_ = i18n.MessageNode("p3w3probe.nodekey")
}
`)
		if !found["p3w3probe.nodekey"] {
			t.Errorf("i18n.MessageNode 第 1 个实参里的未登记全小写键未被扫描检出")
		}
	})
}

// Given 源码通过 import 别名调用 apimsg / i18n 的取键函数。
// When 运行消息键扫描器。
// Then 别名限定的键位置同样被核对：未登记键被检出，已登记键不误报。
func TestP3W3ScanResolvesImportAliases(t *testing.T) {
	const registeredKey = "p3w3probe.RegisteredAliasControl"
	Register(registeredKey, "合成已登记键")
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		delete(catalog, registeredKey)
	})

	found := scanSyntheticSource(t, `package synth
import (
	am "lazy-balancer-v2/internal/apimsg"
	ii "lazy-balancer-v2/internal/i18n"
)
func h() {
	_ = am.T("p3w3probe.aliasplain")
	_ = am.EnvelopeKeyed(400, "p3w3probe.aliasenvelope", nil)
	_, _ = ii.Text("p3w3probe.aliasitext")
	_ = ii.MessageNode("p3w3probe.aliasinode")
	_ = am.T("p3w3probe.RegisteredAliasControl")
}
`)
	for _, key := range []string{"p3w3probe.aliasplain", "p3w3probe.aliasenvelope", "p3w3probe.aliasitext", "p3w3probe.aliasinode"} {
		if !found[key] {
			t.Errorf("经 import 别名传入的未登记键 %q 未被扫描检出", key)
		}
	}
	if found[registeredKey] {
		t.Errorf("已登记键 %q 经别名调用被误报为未登记", registeredKey)
	}
}

// 正常对照：既有 T / Tf / Envelope 键位置的识别不回归。
func TestP3W3ScanExistingKeyPositionsControl(t *testing.T) {
	found := scanSyntheticSource(t, `package synth
import "lazy-balancer-v2/internal/apimsg"
func h() {
	_ = apimsg.T("p3w3probe.ctrlt")
	_ = apimsg.Tf("p3w3probe.ctrltf", 1)
	_ = apimsg.Envelope(400, "p3w3probe.ctrlenv")
}
`)
	for _, key := range []string{"p3w3probe.ctrlt", "p3w3probe.ctrltf", "p3w3probe.ctrlenv"} {
		if !found[key] {
			t.Errorf("既有键位置未检出未登记键 %q", key)
		}
	}
}
