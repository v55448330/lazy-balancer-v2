package lazysoftsig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func signForTest(t *testing.T, priv ed25519.PrivateKey, digest []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, digest))
}

// 官网目录里 v2.5.2-beta 的真实条目（2026-12-26 用自动更新专用密钥重新签发）。
// 专用公钥必须验得过；签授权与规则库的根公钥必须验不过——两把钥匙各管各的业务。
func TestReleaseManifest_officialEntryVerifiesWithDedicatedKeyOnly(t *testing.T) {
	digest := ReleaseDigest("beta", "v2.5.2-beta", "v2.5.2-beta", "v55448330/lazy-balancer-v2",
		"sha256:8ddb4d7d19909b9b21b488f3c3e26865dd0b5719fc27c45b8aef6b30cd818d6c")
	signature := "zxAf2VUe+Sf7aal9ItiJH8Xa2j9ObxO2o+NUmxqdBspqraIBNgdpS2jqSiw3K5o4v7xVmoN3j7U2rrz47KwoCA=="
	dedicated, err := ParsePublicKey(DefaultReleasePublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(dedicated, digest, signature); err != nil {
		t.Fatalf("专用公钥应验过官网目录里的真实条目：%v", err)
	}
	root, err := ParsePublicKey("h/Y9J+3i0zjbe2z7iDOChzVsanPi2O2huvYvX5SCI8M=")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(root, digest, signature); err == nil {
		t.Fatal("根公钥（授权 / 规则库）不应验过发布清单")
	}
}

// 摘要的规范字节必须与云端签发侧逐字节一致：这里用与签发侧同形的匿名结构体
// 经 encoding/json 独立重建一次，钉住协议（字段顺序、键名、空数组形态）。
func TestIPFeedDigest_matchesCloudCanonicalBytes(t *testing.T) {
	manifest := IPFeedManifest{
		Version:        "2026.12.14.0900",
		GeneratedAt:    "2026-12-14T09:00:00Z",
		Tier1CIDRs:     []string{"1.2.3.0/24", "5.6.7.0/24"},
		Tier2CIDRs:     []string{"10.0.0.0/8"},
		WhitelistCIDRs: []string{},
	}
	digest, err := IPFeedDigest(manifest)
	if err != nil {
		t.Fatalf("IPFeedDigest: %v", err)
	}
	unsigned, err := json.Marshal(struct {
		Version     string   `json:"version"`
		GeneratedAt string   `json:"generated_at"`
		Tier1CIDRs  []string `json:"tier1_cidrs"`
		Tier2CIDRs  []string `json:"tier2_cidrs"`
		Whitelist   []string `json:"whitelist_cidrs"`
	}{manifest.Version, manifest.GeneratedAt, manifest.Tier1CIDRs, manifest.Tier2CIDRs, manifest.WhitelistCIDRs})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append([]byte("lazysoft-ipfeed-v1:"), unsigned...))
	if string(digest) != string(want[:]) {
		t.Fatalf("摘要与云端签发侧不一致\n got %x\nwant %x", digest, want)
	}
}

// 未下发的分类在节点侧是 nil：规范字节必须与空数组同形，否则同一份清单在
// 两侧算出不同摘要，合法下发物被拒。
func TestIPFeedDigest_nilSliceEncodesAsEmptyArray(t *testing.T) {
	withEmpty, err := IPFeedDigest(IPFeedManifest{Version: "v", Tier1CIDRs: []string{}, Tier2CIDRs: []string{}, WhitelistCIDRs: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	withNil, err := IPFeedDigest(IPFeedManifest{Version: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if string(withEmpty) != string(withNil) {
		t.Fatalf("nil 与空数组的摘要必须一致: %x vs %x", withEmpty, withNil)
	}
}

// 顺序参与摘要：同一集合换序即不同摘要（云端签发前排序，节点不得自行重排）。
func TestIPFeedDigest_orderMatters(t *testing.T) {
	first, _ := IPFeedDigest(IPFeedManifest{Version: "v", Tier1CIDRs: []string{"1.0.0.0/24", "2.0.0.0/24"}})
	second, _ := IPFeedDigest(IPFeedManifest{Version: "v", Tier1CIDRs: []string{"2.0.0.0/24", "1.0.0.0/24"}})
	if string(first) == string(second) {
		t.Fatal("换序后的摘要不得相同")
	}
}

func TestReleaseDigest_matchesSignedPayload(t *testing.T) {
	digest := ReleaseDigest("stable", "v2.4.6", "v2.4.6", "lazysoft/lazy-balancer-v2", "sha256:abc")
	want := sha256.Sum256([]byte("lazysoft-release-v1:stable|v2.4.6|v2.4.6|lazysoft/lazy-balancer-v2|sha256:abc"))
	if string(digest) != string(want[:]) {
		t.Fatalf("版本清单摘要与云端签发侧不一致\n got %x\nwant %x", digest, want)
	}
}

func TestVerify_acceptsSignatureAndRejectsEverythingElse(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := ReleaseDigest("beta", "v2.5.0-beta", "v2.5.0-beta", "ref", "digest")
	signature := signForTest(t, private, digest)

	if err := Verify(public, digest, signature); err != nil {
		t.Fatalf("合法签名被拒: %v", err)
	}
	otherPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]struct {
		key       ed25519.PublicKey
		digest    []byte
		signature string
	}{
		"载荷被改":       {public, ReleaseDigest("stable", "v2.5.0-beta", "v2.5.0-beta", "ref", "digest"), signature},
		"换一把公钥":      {otherPublic, digest, signature},
		"签名非 base64": {public, digest, "not base64!"},
		"签名长度不符":     {public, digest, base64.StdEncoding.EncodeToString([]byte("short"))},
		"签名为空":       {public, digest, ""},
	}
	for name, tc := range cases {
		if err := Verify(tc.key, tc.digest, tc.signature); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%s: 应判签名无效，实际 %v", name, err)
		}
	}
}

func TestParsePublicKey_shapes(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	encoded := base64.StdEncoding.EncodeToString(public)

	got, err := ParsePublicKey("  " + encoded + "\n")
	if err != nil || !strings.EqualFold(base64.StdEncoding.EncodeToString(got), encoded) {
		t.Fatalf("合法公钥（含首尾空白）应解析成功: %v %v", got, err)
	}
	for name, raw := range map[string]string{
		"不是 base64": "not base64!",
		"长度不足":      base64.StdEncoding.EncodeToString([]byte("too short")),
		"空串":        "",
	} {
		if _, err := ParsePublicKey(raw); err == nil {
			t.Errorf("%s: 应拒绝", name)
		}
	}
}
