package services

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func privacyNoticeBlock(src, startMarker, endMarker string) string {
	i := strings.Index(src, startMarker)
	if i < 0 {
		return ""
	}
	rest := src[i:]
	j := strings.Index(rest, endMarker)
	if j < 0 {
		return rest
	}
	return rest[:j]
}

func TestCloudPrivacyNoticeV4MatchesPayload(t *testing.T) {
	if CloudConsentTextVersion != "v4" {
		t.Errorf("CloudConsentTextVersion = %q, want v4 after material disclosure update", CloudConsentTextVersion)
	}
	typ := reflect.TypeOf(CloudNodeMetrics{})
	metricKeys := map[string]bool{}
	for i := range typ.NumField() {
		tag := typ.Field(i).Tag.Get("json")
		name := strings.Split(tag, ",")[0]
		if name != "" && name != "-" {
			metricKeys[name] = true
		}
	}
	if len(metricKeys) < 30 {
		t.Fatalf("expected full CloudNodeMetrics keys, got %d", len(metricKeys))
	}
	nodeType := reflect.TypeOf(CloudHeartbeatNode{})
	nodeSubKeys := []string{}
	for i := range nodeType.NumField() {
		name := strings.Split(nodeType.Field(i).Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			nodeSubKeys = append(nodeSubKeys, name)
		}
	}

	for _, rel := range []string{"../../web/src/locales/zh/privacy.ts", "../../web/src/locales/en/privacy.ts"} {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		tel := privacyNoticeBlock(src, "telemetry: {", "backup: {")
		m := regexp.MustCompile(`fields: '([^']*)'`).FindStringSubmatch(tel)
		if m == nil {
			t.Fatalf("%s: telemetry fields missing", rel)
		}
		listed := map[string]bool{}
		for _, f := range strings.Split(m[1], ",") {
			listed[strings.TrimSpace(f)] = true
		}
		for k := range metricKeys {
			if !listed[k] {
				t.Errorf("%s: telemetry.fields missing uploaded metric key %q", rel, k)
			}
		}
		detail := privacyNoticeBlock(tel, "detail: '", "\n")
		for _, sub := range nodeSubKeys {
			if !strings.Contains(detail, sub) {
				t.Errorf("%s: telemetry detail missing node subkey %s", rel, sub)
			}
		}
		diag := privacyNoticeBlock(src, "diagnostics: {", "security: {")
		if strings.Contains(diag, "回执不含 IP") || strings.Contains(diag, "contains no IPs") {
			t.Errorf("%s: diagnostics.detail still claims receipt contains no IPs/domains", rel)
		}
		wholeConsent := privacyNoticeBlock(src, "cloudConsent: {", "crowdConsent: {")
		if strings.Contains(rel, "/zh/") {
			if !strings.Contains(wholeConsent, "不写入数据库") || !strings.Contains(wholeConsent, "内存") {
				t.Errorf("zh privacy notice must state business-sensitive details are not persisted to database and only held in memory")
			}
		} else {
			low := strings.ToLower(wholeConsent)
			if !strings.Contains(low, "database") || !strings.Contains(low, "memory") {
				t.Errorf("en privacy notice must state business-sensitive details are not persisted to database and only held in memory")
			}
		}
	}
}
