package handlers

// backupFloat / parseBackupAutoBackupSections 是备份全局配置区取值的底座：
// JSON 反序列化形态（float64 / json.Number / []any）与内部归一形态（int/int64）
// 并存，漏识别一种合法形态会把合法备份值静默拒收或当 0 落库；反之畸形值
// （非数值字符串、坏 JSON、对象形态）必须显性拒绝，不得静默归零。

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestBackupFloat_numericShapes(t *testing.T) {
	cases := []struct {
		name  string
		value any
		want  float64
		ok    bool
	}{
		{"float64", 1.5, 1.5, true},
		{"int64", int64(7), 7, true},
		{"int", 3, 3, true},
		{"json.Number decimal", json.Number("2.25"), 2.25, true},
		{"json.Number integer", json.Number("42"), 42, true},
		{"json.Number negative", json.Number("-0.5"), -0.5, true},
		{"json.Number invalid", json.Number("abc"), 0, false},
		{"string rejected", "1.5", 0, false},
		{"bool rejected", true, 0, false},
		{"nil rejected", nil, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := backupFloat(tc.value)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("backupFloat(%v)=(%v,%v), want (%v,%v)", tc.value, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestParseBackupAutoBackupSections_shapes(t *testing.T) {
	cases := []struct {
		name    string
		value   any
		want    []string
		wantErr bool
	}{
		{name: "JSON string", value: `["rules","certs"]`, want: []string{"rules", "certs"}},
		{name: "JSON string blank", value: "   ", want: nil},
		{name: "slice of strings", value: []any{"rules", "users"}, want: []string{"rules", "users"}},
		{name: "empty slice", value: []any{}, want: []string{}},
		{name: "slice with non-string", value: []any{"rules", 7}, wantErr: true},
		{name: "malformed JSON", value: "not json", wantErr: true},
		{name: "JSON object string", value: `{"a":1}`, wantErr: true},
		{name: "unsupported type", value: 5, wantErr: true},
		{name: "nil", value: nil, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseBackupAutoBackupSections(tc.value)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parse(%v)=(%v,nil), want error", tc.value, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse(%v) err=%v", tc.value, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parse(%v)=%v, want %v", tc.value, got, tc.want)
			}
		})
	}
}
