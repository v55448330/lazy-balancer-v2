package services

// 强度解析测试：五档 × 全参数取值、越界/未知键错误形态、自动封禁档位映射。
import (
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestSecurityScenarioResolveStrengthFiveLevels(t *testing.T) {
	cases := []struct {
		level          string
		threshold      int
		groups         string
		autobanOn      bool
		autobanProfile string
		ccMult         float64
		loginFailures  int
		waitMult       float64
	}{
		{models.SecurityScenarioStrengthRelaxed, 15, SecurityScenarioRequestGroupsInjectionRCE, false, "", 2, 20, 2},
		{models.SecurityScenarioStrengthLenient, 10, SecurityScenarioRequestGroupsPlusProtocol, true, SecurityScenarioAutobanProfileConservative, 1.5, 15, 1.5},
		{models.SecurityScenarioStrengthStandard, 5, SecurityScenarioRequestGroupsAll, true, SecurityScenarioAutobanProfileStandard, 1, 10, 1},
		{models.SecurityScenarioStrengthStrict, 3, SecurityScenarioRequestGroupsAll, true, SecurityScenarioAutobanProfileStrict, 0.75, 8, 0.75},
		{models.SecurityScenarioStrengthTightest, 1, SecurityScenarioRequestGroupsAll, true, SecurityScenarioAutobanProfileEnhanced, 0.5, 5, 0.5},
	}
	for _, tc := range cases {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Strength = tc.level
		got, err := SecurityScenarioResolveStrength(intent)
		if err != nil {
			t.Fatalf("档位 %s 解析失败: %v", tc.level, err)
		}
		if got.Level != tc.level || got.WAFAnomalyThreshold != tc.threshold || got.RequestGroups != tc.groups ||
			got.AutobanEnabled != tc.autobanOn || got.AutobanProfile != tc.autobanProfile ||
			got.CCMultiplier != tc.ccMult || got.LoginFailures != tc.loginFailures || got.WaitingRoomMultiplier != tc.waitMult {
			t.Fatalf("档位 %s 结果不符: %+v", tc.level, got)
		}
	}
}

func TestSecurityScenarioResolveStrengthEmptyFallsBackStandard(t *testing.T) {
	got, err := SecurityScenarioResolveStrength(models.SecurityScenarioIntent{})
	if err != nil {
		t.Fatalf("空强度解析失败: %v", err)
	}
	if got.Level != models.SecurityScenarioStrengthStandard || got.WAFAnomalyThreshold != 5 {
		t.Fatalf("空强度应回落标准档: %+v", got)
	}
}

func TestSecurityScenarioResolveStrengthUnknownLevel(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.Strength = "bogus"
	if _, err := SecurityScenarioResolveStrength(intent); err == nil {
		t.Fatalf("未知强度档应报错")
	}
}

func TestSecurityScenarioResolveStrengthOverrides(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.StrengthOverrides = map[string]float64{
		SecurityScenarioOverrideWAFAnomalyThreshold:   3,
		SecurityScenarioOverrideCCMultiplier:          1.25,
		SecurityScenarioOverrideLoginFailures:         12,
		SecurityScenarioOverrideWaitingRoomMultiplier: 0.8,
	}
	got, err := SecurityScenarioResolveStrength(intent)
	if err != nil {
		t.Fatalf("带覆盖解析失败: %v", err)
	}
	if got.WAFAnomalyThreshold != 3 || got.CCMultiplier != 1.25 || got.LoginFailures != 12 || got.WaitingRoomMultiplier != 0.8 {
		t.Fatalf("覆盖未生效: %+v", got)
	}
}

// TestSecurityScenarioResolveStrengthOverrideErrors 越界与未知键的错误形态。
func TestSecurityScenarioResolveStrengthOverrideErrors(t *testing.T) {
	cases := []map[string]float64{
		{SecurityScenarioOverrideWAFAnomalyThreshold: 4},   // 不在写侧枚举 1/3/5/10/15/20
		{SecurityScenarioOverrideWAFAnomalyThreshold: 0},   // 0 非合法枚举
		{SecurityScenarioOverrideCCMultiplier: 0},          // 倍率必须 >0
		{SecurityScenarioOverrideCCMultiplier: -1},         // 负倍率
		{SecurityScenarioOverrideCCMultiplier: 11},         // 越上界
		{SecurityScenarioOverrideLoginFailures: 0},         // 次数必须 ≥1
		{SecurityScenarioOverrideLoginFailures: 100001},    // 越上界（镜像 cc max_requests 上限）
		{SecurityScenarioOverrideWaitingRoomMultiplier: 0}, // 名额倍率必须 >0
		{"bogus_key": 1}, // 未知键
	}
	for _, overrides := range cases {
		intent := models.DefaultSecurityScenarioIntent()
		intent.StrengthOverrides = overrides
		if _, err := SecurityScenarioResolveStrength(intent); err == nil {
			t.Fatalf("覆盖 %v 应报错", overrides)
		}
	}
}

// TestSecurityScenarioAutobanTemplateProfiles 现有十列配置对四档的映射：
// 宽松档不启用；其余档共用既有配置能表达的参数组合（映射依据见实现注释）。
func TestSecurityScenarioAutobanTemplateProfiles(t *testing.T) {
	cases := []struct {
		level      string
		enabled    bool
		threshold  int
		window     int
		duration   string
		escalation string
		mode       string
	}{
		{models.SecurityScenarioStrengthRelaxed, false, 300, 10, "30m", "off", "classic"},
		{models.SecurityScenarioStrengthLenient, true, 300, 10, "30m", "off", "classic"},
		{models.SecurityScenarioStrengthStandard, true, db.DefaultAutobanThreshold, db.DefaultAutobanWindowMinutes, db.DefaultAutobanDuration, "off", "classic"},
		{models.SecurityScenarioStrengthStrict, true, 100, 10, "6h", "standard", "classic"},
		{models.SecurityScenarioStrengthTightest, true, 50, 10, "24h", "aggressive", "evidence"},
	}
	for _, tc := range cases {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Strength = tc.level
		strength, err := SecurityScenarioResolveStrength(intent)
		if err != nil {
			t.Fatalf("档位 %s 解析失败: %v", tc.level, err)
		}
		cfg := SecurityScenarioAutobanTemplate(strength)
		if cfg.Enabled != tc.enabled {
			t.Fatalf("档位 %s Enabled=%v, want %v", tc.level, cfg.Enabled, tc.enabled)
		}
		if cfg.Threshold != tc.threshold || cfg.WindowMinutes != tc.window || cfg.Duration != tc.duration ||
			cfg.Escalation != tc.escalation || cfg.CountingMode != tc.mode {
			t.Fatalf("档位 %s 自动封禁参数不符: %+v", tc.level, cfg)
		}
		if cfg.DryRun {
			t.Fatalf("档位 %s 场景启用态不应为演练", tc.level)
		}
		if cfg.Scope != db.DefaultAutobanScope {
			t.Fatalf("档位 %s 口径应沿用治理默认: %s", tc.level, cfg.Scope)
		}
		if err := ValidateAutobanConfig(cfg); err != nil {
			t.Fatalf("档位 %s 参数未过现有写侧校验: %v", tc.level, err)
		}
	}
}

// 自动封禁场景启用 = 执法意图：配置的 Enabled 必须跟随场景开关，不得被
// 档位表翻成 false。否则「打开开关 → 应用 → 开关自己关回去」且无提示
// （宽松档 AutobanEnabled=false 曾直接写进配置）。档位只决定阈值 / 时长 /
// 升级 / 计数，不决定开不开。
func TestSecurityScenarioAutobanConfigEnabledFollowsScenarioSwitch(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioAutoban] = true
	for _, level := range []string{
		models.SecurityScenarioStrengthRelaxed, models.SecurityScenarioStrengthLenient,
		models.SecurityScenarioStrengthStandard, models.SecurityScenarioStrengthStrict,
		models.SecurityScenarioStrengthTightest,
	} {
		intent.LevelOverrides = map[string]string{models.SecurityScenarioAutoban: level}
		cfg, err := SecurityScenarioAutobanConfigForIntent(intent)
		if err != nil {
			t.Fatalf("档位 %s: %v", level, err)
		}
		if !cfg.Enabled {
			t.Fatalf("档位 %s：场景已启用，自动封禁配置 Enabled 不得为 false（参数=%+v）", level, cfg)
		}
		if err := ValidateAutobanConfig(cfg); err != nil {
			t.Fatalf("档位 %s 参数未过现有写侧校验: %v", level, err)
		}
	}
}
