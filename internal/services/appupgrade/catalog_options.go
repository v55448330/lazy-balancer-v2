package appupgrade

import (
	"context"
	"errors"
	"strings"
)

// ErrUpgradeOptionNotFound 所选的通道/版本不在目标节点的可选范围里（不是该通道最新、或不比它新）。
var ErrUpgradeOptionNotFound = errors.New("所选版本不在该节点的可选范围内")

// OptionsFor 替另一个节点（主节点面板里的某个从节点）列可选版本：只按那个节点的 currentVersion
// 筛选，不看本节点自己的版本。结论只含本节点能判定的事实——清单验签、比目标节点新、以及目标
// 节点上报的运行形态；不签发令牌，也不替它做磁盘空间之类的本机检查：真正的预检由目标节点
// 收到清单后自己重做（Preflight），主节点这里只是让面板能展示与选择（2026-12-21 用户裁定）。
func (s *Service) OptionsFor(ctx context.Context, currentVersion, runtimeShape string) (CheckResult, error) {
	catalogURL := strings.TrimSpace(s.catalogURL)
	if catalogURL == "" {
		catalogURL = OfficialCatalogURL
	}
	catalog, err := fetchOfficialCatalog(ctx, catalogURL)
	if err != nil {
		return CheckResult{}, err
	}
	if runtimeShape == "" {
		runtimeShape = ShapeUnknown
	}
	result := CheckResult{CurrentVersion: currentVersion, Options: []ReleaseOption{}}
	for _, channel := range checkChannels {
		entry, ok := catalog.newest(channel)
		if !ok || !IsNewerVersion(currentVersion, entry.Version) {
			continue
		}
		tag := strings.TrimSpace(entry.Tag)
		if tag == "" {
			tag = entry.Version
		}
		manifest := Manifest{
			Channel: channel, Version: entry.Version, Tag: tag,
			ImageRef: entry.ImageRef, ImageDigest: entry.ImageDigest, PublishedAt: entry.PublishedAt, SignatureB64: entry.SignatureB64,
		}
		signature := "passed"
		if VerifyManifest(manifest, s.publicKeyB64) != nil {
			signature = "failed"
		}
		shape := "passed"
		if !CanAutoUpgrade(runtimeShape) {
			shape = "failed"
		}
		notes := entry.Notes
		if notes == nil {
			notes = []string{}
		}
		result.Options = append(result.Options, ReleaseOption{
			Channel: channel, Version: entry.Version, Theme: entry.Theme, Notes: notes, PublishedAt: entry.PublishedAt,
			Preflight: Preflight{
				// 令牌是本节点预检的确认凭据，替别的节点检查时不签发：目标节点会自己验签。
				Ready: signature == "passed" && shape == "passed", PreflightToken: "", RuntimeShape: runtimeShape,
				Checks: []Check{
					{Key: "upgrade.checkNewerVersion", Status: "passed"},
					{Key: "upgrade.checkSignedManifest", Status: signature},
					{Key: "upgrade.checkRuntimeShape", Status: shape},
				},
				TargetVersion: entry.Version, ImageRef: entry.ImageRef, ImageDigest: entry.ImageDigest,
				DowntimeNoticeKey: "upgrade.downtimeNotice",
			},
		})
	}
	if len(result.Options) == 0 {
		return CheckResult{}, errorf(ErrorNoNewerVersion, nil)
	}
	return result, nil
}

// ManifestFor 主节点替另一个节点取它选定的那份签名清单：必须是 OptionsFor 会列出的那一条
// （该通道下最新、且比目标节点的版本新）。签名在主节点先验一次——转交一份已知不可信的清单
// 没有意义；从节点收到后仍会用自己的公钥再验一遍。
func (s *Service) ManifestFor(ctx context.Context, currentVersion, channel, version string) (Manifest, error) {
	if !ValidReleaseChannel(channel) {
		return Manifest{}, errorf(ErrorManifestInvalid, nil)
	}
	catalogURL := strings.TrimSpace(s.catalogURL)
	if catalogURL == "" {
		catalogURL = OfficialCatalogURL
	}
	catalog, err := fetchOfficialCatalog(ctx, catalogURL)
	if err != nil {
		return Manifest{}, err
	}
	entry, ok := catalog.newest(channel)
	if !ok || entry.Version != version || !IsNewerVersion(currentVersion, entry.Version) {
		return Manifest{}, ErrUpgradeOptionNotFound
	}
	tag := strings.TrimSpace(entry.Tag)
	if tag == "" {
		tag = entry.Version
	}
	manifest := Manifest{
		Channel: channel, Version: entry.Version, Tag: tag,
		ImageRef: entry.ImageRef, ImageDigest: entry.ImageDigest, PublishedAt: entry.PublishedAt, SignatureB64: entry.SignatureB64,
	}
	if err := VerifyManifest(manifest, s.publicKeyB64); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}
