package services

// LazySoft 版本检查：按当前版本的通道（带 -beta 后缀=beta，否则 stable）向云端
// 取最新版本清单，用配置的签名公钥验签。只有验签通过、通道相符的清单才对外
// 暴露「有更新」——版本清单会把用户引向一个镜像摘要，被篡改的应答等于把用户
// 引向攻击者的镜像，所以不可信的应答一个字段都不暴露。失败的检查保留上一次
// 已验证的结果并记下失败的稳定键。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/lazysoftsig"
)

var (
	// ErrLazySoftReleaseSignatureInvalid 版本清单验签不过（含通道不符、字段缺失）。
	ErrLazySoftReleaseSignatureInvalid = errors.New("版本清单签名校验失败")
	// ErrLazySoftNoRelease 该通道在云端尚无发布。
	ErrLazySoftNoRelease = errors.New("该通道尚无发布")
)

// 版本检查失败原因的稳定键（前端据此按界面语言展示）。
const (
	ReleaseCheckErrorManifestKey = "license.manifestKeyMissing"
	ReleaseCheckErrorNoRelease   = "license.releaseCheckNoRelease"
	ReleaseCheckErrorSignature   = "license.releaseCheckSignatureInvalid"
	ReleaseCheckErrorUnavailable = "license.releaseCheckUnavailable"
	ReleaseCheckErrorFrozen      = "license.releaseCheckUpdateServiceExpired"
)

// ReleaseInfo 最近一次版本检查的结果。
type ReleaseInfo struct {
	Channel           string `json:"channel"`
	CurrentVersion    string `json:"current_version"`
	LatestVersion     string `json:"latest_version,omitempty"`
	LatestTag         string `json:"latest_tag,omitempty"`
	ReleaseNotesEN    string `json:"release_notes_en,omitempty"`
	ReleaseNotesZH    string `json:"release_notes_zh,omitempty"`
	ImageRef          string `json:"image_ref,omitempty"`
	ImageDigest       string `json:"image_digest,omitempty"`
	PublishedAt       string `json:"published_at,omitempty"`
	UpdateAvailable   bool   `json:"update_available"`
	SignatureVerified bool   `json:"signature_verified"`
	CheckedAt         string `json:"checked_at,omitempty"`
	// CheckErrorKey 最近一次检查失败的原因键；空=最近一次检查成功。
	CheckErrorKey string `json:"check_error_key,omitempty"`
}

var latestReleaseInfo atomic.Pointer[ReleaseInfo]

// LatestReleaseInfo 最近一次版本检查的结果（进程内状态，尚未检查过时为零值）。
func LatestReleaseInfo() ReleaseInfo {
	if info := latestReleaseInfo.Load(); info != nil {
		return *info
	}
	return ReleaseInfo{}
}

// ReleaseChannelForVersion 当前版本所属的更新通道。
func ReleaseChannelForVersion(version string) string {
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(version)), "-beta") {
		return "beta"
	}
	return "stable"
}

// checkLatestRelease 向云端检查当前通道的最新版本。
func checkLatestRelease(ctx context.Context, currentVersion string) (ReleaseInfo, error) {
	info := ReleaseInfo{Channel: ReleaseChannelForVersion(currentVersion), CurrentVersion: strings.TrimSpace(currentVersion)}
	key := lazySoftManifestKey()
	if key == "" {
		return recordReleaseCheckFailure(info, ErrLazySoftManifestKeyMissing)
	}
	settings := lazySoftCloud.Load()
	if settings == nil || settings.URL == "" {
		return recordReleaseCheckFailure(info, ErrLazySoftCloudNotConfigured)
	}
	// 版本清单是公开端点：不带节点凭据。
	answer, err := NewLazySoftCloudClient(settings.URL, nil).LatestRelease(ctx, info.Channel)
	if err != nil {
		var cloudErr *LazySoftCloudError
		if errors.As(err, &cloudErr) && cloudErr.Status == http.StatusNotFound {
			return recordReleaseCheckFailure(info, ErrLazySoftNoRelease)
		}
		return recordReleaseCheckFailure(info, fmt.Errorf("获取版本清单失败: %w", err))
	}
	if err := verifyRelease(answer, info.Channel, key); err != nil {
		return recordReleaseCheckFailure(info, err)
	}
	release := answer.Release
	info.LatestVersion, info.LatestTag = release.Version, release.Tag
	info.ReleaseNotesEN, info.ReleaseNotesZH = release.ReleaseNotesEN, release.ReleaseNotesZH
	info.ImageRef, info.ImageDigest, info.PublishedAt = release.ImageRef, release.ImageDigest, release.PublishedAt
	info.SignatureVerified = true
	info.UpdateAvailable = IsNewerVersion(info.CurrentVersion, release.Version)
	info.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	latestReleaseInfo.Store(&info)
	return info, nil
}

// verifyRelease 通道相符、关键字段齐全、Ed25519 签名匹配配置的公钥。
func verifyRelease(answer LazySoftLatestRelease, channel, publicKeyB64 string) error {
	public, err := lazysoftsig.ParsePublicKey(publicKeyB64)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrLazySoftManifestKeyMissing, err)
	}
	release := answer.Release
	if release.Channel != channel || release.Version == "" || release.Tag == "" || release.ImageRef == "" {
		return fmt.Errorf("%w: 通道或字段不符", ErrLazySoftReleaseSignatureInvalid)
	}
	digest := lazysoftsig.ReleaseDigest(release.Channel, release.Version, release.Tag, release.ImageRef, release.ImageDigest)
	if err := lazysoftsig.Verify(public, digest, release.SignatureB64); err != nil {
		return fmt.Errorf("%w: %v", ErrLazySoftReleaseSignatureInvalid, err)
	}
	return nil
}

// recordReleaseCheckFailure 记一次失败的检查：同通道的上一次已验证结果原样
// 保留，只标注失败原因键；不可信的应答不进入状态。
func recordReleaseCheckFailure(info ReleaseInfo, cause error) (ReleaseInfo, error) {
	if previous := latestReleaseInfo.Load(); previous != nil && previous.Channel == info.Channel {
		info = *previous
		info.CurrentVersion = strings.TrimSpace(info.CurrentVersion)
	}
	switch {
	case errors.Is(cause, ErrLazySoftManifestKeyMissing):
		info.CheckErrorKey = ReleaseCheckErrorManifestKey
	case errors.Is(cause, ErrLazySoftNoRelease):
		info.CheckErrorKey = ReleaseCheckErrorNoRelease
	case errors.Is(cause, ErrLazySoftReleaseSignatureInvalid):
		info.CheckErrorKey = ReleaseCheckErrorSignature
	default:
		info.CheckErrorKey = ReleaseCheckErrorUnavailable
	}
	latestReleaseInfo.Store(&info)
	return info, cause
}

// releaseVersion 解析后的版本号：三段数字 + 可选的预发布后缀。
type releaseVersion struct {
	major, minor, patch int
	pre                 string
}

// IsNewerVersion 候选版本是否比当前版本新。任一侧解析不了（含未注入版本的
// "unknown"）都判为不新——提示更新必须建立在双方版本都明确的基础上。
func IsNewerVersion(current, candidate string) bool {
	currentVersion, currentOK := parseReleaseVersion(current)
	candidateVersion, candidateOK := parseReleaseVersion(candidate)
	if !currentOK || !candidateOK {
		return false
	}
	if candidateVersion.major != currentVersion.major {
		return candidateVersion.major > currentVersion.major
	}
	if candidateVersion.minor != currentVersion.minor {
		return candidateVersion.minor > currentVersion.minor
	}
	if candidateVersion.patch != currentVersion.patch {
		return candidateVersion.patch > currentVersion.patch
	}
	switch {
	case currentVersion.pre == candidateVersion.pre:
		return false
	case candidateVersion.pre == "":
		return true // 预发布 → 同版本号的正式版
	case currentVersion.pre == "":
		return false // 正式版不提示「升级」到同版本号的预发布
	default:
		return currentVersion.pre < candidateVersion.pre
	}
}

func parseReleaseVersion(raw string) (releaseVersion, bool) {
	var version releaseVersion
	text := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "v")
	if dash := strings.IndexByte(text, '-'); dash >= 0 {
		version.pre, text = text[dash+1:], text[:dash]
	}
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return version, false
	}
	numbers := make([]int, 3)
	for index, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 || (len(part) > 1 && part[0] == '0') {
			return version, false
		}
		numbers[index] = number
	}
	version.major, version.minor, version.patch = numbers[0], numbers[1], numbers[2]
	return version, true
}
