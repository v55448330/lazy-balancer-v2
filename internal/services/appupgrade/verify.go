package appupgrade

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"

	"lazy-balancer-v2/internal/lazysoftsig"
)

var (
	sha256DigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	planIDPattern       = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ValidReleaseChannel 报告通道是否是版本目录与清单仅有的两个已知通道。
func ValidReleaseChannel(channel string) bool {
	return channel == ChannelStable || channel == ChannelBeta
}

// VerifyManifest authenticates every field that selects executable image content.
// The channel is part of the signed digest, so it is verified rather than required
// to equal the running version's channel: cross-channel upgrades are a user choice.
func VerifyManifest(manifest Manifest, publicKeyB64 string) error {
	if !ValidReleaseChannel(manifest.Channel) || manifest.Version == "" || manifest.Tag == "" || manifest.Tag != manifest.Version ||
		!validImageRef(manifest.ImageRef) || !sha256DigestPattern.MatchString(manifest.ImageDigest) {
		return errorf(ErrorManifestInvalid, nil)
	}
	public, err := lazysoftsig.ParsePublicKey(publicKeyB64)
	if err != nil {
		return errorf(ErrorManifestSignature, err)
	}
	digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
	if err := lazysoftsig.Verify(public, digest, manifest.SignatureB64); err != nil {
		return errorf(ErrorManifestSignature, err)
	}
	return nil
}

func validImageRef(ref string) bool {
	if ref == "" || len(ref) > 512 || strings.ContainsAny(ref, " \t\r\n@") || strings.Contains(ref, "://") {
		return false
	}
	return !strings.HasPrefix(ref, "/") && !strings.HasSuffix(ref, "/") && !strings.HasSuffix(ref, ":")
}

// PinnedReference removes an optional tag and pins the signed repository digest.
func PinnedReference(manifest Manifest) (string, error) {
	if !validImageRef(manifest.ImageRef) || !sha256DigestPattern.MatchString(manifest.ImageDigest) {
		return "", errorf(ErrorManifestInvalid, nil)
	}
	repository := manifest.ImageRef
	lastSlash, lastColon := strings.LastIndex(repository, "/"), strings.LastIndex(repository, ":")
	if lastColon > lastSlash {
		repository = repository[:lastColon]
	}
	if repository == "" {
		return "", errorf(ErrorManifestInvalid, nil)
	}
	return repository + "@" + manifest.ImageDigest, nil
}

// IsNewerVersion compares two explicit three-part versions and prerelease labels.
func IsNewerVersion(current, candidate string) bool {
	currentParts, currentPre, ok := parseVersion(current)
	if !ok {
		return false
	}
	candidateParts, candidatePre, ok := parseVersion(candidate)
	if !ok {
		return false
	}
	for index := range currentParts {
		if candidateParts[index] != currentParts[index] {
			return candidateParts[index] > currentParts[index]
		}
	}
	switch {
	case currentPre == candidatePre:
		return false
	case candidatePre == "":
		return true
	case currentPre == "":
		return false
	default:
		return comparePrerelease(candidatePre, currentPre) > 0
	}
}

// comparePrerelease 按点分标识符比较预发布段：逐段比较，数字标识符按数值且低于字母标识符，
// 字母标识符按字典序；前缀相同时段数少者为低。不能整体按字符串比——那样 beta.10 会排在
// beta.2 之前，更旧的已签清单就会被当成更新。
func comparePrerelease(candidate, current string) int {
	candidateParts, currentParts := strings.Split(candidate, "."), strings.Split(current, ".")
	for index := 0; index < len(candidateParts) && index < len(currentParts); index++ {
		if order := comparePrereleasePart(candidateParts[index], currentParts[index]); order != 0 {
			return order
		}
	}
	switch {
	case len(candidateParts) > len(currentParts):
		return 1
	case len(candidateParts) < len(currentParts):
		return -1
	default:
		return 0
	}
}

func comparePrereleasePart(candidate, current string) int {
	candidateNumber, candidateErr := strconv.Atoi(candidate)
	currentNumber, currentErr := strconv.Atoi(current)
	switch {
	case candidateErr == nil && currentErr == nil:
		return cmp.Compare(candidateNumber, currentNumber)
	case candidateErr == nil:
		return -1
	case currentErr == nil:
		return 1
	default:
		return strings.Compare(candidate, current)
	}
}

func parseVersion(raw string) ([3]int, string, bool) {
	var numbers [3]int
	text := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "v")
	pre := ""
	if dash := strings.IndexByte(text, '-'); dash >= 0 {
		pre, text = text[dash+1:], text[:dash]
		if pre == "" {
			return numbers, "", false
		}
	}
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return numbers, "", false
	}
	for index, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 || (len(part) > 1 && part[0] == '0') {
			return numbers, "", false
		}
		numbers[index] = number
	}
	return numbers, pre, true
}

// ValidPlanID 报告 id 是否为 CreatePlan 产出的计划 id 形态（32 位小写十六进制）。
// 写入（current）、读取（ReadStatus）与守护容器接手（claimable）三处共用同一判据。
func ValidPlanID(id string) bool { return planIDPattern.MatchString(id) }
