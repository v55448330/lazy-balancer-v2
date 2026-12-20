// Package appupgrade owns signed application-upgrade plans and their persistent,
// language-neutral status projection. It never talks to the Docker socket: the
// one-shot cmd/updater process is the only Docker client.
package appupgrade

import (
	"fmt"
	"time"
)

const (
	RequestVersion       = 1
	DefaultContainerName = "lazy-balancer"

	// 版本目录与清单只有这两个通道。检查更新不区分节点当前所在通道
	//（2026-12-21 用户裁定）：稳定版节点可以升级到更新的 beta，beta 节点可以
	// 升级到更新的正式版；通道字段在签名范围内，改不了。
	ChannelStable = "stable"
	ChannelBeta   = "beta"

	StateQueued     = "queued"
	StateRunning    = "running"
	StateCompleted  = "completed"
	StateFailed     = "failed"
	StateRolledBack = "rolled_back"
	StateCanceled   = "canceled"

	StagePrepared        = "prepared"
	StageAwaitingUpdater = "awaiting_updater"
	StageVerifying       = "verifying"
	StagePulling         = "pulling"
	StageStopping        = "stopping"
	StageRecreating      = "recreating"
	StageHealthCheck     = "health_check"
	StageRollingBack     = "rolling_back"
	StageCompleted       = "completed"
	StageFailed          = "failed"
	StageRolledBack      = "rolled_back"

	ErrorManifestSignature  = "upgrade.manifestSignatureInvalid"
	ErrorManifestInvalid    = "upgrade.manifestInvalid"
	ErrorNoNewerVersion     = "upgrade.noNewerVersion"
	ErrorUpgradeActive      = "upgrade.active"
	ErrorPlanNotFound       = "upgrade.planNotFound"
	ErrorStorage            = "upgrade.storageUnavailable"
	ErrorBackupInvalid      = "upgrade.backupInvalid"
	ErrorUpdaterUnavailable = "upgrade.updaterUnavailable"
	ErrorRequestInvalid     = "upgrade.requestInvalid"
	ErrorPreflightInvalid   = "upgrade.preflightInvalid"
	ErrorDockerUnavailable  = "upgrade.dockerUnavailable"
	ErrorImageDigest        = "upgrade.imageDigestMismatch"
	ErrorHealthGate         = "upgrade.healthGateFailed"
	ErrorRollback           = "upgrade.rollbackFailed"
	// ErrorCatalogUnavailable 官网版本目录取不到（连接失败、非 200、超过大小上限、不是 JSON）。
	ErrorCatalogUnavailable = "upgrade.catalogUnavailable"
)

// Error is safe to return to an administrator: Key is stable and contains no
// host paths, registry responses, commands, tokens, or other sensitive detail.
type Error struct {
	Key   string
	Cause error
}

func (e *Error) Error() string { return e.Key }
func (e *Error) Unwrap() error { return e.Cause }

func errorf(key string, cause error) error {
	if cause == nil {
		return &Error{Key: key}
	}
	return &Error{Key: key, Cause: fmt.Errorf("%s: %w", key, cause)}
}

// Manifest is the signed release payload. SignatureB64 signs the release digest,
// not an arbitrary JSON serialization.
type Manifest struct {
	Channel      string `json:"channel"`
	Version      string `json:"version"`
	Tag          string `json:"tag"`
	ImageRef     string `json:"image_ref"`
	ImageDigest  string `json:"image_digest"`
	PublishedAt  string `json:"published_at,omitempty"`
	SignatureB64 string `json:"signature_b64"`
}

// Request is the complete host handoff. The updater obtains its trust root from
// host configuration, never from this request.
type Request struct {
	RequestVersion int      `json:"request_version"`
	ID             string   `json:"id"`
	CreatedAt      string   `json:"created_at"`
	CurrentVersion string   `json:"current_version"`
	ContainerName  string   `json:"container_name"`
	BackupFile     string   `json:"backup_file"`
	BackupSHA256   string   `json:"backup_sha256"`
	Manifest       Manifest `json:"manifest"`
}

// Status is the only file exposed by the maintenance server. ErrorKey is a
// semantic key, not raw Docker or process output.
type Status struct {
	ID             string        `json:"id"`
	State          string        `json:"state"`
	Stage          string        `json:"stage"`
	CurrentVersion string        `json:"current_version,omitempty"`
	TargetVersion  string        `json:"target_version,omitempty"`
	ErrorKey       string        `json:"error_key,omitempty"`
	HelperRequired bool          `json:"helper_required"`
	UpdatedAt      string        `json:"updated_at"`
	Events         []StatusEvent `json:"events"`
}

type StatusEvent struct {
	Stage     string `json:"stage"`
	State     string `json:"state"`
	ErrorKey  string `json:"error_key,omitempty"`
	CreatedAt string `json:"created_at"`
}

// Plan is returned to the management API after the consistent backup and signed
// handoff have both been committed.
type Plan struct {
	ID      string  `json:"id"`
	Request Request `json:"request"`
	Status  Status  `json:"status"`
}

type Check struct {
	Key    string `json:"key"`
	Status string `json:"status"`
}

type Preflight struct {
	Ready             bool    `json:"ready"`
	PreflightToken    string  `json:"preflight_token"`
	Checks            []Check `json:"checks"`
	TargetVersion     string  `json:"target_version"`
	ImageRef          string  `json:"image_ref"`
	ImageDigest       string  `json:"image_digest"`
	DowntimeNoticeKey string  `json:"downtime_notice_key"`
	// RuntimeShape 运行形态标识（compose / non-compose / unknown）：前端按它选
	// 词条解释为何不能自动升级。语言无关，一经发布不得改。
	RuntimeShape string `json:"runtime_shape"`
}

// ReleaseOption 目录里比当前版本新的一个可选版本，以及它的在线升级结论。
// Theme / Notes / PublishedAt 不在签名范围内，只用于界面展示。
type ReleaseOption struct {
	Channel     string    `json:"channel"`
	Version     string    `json:"version"`
	Theme       string    `json:"theme,omitempty"`
	Notes       []string  `json:"notes"`
	PublishedAt string    `json:"published_at,omitempty"`
	Preflight   Preflight `json:"preflight"`
}

// CheckResult 一次「检查升级」的结论：可选版本正式版在前、测试版在后，各至多一条。
type CheckResult struct {
	CurrentVersion string          `json:"current_version"`
	Options        []ReleaseOption `json:"options"`
}

type Config struct {
	DataDir        string
	CurrentVersion string
	ContainerName  string
	PublicKeyB64   string
	// CatalogURL 官网版本目录地址；空 = OfficialCatalogURL。内网镜像部署可指向
	// 自己的目录副本——条目仍须官方密钥签名，副本被篡改也过不了验签。
	CatalogURL string
}

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }
