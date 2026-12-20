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

type Config struct {
	DataDir        string
	CurrentVersion string
	Channel        string
	ContainerName  string
	PublicKeyB64   string
}

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }
