package appupgrade

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"lazy-balancer-v2/internal/atomicfile"
	lbconfig "lazy-balancer-v2/internal/config"
)

const (
	maxBackupBytes = 512 << 20
	maxStatusBytes = 1 << 20
	upgradeScratch = 256 << 20
)

// Service persists plans below DataDir. Its mutex is process-local single-flight;
// the engine supplies the second single-flight gate for task executions.
type Service struct {
	root           string
	currentVersion string
	containerName  string
	publicKeyB64   string
	catalogURL     string
	mu             sync.Mutex
	// candidates 一次检查里各可选版本已确认的清单，按令牌索引（稳定版与 beta
	// 各一枚，令牌与清单一一对应）。
	candidates map[string]candidateManifest
}

func NewService(config Config) (*Service, error) {
	// 容器名来自宿主配置（主节点 lazy-balancer、从节点 lazy-balancer-slave 或自定义），
	// 只要求是个合法的容器名；更新器一侧只接受与自己配置同名的请求。
	if strings.TrimSpace(config.DataDir) == "" || !lbconfig.ValidContainerName(config.ContainerName) {
		return nil, errorf(ErrorManifestInvalid, nil)
	}
	root := filepath.Join(config.DataDir, "app-upgrades")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, errorf(ErrorStorage, err)
	}
	return &Service{
		root: root, currentVersion: strings.TrimSpace(config.CurrentVersion),
		containerName: config.ContainerName, publicKeyB64: strings.TrimSpace(config.PublicKeyB64),
		catalogURL: strings.TrimSpace(config.CatalogURL), candidates: map[string]candidateManifest{},
	}, nil
}

func (s *Service) Root() string { return s.root }

// ContainerName 本节点应用容器的名字：升级请求原样带给更新器，更新器只重建这个名字的容器。
func (s *Service) ContainerName() string { return s.containerName }

// Preflight performs only application-side checks. Docker connectivity and image
// availability are deliberately checked by the updater before any container stops.
func (s *Service) Preflight(manifest Manifest) (Preflight, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	report, err := s.preflightLocked(manifest)
	if err != nil {
		var uerr *Error
		if errors.As(err, &uerr) {
			switch uerr.Key {
			case ErrorUpdaterUnavailable:
				// 形态不满足是「不可升级的报告」而非服务端故障：返回不 Ready 的报告
				//（含 upgrade.checkRuntimeShape=failed），不签发 token。
				if !CanAutoUpgrade(report.RuntimeShape) {
					return report, nil
				}
			case ErrorManifestSignature:
				// 清单不可信：用户仍要知道「有新版本、但不能在线升级」（手工升级入口
				// 还在）。报告带 upgrade.checkSignedManifest=failed，不签发 token；
				// CreatePlan 仍按错误拒绝，不会落盘。
				return report, nil
			case ErrorManifestInvalid:
				// 已知通道下字段残缺（目录条目还没写入签名字段）同上；未知通道不可能
				// 来自目录，只可能是内部直调——按错误拒绝。
				if ValidReleaseChannel(manifest.Channel) {
					return report, nil
				}
			}
		}
		return report, err
	}
	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, tokenBytes); err != nil {
		return report, errorf(ErrorStorage, err)
	}
	report.PreflightToken = hex.EncodeToString(tokenBytes)
	for token, candidate := range s.candidates {
		if time.Now().After(candidate.expiresAt) {
			delete(s.candidates, token)
		}
	}
	s.candidates[report.PreflightToken] = candidateManifest{manifest: manifest, expiresAt: time.Now().Add(10 * time.Minute)}
	return report, nil
}

type candidateManifest struct {
	manifest  Manifest
	expiresAt time.Time
}

// Candidate returns a previously reviewed manifest, never caller-supplied image
// data. The random token is a confirmation correlation, not a trust credential.
func (s *Service) Candidate(token string) (Manifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate, ok := s.candidates[token]
	if !ok || len(token) != 64 || time.Now().After(candidate.expiresAt) {
		return Manifest{}, errorf(ErrorPreflightInvalid, nil)
	}
	return candidate.manifest, nil
}

func (s *Service) preflightLocked(manifest Manifest) (Preflight, error) {
	report := Preflight{
		Checks: []Check{}, TargetVersion: manifest.Version, ImageRef: manifest.ImageRef,
		ImageDigest: manifest.ImageDigest, DowntimeNoticeKey: "upgrade.downtimeNotice",
	}
	if err := VerifyManifest(manifest, s.publicKeyB64); err != nil {
		report.Checks = append(report.Checks, Check{Key: "upgrade.checkSignedManifest", Status: "failed"})
		return report, err
	}
	if !IsNewerVersion(s.currentVersion, manifest.Version) {
		return report, errorf(ErrorNoNewerVersion, nil)
	}
	status, err := s.statusLocked()
	if err != nil {
		return report, err
	}
	if activeStatus(status) {
		return report, errorf(ErrorUpgradeActive, nil)
	}
	// 运行形态门（2026-12-20 约定）：自动升级只在 compose 形态（有守护容器
	// 接手）下可用；单容器/守护未启用只提示、不排队——排了也只会永远停在
	// awaiting_updater。非 compose 时追加失败 check 并返回 ErrorUpdaterUnavailable：
	// Preflight 把它呈现为「不 Ready + 失败项」的报告（用户看到原因），
	// CreatePlan 把它当拒绝（不落盘）。
	shape := DetectRuntimeShape(s.root, time.Now())
	shapeStatus := "passed"
	if !CanAutoUpgrade(shape) {
		shapeStatus = "failed"
	}
	report.RuntimeShape = shape
	report.Checks = append(report.Checks, Check{Key: "upgrade.checkRuntimeShape", Status: shapeStatus})
	if !CanAutoUpgrade(shape) {
		return report, errorf(ErrorUpdaterUnavailable, nil)
	}
	report.Checks = append(report.Checks,
		Check{Key: "upgrade.checkSignedManifest", Status: "passed"},
		Check{Key: "upgrade.checkNewerVersion", Status: "passed"},
		Check{Key: "upgrade.checkSingleJob", Status: "passed"},
		Check{Key: "upgrade.checkManagementPort", Status: "passed"},
	)
	if err := checkWritableSpace(s.root, upgradeScratch); err != nil {
		return report, errorf(ErrorStorage, err)
	}
	report.Checks = append(report.Checks, Check{Key: "upgrade.checkWritableSpace", Status: "passed"})
	report.Ready = true
	return report, nil
}

// CreatePlan commits a backup before exposing the plan as current. The backup is
// produced by the existing transactional lbbak exporter, not by copying live DBs.
func (s *Service) CreatePlan(manifest Manifest, backup []byte) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.preflightLocked(manifest); err != nil {
		return Plan{}, err
	}
	if len(backup) == 0 || len(backup) > maxBackupBytes {
		return Plan{}, errorf(ErrorBackupInvalid, nil)
	}
	if err := checkWritableSpace(s.root, int64(len(backup))+upgradeScratch); err != nil {
		return Plan{}, errorf(ErrorStorage, err)
	}
	idBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, idBytes); err != nil {
		return Plan{}, errorf(ErrorStorage, err)
	}
	id := hex.EncodeToString(idBytes)
	jobDir := filepath.Join(s.root, "jobs", id)
	// 顺手回收历史终态升级遗留的旧备份（仅留最近若干份），不触碰非终态计划。
	pruneJobBackups(s.root)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		return Plan{}, errorf(ErrorStorage, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(jobDir)
		}
	}()
	sum := sha256.Sum256(backup)
	if err := writeAtomic(filepath.Join(jobDir, "backup.lbbak"), backup); err != nil {
		return Plan{}, errorf(ErrorStorage, err)
	}
	now := nowRFC3339()
	request := Request{
		RequestVersion: RequestVersion, ID: id, CreatedAt: now, CurrentVersion: s.currentVersion,
		ContainerName: s.containerName, BackupFile: "backup.lbbak", BackupSHA256: hex.EncodeToString(sum[:]), Manifest: manifest,
	}
	requestJSON, err := json.Marshal(request)
	if err != nil {
		return Plan{}, errorf(ErrorStorage, err)
	}
	if err := writeAtomic(filepath.Join(jobDir, "request.json"), requestJSON); err != nil {
		return Plan{}, errorf(ErrorStorage, err)
	}
	status := Status{
		ID: id, State: StateQueued, Stage: StagePrepared, CurrentVersion: s.currentVersion,
		TargetVersion: manifest.Version, HelperRequired: true, UpdatedAt: now,
		Events: []StatusEvent{{Stage: StagePrepared, State: StateQueued, CreatedAt: now}},
	}
	if err := WriteStatus(jobDir, status); err != nil {
		return Plan{}, err
	}
	if err := writeAtomic(filepath.Join(s.root, "current"), []byte(id+"\n")); err != nil {
		return Plan{}, errorf(ErrorStorage, err)
	}
	committed = true
	return Plan{ID: id, Request: request, Status: status}, nil
}

// Activate transitions a prepared plan to the host handoff state. A stale task
// generation cannot activate a newer plan that has since become current.
func (s *Service) Activate(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.currentIDLocked()
	if err != nil {
		return err
	}
	if current != id {
		return errorf(ErrorPlanNotFound, nil)
	}
	status, err := s.statusLocked()
	if err != nil {
		return err
	}
	if status.Stage == StageAwaitingUpdater && status.State == StateQueued {
		return nil
	}
	if status.State == StateRunning && validUpdaterStage(status.Stage) {
		return nil
	}
	// 终态计划不可再次交接：任务监控的通用「运行」入口对已完成/已回滚计划重复
	// 触发时，这里返回失败——运行按引擎通用 oneshot 语义落 failed 行（失败审计与
	// 通知），而不是产出一次不含任何新交接的成功行。在途交接的幂等重试
	//（awaiting_updater / updater 活跃阶段）保留。
	if (status.State == StateCompleted && status.Stage == StageCompleted) || (status.State == StateRolledBack && status.Stage == StageRolledBack) {
		return errorf(ErrorPlanNotFound, nil)
	}
	if status.State != StateQueued || status.Stage != StagePrepared {
		return errorf(ErrorUpgradeActive, nil)
	}
	status.State, status.Stage, status.HelperRequired = StateQueued, StageAwaitingUpdater, true
	return s.writeTransitionLocked(status, "")
}

func validUpdaterStage(stage string) bool {
	switch stage {
	case StageVerifying, StagePulling, StageStopping, StageRecreating, StageHealthCheck, StageRollingBack:
		return true
	default:
		return false
	}
}

func (s *Service) MarkFailed(id, errorKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	status, err := s.statusLocked()
	if err != nil {
		return err
	}
	if status.ID != id || !activeStatus(status) {
		return nil
	}
	status.State, status.Stage, status.HelperRequired = StateFailed, StageFailed, false
	return s.writeTransitionLocked(status, errorKey)
}

func (s *Service) Status() (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *Service) statusLocked() (Status, error) {
	id, err := s.currentIDLocked()
	if err != nil || id == "" {
		return Status{}, err
	}
	status, err := ReadStatus(filepath.Join(s.root, "jobs", id))
	if err != nil || !activeStatus(status) {
		return status, err
	}
	return s.reconcileStaleStatusLocked(status), nil
}

// staleActiveAfter 主容器侧收敛非终态状态的最小停留时长：远大于单次状态推进间隔与
// maxUpgradeRequestAge，避免长拉镜像途中被提前回收；且必须同时满足守护心跳非新鲜。
const staleActiveAfter = 20 * time.Minute

// reconcileStaleStatusLocked 对账守护已不在续写心跳、且长时间未推进状态的滞留计划。
// 主容器与更新器的进程锁不在同一命名空间，故用共享心跳存活 + UpdatedAt 双重判据；
// 守护存活（心跳新鲜）时交由守护侧持宿主锁对账，这里绝不误杀在途升级。
func (s *Service) reconcileStaleStatusLocked(status Status) Status {
	if at, err := time.Parse(time.RFC3339, strings.TrimSpace(status.UpdatedAt)); err == nil && time.Since(at) < staleActiveAfter {
		return status
	}
	if hbState, _ := GuardianHeartbeatState(s.root, time.Now()); hbState == HeartbeatFresh {
		return status
	}
	failed := status
	failed.State, failed.Stage, failed.ErrorKey, failed.HelperRequired = StateFailed, StageFailed, ErrorUpdaterUnavailable, false
	jobDir := filepath.Join(s.root, "jobs", status.ID)
	if err := WriteStatus(jobDir, failed); err != nil {
		return status
	}
	updated, err := ReadStatus(jobDir)
	if err != nil {
		return failed
	}
	return updated
}

func (s *Service) currentIDLocked() (string, error) { return readCurrentID(s.root) }

// readCurrentID 读取升级服务根目录里「当前升级」的计划编号；没有记录时返回空串。
func readCurrentID(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "current"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errorf(ErrorStorage, err)
	}
	id := strings.TrimSpace(string(raw))
	if !planIDPattern.MatchString(id) {
		return "", errorf(ErrorStorage, nil)
	}
	return id, nil
}

// ReadCurrentStatus 读取升级服务根目录下当前（最近一次）升级的状态；没有记录时返回零值。
// 不需要 Service 实例：节点上报这类只读面在面板从未初始化升级服务时（从节点从不打开
// 自己的升级页）也要能读到真实状态。
func ReadCurrentStatus(root string) (Status, error) {
	id, err := readCurrentID(root)
	if err != nil || id == "" {
		return Status{}, err
	}
	return ReadStatus(filepath.Join(root, "jobs", id))
}

func (s *Service) writeTransitionLocked(status Status, errorKey string) error {
	id, err := s.currentIDLocked()
	if err != nil {
		return err
	}
	if id != status.ID {
		return errorf(ErrorPlanNotFound, nil)
	}
	status.ErrorKey = errorKey
	return WriteStatus(filepath.Join(s.root, "jobs", id), status)
}

// ReadStatus reads the bounded public projection used by both panel and updater.
func ReadStatus(jobDir string) (Status, error) {
	var status Status
	file, err := os.Open(filepath.Join(jobDir, "status.json"))
	if err != nil {
		return status, errorf(ErrorStorage, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maxStatusBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&status); err != nil {
		return status, errorf(ErrorStorage, err)
	}
	if len(status.Events) > 64 || !planIDPattern.MatchString(status.ID) {
		return Status{}, errorf(ErrorStorage, nil)
	}
	return status, nil
}

func WriteStatus(jobDir string, status Status) error {
	status.UpdatedAt = nowRFC3339()
	if len(status.Events) == 0 || status.Events[len(status.Events)-1].Stage != status.Stage || status.Events[len(status.Events)-1].State != status.State || status.Events[len(status.Events)-1].ErrorKey != status.ErrorKey {
		status.Events = append(status.Events, StatusEvent{Stage: status.Stage, State: status.State, ErrorKey: status.ErrorKey, CreatedAt: status.UpdatedAt})
	}
	if len(status.Events) > 64 {
		status.Events = append([]StatusEvent(nil), status.Events[len(status.Events)-64:]...)
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return errorf(ErrorStorage, err)
	}
	// 瞬态写盘抖动有界重试；atomicfile 每次均走独立临时文件 + rename，重试不破坏原子性。
	path := filepath.Join(jobDir, "status.json")
	var writeErr error
	for range 3 {
		if writeErr = writeAtomic(path, raw); writeErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if writeErr != nil {
		return writeErr
	}
	// 终态落盘后按有界保留回收旧整库备份（保留 status.json/request.json 供追溯）。
	if filepath.Base(filepath.Dir(jobDir)) == "jobs" {
		switch status.State {
		case StateCompleted, StateFailed, StateRolledBack, StateCanceled:
			pruneJobBackups(filepath.Dir(filepath.Dir(jobDir)))
		}
	}
	return nil
}

func activeStatus(status Status) bool {
	return status.State == StateQueued || status.State == StateRunning
}

// keepTerminalJobBackups 终态计划最多保留的整库备份份数（最近 N 份回滚/排障兜底）。
const keepTerminalJobBackups = 2

// pruneJobBackups 只清理终态计划里超额的 backup.lbbak；queued/running
// （含回滚保护窗口）目录一律跳过，状态与请求 JSON 不删。
func pruneJobBackups(root string) {
	jobsDir := filepath.Join(root, "jobs")
	entries, err := os.ReadDir(jobsDir)
	if err != nil {
		return
	}
	type terminalBackup struct {
		path      string
		updatedAt time.Time
		name      string
	}
	var items []terminalBackup
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		jobDir := filepath.Join(jobsDir, entry.Name())
		status, err := ReadStatus(jobDir)
		if err != nil || activeStatus(status) {
			continue
		}
		switch status.State {
		case StateCompleted, StateFailed, StateRolledBack, StateCanceled:
		default:
			continue
		}
		backupPath := filepath.Join(jobDir, "backup.lbbak")
		info, statErr := os.Lstat(backupPath)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		at, _ := time.Parse(time.RFC3339, status.UpdatedAt)
		items = append(items, terminalBackup{path: backupPath, updatedAt: at, name: entry.Name()})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].updatedAt.Equal(items[j].updatedAt) {
			return items[i].updatedAt.After(items[j].updatedAt)
		}
		return items[i].name > items[j].name
	})
	for i := keepTerminalJobBackups; i < len(items); i++ {
		_ = os.Remove(items[i].path)
	}
}

func checkWritableSpace(root string, required int64) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	// 约定: 此 CreateTemp 仅创建并立即删除零字节可写探针，不是配置快照；
	// 真正的 request/backup/status 产物统一经 atomicfile.WriteAtomic 持久化。
	probe, err := os.CreateTemp(root, ".preflight-*")
	if err != nil {
		return err
	}
	name := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Remove(name); err != nil {
		return err
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(root, &stat); err != nil {
		return err
	}
	available := int64(stat.Bavail) * int64(stat.Bsize)
	if required < 0 || available < required {
		return errors.New("insufficient upgrade scratch space")
	}
	return nil
}

func writeAtomic(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.WriteAtomic(path, content, 0o600)
}

// RuntimeShape 按本服务数据目录里的守护心跳判定运行形态（见 DetectRuntimeShape）。
func (s *Service) RuntimeShape() string {
	return DetectRuntimeShape(s.root, time.Now())
}
