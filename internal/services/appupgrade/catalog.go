package appupgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// 官网版本目录是「检查升级」的唯一来源（2026-12-21 约定）：不再有定时版本
// 检查任务，不依赖云服务。目录条目的 tag / image_ref / image_digest /
// signature_b64 在发版时由签发结果写入；签名范围与清单同一格式
// （lazysoftsig.ReleaseDigest），验签用节点内置的官方根公钥。

// OfficialCatalogURL 官网版本目录地址。
const OfficialCatalogURL = "https://www.lazybalancer.org/versions.json"

// maxCatalogBytes 目录响应的大小上限（官网目录目前约 26KB）。
const maxCatalogBytes = 1 << 20

// catalogWarnLog 目录解析告警输出接缝：包边界不允许导入 services 的分级 Logf，
// 默认写标准库 log；services 侧 init 注入 Logf("warn", ...)（同 dnsproviders 接缝），
// 使告警与全局日志级别过滤/JSON 输出同形态。
var catalogWarnLog = func(format string, args ...any) { log.Printf("warn: "+format, args...) }

// SetWarnLogger 注入分级告警输出（生产由 services 包 init 调用；nil 忽略）。
func SetWarnLogger(fn func(format string, args ...any)) {
	if fn != nil {
		catalogWarnLog = fn
	}
}

// catalogFetchTimeout 拉目录的总超时：检查由用户点按钮触发，失败必须尽快返回。
const catalogFetchTimeout = 5 * time.Second

// catalogMaxRedirects 拉目录允许的最多跳转次数。
const catalogMaxRedirects = 5

// catalogHTTPClient 拉目录专用客户端；沿用标准传输（遵循环境代理设置），跳转受
// catalogRedirectPolicy 约束。
var catalogHTTPClient = &http.Client{Timeout: catalogFetchTimeout, CheckRedirect: catalogRedirectPolicy}

// catalogRedirectPolicy 起始地址是 https 时，后续每一跳都必须仍是 https。清单本身有签名，
// 但目录里的版本号与更新说明不在签名内——一次降到明文的跳转就足以把它们换掉。起始就是
// http 的地址（测试、本机部署）不作此限制。
func catalogRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= catalogMaxRedirects {
		return errors.New("catalog redirect limit exceeded")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("catalog redirect leaves https for " + req.URL.Scheme)
	}
	return nil
}

// catalogEntry 目录里的一条版本目录。只声明节点消费的字段，其余原样忽略。
type catalogEntry struct {
	Channel      string   `json:"channel"`
	Version      string   `json:"version"`
	Tag          string   `json:"tag"`
	ImageRef     string   `json:"image_ref"`
	ImageDigest  string   `json:"image_digest"`
	PublishedAt  string   `json:"date"`
	SignatureB64 string   `json:"signature_b64"`
	Theme        string   `json:"theme"`
	Notes        []string `json:"notes"`
}

// officialCatalog versions.json 的消费面形状。
type officialCatalog struct {
	Versions []catalogEntry `json:"versions"`
}

// fetchOfficialCatalog 拉取并解析官网版本目录。连接失败、非 200、超过大小上限、
// 不是 JSON 一律以 ErrorCatalogUnavailable 失败——原因留在 Cause 里给运维日志，
// 界面只拿到稳定键（走顶部提示）。
func fetchOfficialCatalog(ctx context.Context, rawURL string) (officialCatalog, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return officialCatalog{}, errorf(ErrorCatalogUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := catalogHTTPClient.Do(req)
	if err != nil {
		return officialCatalog{}, errorf(ErrorCatalogUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return officialCatalog{}, errorf(ErrorCatalogUnavailable, errors.New("catalog http "+http.StatusText(resp.StatusCode)))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCatalogBytes+1))
	if err != nil {
		return officialCatalog{}, errorf(ErrorCatalogUnavailable, err)
	}
	if len(body) > maxCatalogBytes {
		return officialCatalog{}, errorf(ErrorCatalogUnavailable, errors.New("catalog exceeds size limit"))
	}
	var catalog officialCatalog
	if err := json.Unmarshal(body, &catalog); err != nil {
		return officialCatalog{}, errorf(ErrorCatalogUnavailable, err)
	}
	return sanitizeCatalog(catalog), nil
}

// sanitizeCatalog 在目录进入消费面前剔除版本不可解析的条目并逐条留痕。判据与
// 版本比较同一套 parseVersion——不在两处各写一套文法。否则同通道第一条畸形
// 版本会占据 newest：检查升级与替从节点列版本都以「已是最新」结束，ManifestFor
// 对合法版本报选项不存在，该通道全部合法更新被隐藏。空版本条目不在此处理
// （newest 本就跳过它们，无隐藏更新的效果）。
func sanitizeCatalog(catalog officialCatalog) officialCatalog {
	kept := make([]catalogEntry, 0, len(catalog.Versions))
	for _, entry := range catalog.Versions {
		if entry.Version != "" {
			if _, _, ok := parseVersion(entry.Version); !ok {
				catalogWarnLog("官网版本目录条目版本不可解析，已跳过不参与最新竞争（channel=%s version=%q）", entry.Channel, entry.Version)
				continue
			}
		}
		kept = append(kept, entry)
	}
	catalog.Versions = kept
	return catalog
}

// newest 返回指定通道里版本最高的一条：按版本比较，不按数组顺序；别的通道
// （含 retired）不参与。
func (c officialCatalog) newest(channel string) (catalogEntry, bool) {
	var best catalogEntry
	found := false
	for _, entry := range c.Versions {
		if entry.Channel != channel || strings.TrimSpace(entry.Version) == "" {
			continue
		}
		if !found || IsNewerVersion(best.Version, entry.Version) {
			best, found = entry, true
		}
	}
	return best, found
}

// checkChannels 可选版本的列出顺序：正式版在前、测试版在后。
var checkChannels = []string{ChannelStable, ChannelBeta}

// Check 是一次「检查升级」的全部：取官网版本目录 → 正式版与 beta 各取最新一条、
// 只留比当前版本新的 → 逐个交给 Preflight 验签并做本地升级前检查。
//
//   - 目录取不到：ErrorCatalogUnavailable；
//   - 两个通道都没有比当前更高的版本：ErrorNoNewerVersion；
//   - 其余：每个可选版本带自己的升级结论（含更新主题与说明，供界面展示）。
//     清单不可信或运行形态不满足时是不 Ready 的结论，不是错误。
func (s *Service) Check(ctx context.Context) (CheckResult, error) {
	catalogURL := strings.TrimSpace(s.catalogURL)
	if catalogURL == "" {
		catalogURL = OfficialCatalogURL
	}
	catalog, err := fetchOfficialCatalog(ctx, catalogURL)
	if err != nil {
		return CheckResult{}, err
	}
	result := CheckResult{CurrentVersion: s.currentVersion, Options: []ReleaseOption{}}
	for _, channel := range checkChannels {
		entry, ok := catalog.newest(channel)
		if !ok || !IsNewerVersion(s.currentVersion, entry.Version) {
			continue
		}
		tag := strings.TrimSpace(entry.Tag)
		if tag == "" {
			tag = entry.Version
		}
		report, err := s.Preflight(Manifest{
			Channel: channel, Version: entry.Version, Tag: tag,
			ImageRef: entry.ImageRef, ImageDigest: entry.ImageDigest, PublishedAt: entry.PublishedAt, SignatureB64: entry.SignatureB64,
		})
		if err != nil {
			return CheckResult{}, err
		}
		notes := entry.Notes
		if notes == nil {
			notes = []string{}
		}
		result.Options = append(result.Options, ReleaseOption{
			Channel: channel, Version: entry.Version, Theme: entry.Theme, Notes: notes, PublishedAt: entry.PublishedAt, Preflight: report,
		})
	}
	if len(result.Options) == 0 {
		// 已是最新也是一次完成的检查：落盘 latest 结论，「版本检查」行才有真实的检查时间。
		s.recordLastCheck(LastCheck{CheckedAt: nowRFC3339(), Result: LastCheckResultLatest, CurrentVersion: s.currentVersion})
		return CheckResult{}, errorf(ErrorNoNewerVersion, nil)
	}
	record := LastCheck{CheckedAt: nowRFC3339(), Result: LastCheckResultAvailable, CurrentVersion: s.currentVersion}
	for _, option := range result.Options {
		switch option.Channel {
		case ChannelStable:
			record.StableVersion = option.Version
		case ChannelBeta:
			record.BetaVersion = option.Version
		}
	}
	s.recordLastCheck(record)
	return result, nil
}
