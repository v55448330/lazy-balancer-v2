package dnspod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/dnsname"
	"lazy-balancer-v2/internal/dnsprovider/internal/echo"
	"lazy-balancer-v2/internal/dnsprovider/internal/retry"
	"lazy-balancer-v2/internal/dnsprovider/ownership"
)

const apiBase = "https://dnsapi.cn/"

// logf 是包级日志接缝（镜像 ownership/acme 同型接缝）：运维告警
// 进入统一日志级别/格式链，而不是裸 log.Printf 另走一条链路。main 启动
// 早期经 SetLogf 装配；零值回退标准库。
var logf = func(level, format string, args ...any) { log.Printf(format, args...) }

// SetLogf 装配包级日志函数（main 启动早期调用；nil 忽略）。
func SetLogf(f func(level, format string, args ...any)) {
	if f != nil {
		logf = f
	}
}

// userAgent 默认值与 SetUserAgent 装配接缝（镜像 cloudflare.SetUserAgent
// 先例）：main 启动早期注入 config.Version，UA 与 APP_VERSION 同源。
var userAgent = "lazy-balancer/2.0"

// SetUserAgent 装配出网 UA 的版本段（main 启动早期调用；空串忽略）。
func SetUserAgent(v string) {
	if v != "" {
		userAgent = "lazy-balancer/" + v
	}
}

// Domain.List 分页参数：length 上限 3000（超出强制分页），maxPages 仅防御
// 忽略 offset 的异常服务端，避免死循环。翻页终止由 info.domain_total/空页
// 真判定承载；100 页（30 万域名）会把超量账户排在 30 万位之后的真实域名
// 截断成假阴性 not found（并落负缓存 60s）——提高到 1000 页（300 万域名，
// 远超真实部署面），防御语义不变（钉测见 dnspod_domainlist_bound_test.go）。
const (
	domainListPageSize = 3000
	domainListMaxPages = 1000
)

// provider 侧残余排空的 Record.List 翻页参数（与 aliyun 侧同口径）：服务端
// 对超量记录强制分页，length 取 100；pageLimit 仅防御异常服务端，避免死循环。
const (
	challengeListPageSize  = 100
	challengeListPageLimit = 20
)

// ownedRecord 记录本实例创建的记录 ID 及其挑战值，CleanUpValue 据此只删
// 属于本次签发的记录。
type ownedRecord struct {
	recordID string
	value    string
}

// Provider implements dnsprovider.Provider for DNSPod (dnsapi.cn).
type Provider struct {
	// loginToken 凭据保持私有——导出字段任何一次 %+v/JSON 序列化即泄密。
	// 生产读取全部是包内直读（构造 API 请求、缓存键派生）；本包不提供凭据
	// 访问器，日志/序列化形态走 String()（只暴露账户摘要）。
	loginToken string
	client     *http.Client
	mu         sync.Mutex
	owned      map[string][]ownedRecord
	ownership  *ownership.Store
	// account 是本实例凭据的账户摘要，写入所有权条目并参与
	// 清理归属判定：换凭据后旧条目的 record_id 属于另一个账户，按它删除会
	// 命中新账户下的无关记录。
	account string
}

// String 脱敏形态：只暴露账户摘要，任何日志/序列化路径不得回显凭据。
func (p *Provider) String() string { return "dnspod.Provider{account:" + p.account + "}" }

func NewPersistent(loginToken, dataDir string) (*Provider, error) {
	store, err := ownership.New(dataDir)
	if err != nil {
		return nil, err
	}
	provider := New(loginToken)
	provider.ownership = store
	return provider, nil
}

// New creates a DNSPod provider. loginToken must be "id,key" format.
func New(loginToken string) *Provider {
	return &Provider{
		loginToken: loginToken,
		client: &http.Client{
			// 覆盖整个重试包络（3 次尝试 + 每次至多 30s 退避/
			// 等待计入同一 RoundTrip），不能把退火循环中途掐断
			Timeout: 90 * time.Second,
			// 429/5xx 重试在传输层统一处理，瞬时 API 故障不再直接打挂挑战
			Transport: &retry.Transport{},
		},
		owned: make(map[string][]ownedRecord),
		// 账户身份由凭据派生（不落明文）：LoginToken 轮换即视为换账户，
		// 旧条目转为不可按 ID 删除（保守方向，见 ownership.DecideRemoval）。
		account: ownership.AccountDigest(loginToken),
	}
}

// Present 创建挑战 TXT：同名同值的既有记录直接复用（并发/重试双签发不再
// 产生重复 TXT，见 createRecord），同名不同值各建一条，清理按 ownership
// 记录 ID / 挑战值收回。
func (p *Provider) Present(ctx context.Context, zone, tokenFQDN, value string, ttl int) error {
	// zone 与 tokenFQDN 都按 dnsname 单源归一后再派生相对子域：DNS 名大小写
	// 不敏感，保存前探针的 FQDN 可能保留输入原样（`Example.COM`），大小写敏感
	// 的后缀比较会把整个 FQDN 当成 sub_domain 写进 API（TXT 落到错误名字）。
	zone = dnsname.NormalizeName(zone)
	subDomain := dnsname.RelativeTo(tokenFQDN, zone)

	domainID, err := p.getDomainID(ctx, zone)
	if err != nil {
		return err
	}
	recordID, created, err := p.createRecord(ctx, zone, domainID, subDomain, value, ttl)
	if errors.Is(err, errStaleDomainID) {
		// 缓存的 zone→domain_id 可能陈旧（域名被移出
		// 账户/删除后重建，新 ID 与缓存不符），Record.Create 报「域名不存在」类
		// 错误——作废该 zone 缓存重解析一次并重试一次；重解析或重试失败按最新
		// 错误返回，不循环（域名真正移出时重解析即失败，见
		// TestProvider_Present_staleCacheRetryStopsWhenDomainGone）。
		p.invalidateDomainIDCache(zone)
		freshID, resolveErr := p.getDomainID(ctx, zone)
		if resolveErr != nil {
			return resolveErr
		}
		recordID, created, err = p.createRecord(ctx, zone, freshID, subDomain, value, ttl)
		if err == nil {
			// 自愈重试成功后回写 domainID=freshID（与
			// cleanUp deleteOne 的回写对称）——否则 ownership 回滚删除
			// 与内存 owned 键仍打向陈旧 ID（删除必败/TXT 泄漏、CleanUp 键
			// 不匹配静默零删除残留）。
			domainID = freshID
		}
	}
	if err != nil {
		return err
	}
	if p.ownership != nil {
		record := ownership.Record{Provider: "dnspod", Zone: zone, FQDN: tokenFQDN, Value: value, RecordID: recordID, Account: p.account}
		if err := p.ownership.Add(record); err != nil {
			if !created {
				// 复用的既有 TXT 仍被并发在途签发共享：不删远端记录、不填内存
				// 兜底表（避免后续 cleanUp 误删共享 TXT），只上报本地账本错误。
				return err
			}
			rollbackErr := p.deleteRecord(ctx, domainID, recordID)
			if rollbackErr != nil {
				// ownership.Add 失败且回滚删除亦失败——TXT 已落
				// DNS，而 ownership 无条目可追踪（「删除失败不 Remove」的前提不
				// 成立）。告警留痕 + 回填内存兜底表：cleanUp 的 ownership 分支会
				// 排空兜底表并重试删除，避免该记录永久残留（无追踪窗口收口）。
				logf("warn", "dnspod: 所有权写入失败且回滚删除失败，TXT %s (recordID=%s) 可能残留: %v", tokenFQDN, recordID, rollbackErr)
				p.mu.Lock()
				p.owned[domainID+"|"+subDomain] = append(p.owned[domainID+"|"+subDomain], ownedRecord{recordID: recordID, value: value})
				p.mu.Unlock()
			}
			return errors.Join(err, rollbackErr)
		}
	} else {
		p.mu.Lock()
		p.owned[domainID+"|"+subDomain] = append(p.owned[domainID+"|"+subDomain], ownedRecord{recordID: recordID, value: value})
		p.mu.Unlock()
	}
	return nil
}

// CleanUp removes the _acme-challenge TXT record.
func (p *Provider) CleanUp(ctx context.Context, zone, tokenFQDN string) error {
	return p.cleanUp(ctx, zone, tokenFQDN, "", false)
}

// CleanUpValue removes only the record this issuance created (same challenge
// value), plus legacy/stale leftovers under the same name; a concurrent
// issuance's recent record of another value is spared.
//
// 空值必须 fail-fast：ownership 路径的 MatchingValue("") 会委托给按名匹配
// （命中同名全部记录），而内存兜底路径只选空值条目——同一入参两种语义，
// 一旦未来出现空值调用方，前者会删掉并发挑战的 TXT。按名清理只属于 CleanUp。
func (p *Provider) CleanUpValue(ctx context.Context, zone, tokenFQDN, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("按值清理必须提供非空挑战值（按名清空请使用 CleanUp）")
	}
	return p.cleanUp(ctx, zone, tokenFQDN, value, true)
}

// CountCleanupRecords 实现 dnsprovider.CleanupCounter：纯本地计数一次按值
// 清理将选中的记录条数（ownership 账本 MatchingValue + 内存兜底表条目）。
// 兜底表键含 domain_id，计数按 "|"+subDomain 后缀跨键聚合（避免为计数引入
// getDomainID 网络解析；跨 zone 同名子域的少量多计只会让预算偏大，方向安全）。
func (p *Provider) CountCleanupRecords(zone, tokenFQDN, value string) int {
	zone = dnsname.NormalizeName(zone)
	subDomain := dnsname.RelativeTo(tokenFQDN, zone)
	p.mu.Lock()
	fallback := 0
	for key, entries := range p.owned {
		if !strings.HasSuffix(key, "|"+subDomain) {
			continue
		}
		for _, entry := range entries {
			if value == "" || entry.value == value {
				fallback++
			}
		}
	}
	p.mu.Unlock()
	if p.ownership == nil {
		return fallback
	}
	records, err := p.ownership.MatchingValue("dnspod", zone, tokenFQDN, value)
	if err != nil {
		// 账本读失败按至少 1 条计——预算宁大勿小（清理本身会再上抛该错误）。
		return max(fallback, 1)
	}
	return len(records) + fallback
}

// cleanUp 是 CleanUp/CleanUpValue 的共享实现（按值定向删除+陈旧条目清理）。
//
// 本函数与 internal/dnsprovider/tencent/tencent.go、internal/dnsprovider/aliyun
// 的 cleanUp 是同构多实现（有意保留——底层 API 与记录 ID 类型不同，抽象共享
// 收益低于耦合成本）。任一侧修改删除/自愈/兜底排空/残余排空逻辑时，MUST
// 同步全部实现并保持语义一致（domain-id 自愈、ownership 条目留存、兜底
// 排空、provider 侧残余排空；对齐门禁见
// internal/dnsprovider/cleanup_parity_test.go）。
func (p *Provider) cleanUp(ctx context.Context, zone, tokenFQDN, value string, byValue bool) error {
	zone = dnsname.NormalizeName(zone)
	subDomain := dnsname.RelativeTo(tokenFQDN, zone)

	domainID, err := p.getDomainID(ctx, zone)
	if err != nil {
		// 域名移出当前账户时，本账户候选与内存兜底均无法远端删除，但
		// DispositionDrop 条目只丢弃本地账本即可收敛，不依赖 domain_id
		// 解析成功、绝不调 Record.Remove；原始解析错误照旧返回。
		var dropErr error
		if p.ownership != nil {
			var rows []ownership.Record
			if byValue {
				rows, dropErr = p.ownership.MatchingValue("dnspod", zone, tokenFQDN, value)
			} else {
				rows, dropErr = p.ownership.Matching("dnspod", zone, tokenFQDN)
			}
			if dropErr == nil {
				var dropRows []ownership.Record
				for _, row := range rows {
					if ownership.DecideRemoval(row, p.account, time.Now()) == ownership.DispositionDrop {
						dropRows = append(dropRows, row)
					}
				}
				dropErr = p.ownership.RemoveMany(dropRows)
			}
		}
		return errors.Join(err, dropErr)
	}

	key := domainID + "|" + subDomain
	var records []ownership.Record
	var memorySelected []ownedRecord
	if p.ownership != nil {
		if byValue {
			records, err = p.ownership.MatchingValue("dnspod", zone, tokenFQDN, value)
		} else {
			records, err = p.ownership.Matching("dnspod", zone, tokenFQDN)
		}
		if err != nil {
			return err
		}
	} else {
		p.mu.Lock()
		entries := p.owned[key]
		kept := make([]ownedRecord, 0, len(entries))
		for _, entry := range entries {
			if byValue && entry.value != value {
				kept = append(kept, entry)
				continue
			}
			memorySelected = append(memorySelected, entry)
		}
		p.owned[key] = kept
		p.mu.Unlock()
	}

	var cleanupErr error
	var failed []ownedRecord
	attempted := 0
	deleteOne := func(recordID, value string) error {
		attempted++
		err := p.deleteRecord(ctx, domainID, recordID)
		if errors.Is(err, errStaleDomainID) {
			// cleanUp 侧的同族自愈——缓存的
			// zone→domain_id 陈旧（域名移出账户/删除重建）时删除对旧 ID 报
			// 「域名不存在」类错误。作废缓存重解析一次并重试一次；重解析
			// 或重试失败照旧记 failed，不循环。
			p.invalidateDomainIDCache(zone)
			freshID, resolveErr := p.getDomainID(ctx, zone)
			if resolveErr != nil {
				err = errors.Join(err, resolveErr)
			} else {
				// 自愈换新 domain_id 后 bookkeeping 键
				// 随之换代——残留旧键条目（kept 未选中之值/failed 回填/ownership
				// 模式的兜底表条目）同步迁移新键。否则后续 cleanUp/Present 按新键
				// 查找，旧键条目永不可达，「failed 回填供后续清理重试」失效。
				// 兜底表 p.owned 在 ownership 模式同样以 domainID+"|"+subDomain
				// 为键（Present 双失败回填/排空失败回填），故迁移不区分模式。
				p.mu.Lock()
				if freshKey := freshID + "|" + subDomain; freshKey != key {
					p.owned[freshKey] = append(p.owned[freshKey], p.owned[key]...)
					delete(p.owned, key)
					key = freshKey
				}
				p.mu.Unlock()
				domainID = freshID
				err = p.deleteRecord(ctx, freshID, recordID)
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				// 与 tencent deleteOne 同口径
				//——ctx 取消/超时并入错误链，保留原始 provider 错误（整体覆写
				// 会丢失具体 API 失败原因，诊断信息归零）。
				err = errors.Join(err, ctx.Err())
			}
			if p.ownership == nil {
				// failed 的唯一消费点是下方 ownership==nil 的 owned
				// 回填；ownership 模式下失败条目由 ownership 留存（删除失败
				// 不 Remove），不再写入死存储。
				// 回填必须保留 challenge value——后续按值
				// 清理（CleanUpValue）以 entry.value 过滤，空值条目永不被选中重试。
				failed = append(failed, ownedRecord{recordID: recordID, value: value})
			}
			cleanupErr = errors.Join(cleanupErr, err)
			return err
		}
		return nil
	}
	if p.ownership != nil {
		// 批量收敛：成功删除/判定丢弃的条目攒批，循环结束后一次
		// RemoveMany（单次全量重写+fsync）——逐条 Remove 的代价是
		// O(账本大小) 字节 × 条目数。中途崩溃只让已删记录的条目多留一轮
		// （下次清理命中 code 8 幂等删除后再移除），收敛语义不变。
		var removable []ownership.Record
		for _, record := range records {
			// 账户归属先于删除。换凭据后旧账户遗留条目仍按
			// name/value 被选中，但 record_id 属于旧账户——在新账户里可能指向
			// 同域无关记录，删除即数据面损失。此类条目只丢弃本地所有权条目并
			// 留痕（TXT 若仍在旧账户则永远不可达，属已知代价）。
			if ownership.DecideRemoval(record, p.account, time.Now()) == ownership.DispositionDrop {
				logf("warn", "dnspod: 所有权条目无法归属当前账户（%s, recordID=%s, account=%q），仅丢弃本地条目、不调用删除", tokenFQDN, record.RecordID, record.Account)
				removable = append(removable, record)
				continue
			}
			// independence: a record whose deletion failed keeps
			// its ownership entry (the DNS record may still exist), but an
			// earlier miss must not skip removal for records that WERE
			// deleted — that orphans them until self-heal.
			if deleteOne(record.RecordID, record.Value) != nil {
				continue
			}
			removable = append(removable, record)
		}
		cleanupErr = errors.Join(cleanupErr, p.ownership.RemoveMany(removable))
		// 兜底排空：Present 在「ownership.Add 失败 + 回滚删除
		// 失败」时把 recordID 回填进内存兜底表（store 无条目可追踪）。此处重试
		// 删除这些兜底条目——成功即清除，失败回填供下次重试（幂等）。store 模式
		// 下 p.owned 仅承载该兜底回填，正常路径为空，排空不影响既有语义。
		p.mu.Lock()
		fallback := p.owned[key]
		delete(p.owned, key)
		p.mu.Unlock()
		for _, entry := range fallback {
			if deleteOne(entry.recordID, entry.value) != nil {
				p.mu.Lock()
				p.owned[key] = append(p.owned[key], entry)
				p.mu.Unlock()
			}
		}
	} else {
		for _, entry := range memorySelected {
			deleteOne(entry.recordID, entry.value)
		}
	}
	if p.ownership == nil && len(failed) > 0 {
		p.mu.Lock()
		p.owned[key] = append(p.owned[key], failed...)
		p.mu.Unlock()
	}
	// provider 侧残余排空（与 aliyun 侧同构，见函数注释）：账本候选、内存
	// 兜底、排空条目全部为空才触发——有任一候选即说明追踪链路仍在，残余
	// 排空只会平添网络往返。ctx 已取消时不再发起枚举。
	if len(records) == 0 && len(memorySelected) == 0 && attempted == 0 && ctx.Err() == nil {
		matches, listErr := p.listChallengeRecords(ctx, zone, subDomain)
		if listErr != nil {
			cleanupErr = errors.Join(cleanupErr, listErr)
		}
		for _, match := range matches {
			if byValue && match.value != value {
				continue
			}
			if match.recordID == "" {
				logf("warn", "dnspod: Record.List 返回空记录 ID，跳过删除")
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("Record.List returned empty record ID"))
				continue
			}
			if err := p.deleteRecord(ctx, domainID, match.recordID); err != nil {
				if ctx.Err() != nil {
					// 与 deleteOne 同口径——ctx 取消/超时并入错误链，
					// 保留原始 provider 错误（整体覆写会丢失具体 API 失败
					// 原因，诊断信息归零）。
					err = errors.Join(err, ctx.Err())
				}
				cleanupErr = errors.Join(cleanupErr, err)
				// 删除失败回填内存兜底表供下次重试（幂等）——枚举条目没有
				// 账本归宿，兜底表是唯一追踪载体。
				p.mu.Lock()
				p.owned[key] = append(p.owned[key], ownedRecord{recordID: match.recordID, value: match.value})
				p.mu.Unlock()
			}
		}
	}
	return cleanupErr
}

// enumeratedRecord 是 Record.List 命中的一条挑战记录。
type enumeratedRecord struct {
	recordID string
	value    string
}

// listChallengeRecords 枚举 zone 下指定主机记录名的 TXT 记录：Record.List
// 在服务端按 domain_id+sub_domain+record_type 过滤（keyword 会忽略
// sub_domain 等条件，不用），客户端按 RR 精确匹配（大小写不敏感）收窄，
// 翻页直到取尽。status code 10「空结果」不是故障，按空列表处理。
func (p *Provider) listChallengeRecords(ctx context.Context, zone, subDomain string) ([]enumeratedRecord, error) {
	// cleanUp 的排空路径在函数头已解析过 domainID——此处命中进程内缓存，
	// 零额外网络往返；缓存被中途作废时重新解析同样是正确行为。
	domainID, err := p.getDomainID(ctx, zone)
	if err != nil {
		return nil, err
	}
	var collected []enumeratedRecord
	offset := 0
	fetchedTotal := 0
	seen := make(map[string]bool)
	for range challengeListPageLimit {
		params := url.Values{}
		params.Set("domain_id", domainID)
		params.Set("sub_domain", subDomain)
		params.Set("record_type", "TXT")
		params.Set("offset", strconv.Itoa(offset))
		params.Set("length", strconv.Itoa(challengeListPageSize))
		var result struct {
			Status  apiStatus `json:"status"`
			Records []struct {
				ID    flexNumber `json:"id"`
				Name  string     `json:"name"`
				Type  string     `json:"type"`
				Value string     `json:"value"`
			} `json:"records"`
			Info struct {
				RecordTotal flexNumber `json:"record_total"`
			} `json:"info"`
		}
		if err := p.apiCall(ctx, "Record.List", params, &result); err != nil {
			if ctx.Err() != nil {
				err = errors.Join(err, ctx.Err())
			}
			return nil, err
		}
		if result.Status.Code.String() != "1" && result.Status.Code.String() != "10" {
			err := fmt.Errorf("Record.List failed: %s", p.sanitizeMessage(result.Status.Message))
			if isDomainGoneStatus(result.Status.Code.String(), result.Status.Message) {
				// 与 createRecord/deleteRecord 同判据：缓存的 domain_id
				// 陈旧时复用扫描先命中「域名不存在」类错误，标记后由
				// Present 的 errStaleDomainID 自愈路径处理（cleanUp 侧
				// 无消费者，原样上抛——与既有 drain 错误口径一致）。
				err = errors.Join(err, errStaleDomainID)
			}
			return nil, err
		}
		if result.Status.Code.String() == "10" {
			// 「空结果」（没有符合条件的记录）：按空列表收尾。
			return collected, nil
		}
		repeatedPage := true
		hasValidID := false
		for _, record := range result.Records {
			// flexNumber 兼容历史两种形态（JSON 数字与带引号字符串），
			// 与 Record.Create 侧 record.id 同为 flexNumber（空串走各自
			// 的显式空检查；null 等非数字 token 在解码期即整响应失败，
			// 不得读成字面串进 seen/collected）。
			id := string(record.ID)
			// 畸形空记录 ID 不参与去重折叠（整页空 ID 不得误判无进展，
			// 与 aliyun/tencent/cloudflare 同口径）：整条跳过，不登记 seen、
			// 不进 collected（空 ID 进清理路径会永久删除失败）。
			if id == "" {
				continue
			}
			hasValidID = true
			// 无进展守卫按记录 ID 判定（先于 Type/名称精确收窄，与 aliyun 同
			// 骨架）：整页非目标记录不得误判无进展提前收手漏扫后续页。
			if seen[id] {
				continue
			}
			repeatedPage = false
			seen[id] = true
			if record.Type != "TXT" {
				continue
			}
			if dnsname.NormalizeName(record.Name) != subDomain {
				continue
			}
			collected = append(collected, enumeratedRecord{recordID: id, value: record.Value})
		}
		// 服务端可能按更小的页容量返回：按实际返回条数推进 offset，用
		// info.record_total 判定是否已扫完。offset 为绝对偏移（官方文档
		// docs.dnspod.cn/api/record-list：「记录开始的偏移，第一条记录为 0」
		// ——与 getDomainID 的 Domain.List 循环同口径），短页按实际取到数
		// 推进不重不漏，无需按 length 整数倍对齐（钉测见
		// dnspod_pagination_test.go）。翻页终止与 cloudflare 侧统一（total
		// 优先、短页兜底、按实际取到条数推进游标）：fetched==0 即终止；
		// total>0 时按累计取到数 ≥ total 终止——中途短页（页间漂移/服务端
		// 单页容量波动）继续翻页不漏扫；total 缺失时退回「短页即终止」。
		// total 失真偏大且服务端重复下发同页（无进展）时同样终止——否则
		// 空转到页数上限并重复收集（钉测见 stopsWhenPagesRepeatWithInflatedTotal）。
		fetched := len(result.Records)
		offset += fetched
		fetchedTotal += fetched
		// 整页畸形（无任何有效 ID）不构成「重复页」证据：没有可追踪的记录
		// 可判重，按 total/短页口径继续判定，不得折叠成无进展提前收手。
		if fetched == 0 || (repeatedPage && hasValidID) {
			break
		}
		total := result.Info.RecordTotal.Int64()
		if total > 0 {
			if total <= int64(fetchedTotal) {
				break
			}
			continue
		}
		if fetched < challengeListPageSize {
			break
		}
	}
	return collected, nil
}

type apiStatus struct {
	Code    json.Number `json:"code"`
	Message string      `json:"message"`
}

// httpErrorBodyLimit 是 HTTP 错误响应体在错误文案中的取样上限（字节）。
const httpErrorBodyLimit = 512

func (p *Provider) apiCall(ctx context.Context, method string, params url.Values, result interface{}) error {
	params.Set("login_token", p.loginToken)
	params.Set("format", "json")
	if params.Get("lang") == "" {
		params.Set("lang", "cn")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiBase+method, strings.NewReader(params.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// HTTP 状态码判定先于体内 status.code。retry.Transport
	// 重试耗尽后的 5xx/429 若恰好带回可解析 JSON（网关兜底体/厂商错误体），
	// 原实现解码成功即 return nil，记录内 code 被当业务判定——Record.Remove
	// 遇到「5xx + code:"1"」会被认作删除成功，所有权条目被清而 TXT 仍留在
	// DNS（残留且脱离追踪）。错误体只取样前 512 字节：网关错误页可达数百 KB，
	// 整读既无诊断增量又可能把响应体读进内存。
	if resp.StatusCode >= http.StatusBadRequest {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, httpErrorBodyLimit))
		return fmt.Errorf("%s failed: HTTP %d: %s", method, resp.StatusCode, sanitizeHTTPErrorBody(string(body), p.loginToken))
	}
	if result != nil {
		if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
			// 网关返回 HTML/空体（502/503）时原文案
			// 「decode response: invalid character '<'…」丢失状态码与动作名，
			// 排障只能翻 network 日志。429/5xx 已由 retry.Transport 吸收，
			// 这里是最终失败形态——状态码与方法名必须自明。
			return fmt.Errorf("decode %s response (HTTP %d): %w", method, resp.StatusCode, err)
		}
	}
	return nil
}

// credentialEchoPattern 匹配中间网关/WAF 拦截页可能回声的凭据形态：表单
// （login_token=<id>,<key>）、URL 查询式与 JSON 键值（"login_token": "…"）。
// 形态正则只是兜底——真正的保证来自按已知凭据明文的定向替换（见
// sanitizeHTTPErrorBody），形态不匹配时宁可整段丢弃。
var credentialEchoPattern = regexp.MustCompile(`(?i)(login_token\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&;"'}\]]+)`)

// sanitizeHTTPErrorBody 脱敏错误文案：先按已知凭据明文（variadic secrets）做
// 定向替换，再用形态正则兜底，与回声的编码形态无关。两者都没覆盖到的残余
// 凭据痕迹（login_token 字样存在但无掩码）或已知明文残留一律整段丢弃
// （fail-closed，只保留长度指纹）——凭据不进日志优先于排障原文。
func sanitizeHTTPErrorBody(body string, secrets ...string) string {
	redacted := body
	for _, secret := range secrets {
		for _, known := range echo.Secrets(secret) {
			redacted = strings.ReplaceAll(redacted, known, "***")
		}
	}
	redacted = credentialEchoPattern.ReplaceAllString(redacted, "${1}***")
	// 残差检查双侧 ToLower（与 tencent/aliyun/cloudflare 同口径）：定向替换
	// 大小写敏感，厂商/网关的大小写变体回声不参与替换但同为泄露，必须整段
	// 丢弃（fail-closed）。
	lowered := strings.ToLower(redacted)
	for _, secret := range secrets {
		for _, known := range echo.Secrets(secret) {
			if strings.Contains(lowered, strings.ToLower(known)) {
				return fmt.Sprintf("[response body withheld: %d bytes]", len(body))
			}
		}
	}
	if strings.Contains(strings.ToLower(redacted), "login_token") && !strings.Contains(redacted, "***") {
		return fmt.Sprintf("[response body withheld: %d bytes]", len(body))
	}
	return strings.TrimSpace(redacted)
}

// sanitizeMessage 让业务层 status.message（厂商/中间网关可能回声凭据）与
// HTTP 错误体共用同一脱敏口径：所有拼进错误链的外部文本都必须经过本包装。
func (p *Provider) sanitizeMessage(message string) string {
	return sanitizeHTTPErrorBody(message, p.loginToken)
}

// flexNumber 接受 DNSPod 数字字段的历史两种形态（JSON 数字与带引号字符串）。
// null/布尔/对象等非数字 token 必须整响应解码失败（fail-loud）：无校验时
// "id":null 被读成字面串 "null" 登记 ownership，清理侧 Record.Remove code 8
// 把假 ID 当「记录已不存在」按成功处理——TXT 永久残留且脱离追踪。带引号
// 形态保持原样透传（空串走各消费点的显式空检查，非数字串由 Int64 归零
// 「不参与判定」兜底），数字 token 按 JSON number 语法校验（拒绝 null 等）。
type flexNumber string

func (n *flexNumber) UnmarshalJSON(data []byte) error {
	token := string(data)
	if len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' {
		var quoted string
		if err := json.Unmarshal(data, &quoted); err != nil {
			return fmt.Errorf("record id token: %w", err)
		}
		*n = flexNumber(quoted)
		return nil
	}
	// 数字 token 按 JSON number 语法校验；null 必须显式拦——encoding/json
	// 把 null 当「无操作」对任何目标类型放行（Unmarshal 返回 nil 不赋值），
	// 不拦会读成字面串 "null"。true/对象等由 float64 解码自然拒绝。
	if token == "null" {
		return fmt.Errorf("record id token: expected number or quoted string, got %s", token)
	}
	var num float64
	if err := json.Unmarshal(data, &num); err != nil {
		return fmt.Errorf("record id token: expected number or quoted string, got %s", token)
	}
	*n = flexNumber(token)
	return nil
}

// Int64 尽力解析；缺失/不可解析时返回 0（注释如实化
// 调用处的翻页终止实际由 len(domains)==0 独立兜底，total=0 永不命中
// total>0 分支——0 值语义是「不参与判定」而非「未知总量」）。
func (n flexNumber) Int64() int64 {
	value, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil {
		return 0
	}
	return value
}

// errStaleDomainID 标记 Record.Create/Record.Remove 返回的「域名不存在/ID 失效」
// 类错误：缓存的 zone→domain_id 因域名移出账户/删除重建而
// 陈旧时由 Present 与 cleanUp 捕获，作废缓存重解析后重试一次。
var errStaleDomainID = errors.New("dnspod: 域名 ID 已失效")

// isDomainGoneStatus 判定 dnsapi.cn 状态是否属于「域名 ID 失效」类：code 6
// （Record.Remove/List 的 Invalid domain id / 域名ID错误），或消息显式含
// 域名缺失字样（apiCall 固定 lang=cn，消息为中文）。
// code 7 一律是「没有权限」（官方码表：Create/Remove 的 7=You don't have the
// permission），曾误入本分类——受限 Token 下权限拒绝被当成域名消失，触发
// 缓存作废 + 全量 Domain.List 重扫 + 重复写/删。权限错误的真实「域名不存在」
// 由消息字样分支命中，无需 code 7 快路径。
func isDomainGoneStatus(code, message string) bool {
	if code == "6" {
		return true
	}
	return strings.Contains(message, "域名不存在") ||
		strings.Contains(message, "域名ID错误") ||
		strings.Contains(message, "域名 ID 错误")
}

// invalidateDomainIDCache 作废本账户单个 zone 的缓存映射（键含账户摘要，
// 自此只能作废本账户的条目；正负缓存与 LRU 使用序一并清除——配置变更/
// errStaleDomainID 自愈后的下一次解析必须重新发起 Domain.List，负缓存不得
// 拦住重新核实）。
func (p *Provider) invalidateDomainIDCache(zone string) {
	domainIDCacheMu.Lock()
	key := p.domainIDCacheKey(zone)
	delete(domainIDCache, key)
	delete(domainIDNegativeCache, key)
	for i, k := range domainIDCacheOrder {
		if k == key {
			domainIDCacheOrder = append(domainIDCacheOrder[:i], domainIDCacheOrder[i+1:]...)
			break
		}
	}
	domainIDCacheMu.Unlock()
}

// domainIDCache:账户+zone→domain_id 进程内缓存——签发/续签的每次
// Present/CleanUp 都要解析 zone 的 domain_id,分页遍历 Domain.List 在多
// 域名/多任务并发下重复全额扫描;zone→id 映射在账户内稳定,命中即省。
// 键必须含账户（login_token 的 sha256 前 8 位十六
// 进制）——同进程可配置多条 DNS 凭证（多账户），裸 zone 键会让账户 B 首调
// 即命中账户 A 缓存的 domain_id；token 不落明文键（缓存转储/调试可读）。
// 容量与淘汰：进程级缓存必须有上限——domainIDCacheCapacity（LRU，命中触碰）
// 封顶正+负缓存总条目，超出淘汰最久未用键。domainIDNegativeCache 是负缓存
// （键同正缓存 → 最近一次「确认不存在」时刻）：误填/已移出账户的 zone 若
// 不落负缓存，每次 Present/CleanUp/Validate 都重新全量分页扫 Domain.List，
// 叠加重试会把配置错误放大成厂商限流。TTL 取短（domainIDNegativeTTL）：
// zone 后补进账户的收敛延迟上限即 TTL；过期条目读时惰性清除。
var (
	domainIDCacheMu       sync.Mutex
	domainIDCache         = map[string]string{}
	domainIDNegativeCache = map[string]time.Time{}
	domainIDCacheOrder    []string
)

// domainIDCacheCapacity 是正+负缓存合并的 LRU 容量上限：单进程数千 zone 已
// 远超真实部署面（每个 zone 只在签发/续签时解析），上限只为防无界增长。
const domainIDCacheCapacity = 1024

// domainIDNegativeTTL 是负缓存条目的存活时长：60s 短 TTL——账户内 zone→id
// 映射稳定（负缓存只拦「确认不存在」的重复扫描），但 zone 可能被补进账户，
// 收敛延迟上限即本值。var 供测试收窄。
var domainIDNegativeTTL = 60 * time.Second

// domainIDCacheKey 返回本账户隔离的缓存键：AccountDigest(loginToken)（16 位
// 十六进制）+ "|" + zone。摘要口径与 ownership.AccountDigest 单源——缓存隔离
// 与所有权账户身份必须由同一凭据派生，两处各自求值会出现「缓存按账户隔离、
// 所有权按另一账户身份判定」的漂移。
func (p *Provider) domainIDCacheKey(zone string) string {
	return ownership.AccountDigest(p.loginToken) + "|" + zone
}

// domainIDCacheTouchLRU 把键移到使用序队尾（调用方持 domainIDCacheMu）。
func domainIDCacheTouchLRU(key string) {
	for i, k := range domainIDCacheOrder {
		if k == key {
			domainIDCacheOrder = append(domainIDCacheOrder[:i], domainIDCacheOrder[i+1:]...)
			break
		}
	}
	domainIDCacheOrder = append(domainIDCacheOrder, key)
}

// domainIDCacheEvictLRU 容量淘汰：正+负缓存合并计数，从使用序队首逐出
// （调用方持 domainIDCacheMu）。
func domainIDCacheEvictLRU() {
	for len(domainIDCacheOrder) > domainIDCacheCapacity {
		oldest := domainIDCacheOrder[0]
		domainIDCacheOrder = domainIDCacheOrder[1:]
		delete(domainIDCache, oldest)
		delete(domainIDNegativeCache, oldest)
	}
}

// getDomainIDCache 读正缓存并触碰 LRU（生产读路径与测试共用）。
func (p *Provider) getDomainIDCache(key string) (string, bool) {
	domainIDCacheMu.Lock()
	defer domainIDCacheMu.Unlock()
	id, ok := domainIDCache[key]
	if ok {
		domainIDCacheTouchLRU(key)
	}
	return id, ok
}

// putDomainIDCache 写正缓存（清除同键负缓存）并触碰 LRU+容量淘汰
// （生产写路径与测试共用）。
func (p *Provider) putDomainIDCache(key, id string) {
	domainIDCacheMu.Lock()
	defer domainIDCacheMu.Unlock()
	delete(domainIDNegativeCache, key)
	domainIDCache[key] = id
	domainIDCacheTouchLRU(key)
	domainIDCacheEvictLRU()
}

// domainNotFoundErr 是 zone 解析失败的统一中文文案（provider 名+资源+建议
// 动作；与 cloudflare 侧 zoneNotFoundErr 同模板家族，负缓存命中与全量扫描
// 终态共用）。tencent/aliyun 无本地 zone 解析——域名直传厂商 API，not-found
// 形态由厂商错误透传，改写会破坏错误分类判定（isRecordNotFound 等按原文
// 判定），不适用本模板。
func domainNotFoundErr(zone string) error {
	return fmt.Errorf("DNSPod: 域名 %s 不在当前账户（请确认域名已添加到该 DNSPod 账户后重试）", zone)
}

func (p *Provider) getDomainID(ctx context.Context, zone string) (string, error) {
	// DNS 名大小写不敏感（与 ResolveZone/dnsname 单源同口径）：Domain.List 返回
	// 服务端规范形态（小写），输入侧归一后才能真正命中；缓存键随之归一，同一
	// zone 的不同书写形态不再各存一份 domain_id。
	zone = dnsname.NormalizeName(zone)
	cacheKey := p.domainIDCacheKey(zone)
	if id, ok := p.getDomainIDCache(cacheKey); ok {
		return id, nil
	}
	domainIDCacheMu.Lock()
	failedAt, negHit := domainIDNegativeCache[cacheKey]
	if negHit && time.Since(failedAt) >= domainIDNegativeTTL {
		// 负缓存过期即惰性清除，等价 miss。
		delete(domainIDNegativeCache, cacheKey)
		negHit = false
	}
	if negHit {
		domainIDCacheTouchLRU(cacheKey)
		domainIDCacheMu.Unlock()
		return "", domainNotFoundErr(zone)
	}
	domainIDCacheMu.Unlock()
	offset := 0
	seen := make(map[string]bool)
	// exhausted 标记扫描是否真取尽（空页/offset≥total 终态）。无进展收手
	// 与页数上限收手都属「未扫尽」——「域名不在账户」结论不成立，不得落
	// 负缓存（否则异常服务端的一次重复页被放大成 TTL 内持续失败）。
	exhausted := false
	for page := 0; page < domainListMaxPages; page++ {
		params := url.Values{}
		params.Set("offset", strconv.Itoa(offset))
		params.Set("length", strconv.Itoa(domainListPageSize))
		var result struct {
			Status  apiStatus `json:"status"`
			Domains []struct {
				ID   flexNumber `json:"id"`
				Name string     `json:"name"`
			} `json:"domains"`
			Info struct {
				DomainTotal flexNumber `json:"domain_total"`
			} `json:"info"`
		}
		if err := p.apiCall(ctx, "Domain.List", params, &result); err != nil {
			return "", err
		}
		if result.Status.Code.String() != "1" {
			return "", fmt.Errorf("Domain.List failed: %s", p.sanitizeMessage(result.Status.Message))
		}
		// 无进展守卫（与 Record.List/aliyun/tencent/cloudflare 枚举翻页同族）：
		// 异常服务端忽略 offset 重复下发同页且 domain_total 失真偏大时，
		// 整页无新域名 ID 即收手，不空转 domainListMaxPages。畸形空 ID 不参与
		// seen 去重（整页空 ID 不得折叠成无进展）；flexNumber 兼容数字/字符串
		// 两种历史形态（空串不再像 json.Number 那样整页解码失败；null 等
		// 非数字 token 在解码期即整响应失败，不得读成字面串进 seen/缓存）。
		repeatedPage := true
		hasValidID := false
		for _, d := range result.Domains {
			id := string(d.ID)
			if id == "" {
				continue
			}
			hasValidID = true
			if seen[id] {
				continue
			}
			repeatedPage = false
			seen[id] = true
			// 两侧归一后再比较：服务端规范形态当前是小写，但依赖该实现细节会让
			// 「返回形态变化」静默变成「域名不在账户」的错误结论。
			if dnsname.NormalizeName(d.Name) == zone {
				p.putDomainIDCache(cacheKey, id)
				return id, nil
			}
		}
		// 服务端可能按更小的页容量返回：按实际返回条数推进 offset，用
		// info.domain_total 判定是否已扫完。offset 语义是绝对偏移（官方文档
		// docs.dnspod.cn/api/domain-list：「记录开始的偏移，第一条记录为 0」，
		// Record.List 同口径），短页按实际取到数推进不重不漏——无需按
		// length 整数倍对齐（按 length 对齐的假设与官方码表相悖：码表 7
		// 「记录开始的偏移无效」只拦越界偏移；本注释锁死该判定，钉测见
		// dnspod_pagination_test.go）。
		fetched := len(result.Domains)
		offset += fetched
		total := result.Info.DomainTotal.Int64()
		// 终止与四家枚举翻页统一（total 优先、短页兜底）：空页即真终态；
		// total>0 按累计 offset 判定取尽，中途短页继续翻页不漏扫；total
		// 缺失（≤0）才退回短页兜底（不足请求页大小即末页）。
		if fetched == 0 {
			exhausted = true
			break
		}
		if total > 0 {
			if int64(offset) >= total {
				exhausted = true
				break
			}
		} else if fetched < domainListPageSize {
			exhausted = true
			break
		}
		// 整页畸形（无任何有效 ID）不构成「重复页」证据：没有可追踪的域名
		// 可判重，按 total/短页口径继续判定，不得折叠成无进展提前收手。
		if repeatedPage && hasValidID {
			break
		}
	}
	if exhausted {
		// 全量扫描终态「域名不在账户」才落负缓存——瞬时 API 失败（网络/5xx）
		// 与未扫尽收手（无进展/页数上限）不落，否则把一次异常放大成 TTL 内
		// 的持续失败。
		domainIDCacheMu.Lock()
		domainIDNegativeCache[cacheKey] = time.Now()
		domainIDCacheTouchLRU(cacheKey)
		domainIDCacheEvictLRU()
		domainIDCacheMu.Unlock()
	}
	return "", domainNotFoundErr(zone)
}

// createRecord 创建一条挑战 TXT 记录（幂等：同名同值已存在则复用既有记录
// ID——并发/重试双签发不再产生重复 TXT，重复创建会让同名多值记录越积越多，
// 且重试路径的重复创建会在 ownership 之外留下无追踪 TXT。复用与创建共用
// Present 的登记路径，与 cloudflare 侧 createRecord 同构）。
// 返回值第二项 created：true=本次新建；false=复用既有同名同值记录。
func (p *Provider) createRecord(ctx context.Context, zone, domainID, subDomain, value string, ttl int) (string, bool, error) {
	// 复用扫描走进程内缓存的 zone→domain_id（Present 刚解析过，零额外
	// Domain.List 往返）；缓存陈旧时 Record.List 报「域名不存在」并标记
	// errStaleDomainID，由 Present 的自愈路径作废缓存重试（与 cloudflare
	// 侧 listRecordsByName 的 errStaleZoneID 同构）。
	existing, err := p.listChallengeRecords(ctx, zone, subDomain)
	if err != nil {
		return "", false, err
	}
	for _, record := range existing {
		// 内容精确匹配；空记录 ID 的畸形条目不参与复用（登记空 ID 会让
		// 后续清理永久失败）。
		if record.value == value && record.recordID != "" {
			return record.recordID, false, nil
		}
	}
	params := url.Values{}
	params.Set("domain_id", domainID)
	params.Set("sub_domain", subDomain)
	params.Set("record_type", "TXT")
	params.Set("record_line", "默认")
	params.Set("value", value)
	params.Set("ttl", strconv.Itoa(ttl))

	var result struct {
		Status apiStatus `json:"status"`
		Record struct {
			ID flexNumber `json:"id"`
		} `json:"record"`
	}
	if err := p.apiCall(ctx, "Record.Create", params, &result); err != nil {
		return "", false, err
	}
	if result.Status.Code.String() != "1" {
		err := fmt.Errorf("Record.Create failed: %s", p.sanitizeMessage(result.Status.Message))
		if isDomainGoneStatus(result.Status.Code.String(), result.Status.Message) {
			// 标记「域名不存在」类错误，供 Present 作废缓存重试。
			err = errors.Join(err, errStaleDomainID)
		}
		return "", false, err
	}
	if string(result.Record.ID) == "" {
		return "", false, fmt.Errorf("Record.Create returned no record ID")
	}
	return string(result.Record.ID), true, nil
}

func (p *Provider) deleteRecord(ctx context.Context, domainID, recordID string) error {
	params := url.Values{}
	params.Set("domain_id", domainID)
	params.Set("record_id", recordID)

	var result struct {
		Status apiStatus `json:"status"`
	}
	if err := p.apiCall(ctx, "Record.Remove", params, &result); err != nil {
		return err
	}
	switch result.Status.Code.String() {
	case "1":
		return nil
	case "8":
		// 记录ID错误（记录已不存在）：按删除成功处理，保证清理幂等
		return nil
	}
	err := fmt.Errorf("Record.Remove failed: %s", p.sanitizeMessage(result.Status.Message))
	if isDomainGoneStatus(result.Status.Code.String(), result.Status.Message) {
		// 与 createRecord 同判据标记「域名不存在」类
		// 错误，供 cleanUp 作废缓存重试（Present 侧自愈的删除侧对偶）。
		err = errors.Join(err, errStaleDomainID)
	}
	return err
}
