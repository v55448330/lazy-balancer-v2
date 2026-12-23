package services

// 商业地址库分级（Lazy 地址库一级/二级）的节点侧存储：磁盘上只有密文，明文只在
// 面板进程内存里。
//
// 密文信封落在既有名单文件路径 threat-<源>.iplist.fast 上——文件名不变，是为了让
// 集群同步、孤儿清理、备份剥离这些按名字工作的既有机制原样适用：它们搬运的字节从
// 明文 .fast 变成了密文，不需要第二套同步通道。因此该路径上的字节不是 .fast 格式，
// 明文文本文件 threat-<源>.iplist 不再产生；任何按 .fast/.iplist 读取它的代码都会
// 失败——商业分级的读取一律经本文件的 commercialTierEntries（解密进内存），不得走
// readThreatIplistPath。信封格式与密钥派生见 lazysoft_seal.go。
//
// 解密结果按（信封 mtime,size,密钥指纹）缓存；密钥取自当前授权声明，拿不到密钥、解封
// 失败或内容与同步状态不符一律报错并作废缓存——引用它的策略按既有的严格模式处理，
// 不供出上一轮的明文。
//
// 另有一份「落点提示索引」：策略名单投影的写入口据此判定一份投影是否含商业网段
// （见 iplistfile.go 的 writeIPListFile）。索引只在本进程内存里、只增不减，理由见
// commercialTierStore 的类型注释。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/wafiplist"
)

// commercialTierSealer 分级密封落盘的测试缝；生产恒为 writeCommercialTierSealed。
var commercialTierSealer = writeCommercialTierSealed

// commercialTierSealPath 一个分级的密文信封落点（沿用 .iplist.fast 路径，见文件头）。
func commercialTierSealPath(source string) string {
	return filepath.Join(wafDir, "threat-"+source+".iplist.fast")
}

// commercialContentKey 取当前授权声明的商业内容密钥；拿不到即是无法加密落盘。
func commercialContentKey() ([]byte, error) {
	key := entitlement.CommercialContentKey()
	if err := validateCommercialContentKey(key); err != nil {
		return nil, err
	}
	return key, nil
}

// writeCommercialTierSealed 把一个分级的名单密封后原子落盘，并作废它的内存缓存。
// 同一次写入里清掉旧版遗留的明文文本文件，磁盘上不留第二份名单。
func writeCommercialTierSealed(source string, entries []string, contentKey []byte) error {
	plaintext := []byte(strings.Join(entries, "\n") + "\n")
	envelope, err := sealCommercialTier(source, plaintext, contentKey)
	if err != nil {
		return err
	}
	path := commercialTierSealPath(source)
	wafFileMu.Lock()
	defer wafFileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := writeFileAtomicSynced(path, envelope, 0o600); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(wafDir, "threat-"+source+".iplist")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	commercialTiers.drop(source)
	return nil
}

type commercialTierCached struct {
	ident   string // 信封文件的 mtime:size:密钥指纹——落盘是原子替换，前二者定位一代内容
	entries []string
}

// commercialTierStore 两个分级的内存明文缓存，与「落点提示索引」。
//
// 两者生命周期不同。明文缓存随信封、密钥、授权变化作废（drop）；提示索引在本进程内
// 只增不减——策略名单投影的写入口在写入时刻读它来判定落点（见 iplistfile.go），而
// 渲染并不与同步/清除互斥：渲染读到名单之后、写投影之前，同步或失权清除若把索引
// 一并撤掉，这份含商业网段的投影就会被判成「与商业无关」写进磁盘目录。曾在本进程
// 出现过的商业网段始终只进内存盘，代价只是失权后个别普通投影多占一点内存盘。
type commercialTierStore struct {
	mu       sync.Mutex
	bySource map[string]commercialTierCached
	hintV4   []netip.Prefix
	hintV6   []netip.Prefix
	// generation 提示索引代数：索引有新增即递增，落点备忘据此作废。
	generation uint64
}

var commercialTiers = &commercialTierStore{bySource: map[string]commercialTierCached{}}

// load 读取一个分级的生效名单（解密进内存），返回缓存项（调用方不得改写）。信封不
// 存在时返回包装过的 os.ErrNotExist——是否按空集处理由调用方按同步状态决定；其余
// 失败（没有内容密钥、密文被改动、内容与同步状态不符）同样返回错误，并作废该分级
// 的缓存。
func (s *commercialTierStore) load(source string) (commercialTierCached, error) {
	path := commercialTierSealPath(source)
	info, err := os.Stat(path)
	if err != nil {
		s.drop(source)
		return commercialTierCached{}, err
	}
	// 密钥先于缓存：授权换成不带内容密钥的声明后，上一轮解封的明文不得继续供出。
	key, err := commercialContentKey()
	if err != nil {
		s.drop(source)
		return commercialTierCached{}, err
	}
	// 缓存键带上密钥指纹：密钥轮换后信封字节不变，旧密钥解出的明文同样不得继续
	// 供出——指纹变了就重新解封，解不开即报错并把信封判为不可用。
	ident := cacheIdent(info, key)
	s.mu.Lock()
	cached, ok := s.bySource[source]
	s.mu.Unlock()
	if ok && cached.ident == ident {
		return cached, nil
	}
	envelope, err := os.ReadFile(path)
	if err != nil {
		return commercialTierCached{}, err
	}
	plaintext, err := openCommercialTier(source, envelope, key)
	if err != nil {
		s.drop(source)
		return commercialTierCached{}, err
	}
	cached, err = parseCommercialTier(source, plaintext)
	if err != nil {
		s.drop(source)
		return commercialTierCached{}, err
	}
	if err := commercialTierMatchesSyncedState(source, cached); err != nil {
		s.drop(source)
		return commercialTierCached{}, err
	}
	cached.ident = ident
	s.put(source, cached)
	return cached, nil
}

// commercialTierMatchesSyncedState 主节点上信封内容必须与同步状态里的内容哈希一致：
// 磁盘可写的人把旧信封写回去，等于把拦截名单悄悄降级而界面仍显示新版本。从节点的
// 信封由集群引用哈希校验，不在此重复；同步状态里没有哈希（从未同步）时不判。
func commercialTierMatchesSyncedState(source string, cached commercialTierCached) error {
	database := db.GetDB()
	if database == nil {
		return nil
	}
	master, err := RoleOf(context.Background(), database)
	if err != nil || !master {
		return nil
	}
	state, err := CommercialIPFeedState()
	if err != nil {
		return nil
	}
	want := state.Tier1Hash
	if source == commercialTier2Source {
		want = state.Tier2Hash
	}
	if want != "" && want != commercialListHash(cached.entries) {
		return fmt.Errorf("%w：分级 %s 的信封内容与同步状态不符（疑似旧版本回放）", ErrCommercialSealInvalid, source)
	}
	return nil
}

// drop 作废一个分级的明文缓存；提示索引不动（见类型注释）。
func (s *commercialTierStore) drop(source string) {
	s.mu.Lock()
	delete(s.bySource, source)
	s.mu.Unlock()
}

func (s *commercialTierStore) dropAll() {
	s.mu.Lock()
	s.bySource = map[string]commercialTierCached{}
	s.mu.Unlock()
}

// put 记下一个分级的明文缓存，并把它的网段并入提示索引（只增不减）。
func (s *commercialTierStore) put(source string, cached commercialTierCached) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bySource[source] = cached
	merged := make([]netip.Prefix, 0, len(s.hintV4)+len(cached.entries))
	merged = append(merged, s.hintV4...)
	for _, entry := range cached.entries {
		if prefix, err := wafiplist.ParseIPEntry(entry); err == nil && prefix.Addr().Is4() {
			merged = append(merged, prefix)
		}
	}
	nextV4 := wafiplist.AggregateParsedPrefixes(merged)
	merged = make([]netip.Prefix, 0, len(s.hintV6)+len(cached.entries))
	merged = append(merged, s.hintV6...)
	for _, entry := range cached.entries {
		if prefix, err := wafiplist.ParseIPEntry(entry); err == nil && !prefix.Addr().Is4() {
			merged = append(merged, prefix)
		}
	}
	nextV6 := wafiplist.AggregateParsedPrefixes(merged)
	// 代数跟随聚合后的集合内容而非段数：聚合会做覆盖剔除与兄弟归并
	// （「内容变了但段数不变」真实存在，如 10.0.0.0/24+10.0.2.0/24 →
	// 10.0.0.0/22+新段）。只比长度的话落点备忘不作废，新成为商业网段的
	// 条目会被明文写进持久磁盘投影且路径留在渲染引用集不被孤儿 GC 回收。
	// 两侧都是 AggregateParsedPrefixes 的产物（升序、去重、不相交），
	// 直接按集合相等比较。
	if !slices.Equal(nextV4, s.hintV4) || !slices.Equal(nextV6, s.hintV6) {
		s.generation++
	}
	s.hintV4, s.hintV6 = nextV4, nextV6
}

// hints 落点提示索引（「升序、去重、不相交」）与代数。
func (s *commercialTierStore) hints() ([]netip.Prefix, []netip.Prefix, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hintV4, s.hintV6, s.generation
}

// testseam: 同包测试复位明文缓存与提示索引——生产路径里索引只增不减，无处调用；
// 用例借此模拟「从未装载过商业名单」的进程。
func (s *commercialTierStore) resetForTest() {
	s.mu.Lock()
	s.bySource = map[string]commercialTierCached{}
	s.hintV4, s.hintV6 = nil, nil
	s.generation++
	s.mu.Unlock()
}

// commercialTierEntries 读取一个分级的生效名单（解密进内存的副本）。
func commercialTierEntries(source string) ([]string, error) {
	cached, err := commercialTiers.load(source)
	if err != nil {
		return nil, err
	}
	return slices.Clone(cached.entries), nil
}

// cacheIdent 缓存键：信封的 mtime 与 size 加内容密钥指纹。
func cacheIdent(info os.FileInfo, contentKey []byte) string {
	sum := sha256.Sum256(contentKey)
	return strconv.FormatInt(info.ModTime().UnixNano(), 10) + ":" + strconv.FormatInt(info.Size(), 10) + ":" + hex.EncodeToString(sum[:8])
}

// parseCommercialTier 把名单文本解析成条目；解封后的文本出自本进程自己密封的规范
// 名单，出现解析不了的行即按密文损坏处理。
func parseCommercialTier(source string, plaintext []byte) (commercialTierCached, error) {
	lines := strings.Split(strings.TrimRight(string(plaintext), "\n"), "\n")
	cached := commercialTierCached{entries: make([]string, 0, len(lines))}
	for _, line := range lines {
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		if _, err := wafiplist.ParseIPEntry(entry); err != nil {
			return commercialTierCached{}, fmt.Errorf("%w：分级 %s 含无法解析的网段", ErrCommercialSealInvalid, source)
		}
		cached.entries = append(cached.entries, entry)
	}
	return cached, nil
}

// commercialTierHasEntries 只判定一个分级是否有生效条目（摘要路径按秒级轮询，不构造
// 整份名单的副本）。与 commercialTierEntries 同一失败口径。
func commercialTierHasEntries(source string) (bool, error) {
	cached, err := commercialTiers.load(source)
	if err != nil {
		return false, err
	}
	return len(cached.entries) > 0, nil
}

// commercialTierSealedUnusable 报告一个分级的信封是否不可用：缺失、不是信封，或用
// 当前内容密钥解不开。最后一种出现在授权换过密钥之后——旧信封等同损坏，「内容未变
// 零写入」的快路径不得因此跳过重写。
func commercialTierSealedUnusable(source string) bool {
	file, err := os.Open(commercialTierSealPath(source))
	if err != nil {
		return true
	}
	defer file.Close()
	head := make([]byte, commercialSealHeaderSize)
	n, _ := io.ReadFull(file, head)
	if n != commercialSealHeaderSize || !isCommercialSealEnvelope(head) {
		return true
	}
	_, err = commercialTierEntries(source)
	return err != nil
}

// ipListSealedScopeEntry 一个 scope 最近一次落点判定：输入的 SHA-256 摘要 + 判定时的
// 索引代数。摘要用密码学哈希——判错一次就是把商业网段写到磁盘上，不能靠非密码学
// 指纹的抗碰撞性。
type ipListSealedScopeEntry struct {
	digest     [sha256.Size]byte
	generation uint64
	served     bool // 判定时商业条目是否已供出（见 writeIPListFile）：它变了这个判定就要重算
	sealed     bool
}

var ipListSealedScopes = struct {
	sync.Mutex
	m map[string]ipListSealedScopeEntry
}{m: map[string]ipListSealedScopeEntry{}}

// ipListScopeSealed 报告一份投影该不该落内存盘（见 ipListEntriesTouchCommercial），带
// 按内容摘要的备忘：已装载商业名单的节点每次渲染都要对每个投影做判定，逐条解析的
// 全量判定只在内容或商业名单变化时发生。
func ipListScopeSealed(scope string, entries []string) bool {
	indexV4, indexV6, generation := commercialTiers.hints()
	if len(indexV4) == 0 && len(indexV6) == 0 {
		return false // 没有装载商业名单：与内存盘无关，也不留备忘
	}
	hash := sha256.New()
	var scratch []byte
	for _, entry := range entries {
		scratch = append(scratch[:0], entry...)
		hash.Write(append(scratch, 0))
	}
	var digest [sha256.Size]byte
	hash.Sum(digest[:0])
	ipListSealedScopes.Lock()
	cached, ok := ipListSealedScopes.m[scope]
	ipListSealedScopes.Unlock()
	served := commercialContentServed.Load()
	if ok && cached.digest == digest && cached.generation == generation && cached.served == served {
		return cached.sealed
	}
	sealed := served && ipListEntriesTouchCommercial(entries)
	ipListSealedScopes.Lock()
	ipListSealedScopes.m[scope] = ipListSealedScopeEntry{digest: digest, generation: generation, served: served, sealed: sealed}
	ipListSealedScopes.Unlock()
	return sealed
}

// ipListEntriesTouchCommercial 报告一份名单是否与当前内存里的商业网段有交集。商业名单
// 未装载（社区版、未激活、已清除）时恒为 false——这类节点的投影与内存盘无关。
func ipListEntriesTouchCommercial(entries []string) bool {
	indexV4, indexV6, _ := commercialTiers.hints()
	if len(indexV4) == 0 && len(indexV6) == 0 {
		return false
	}
	for _, entry := range entries {
		prefix, err := wafiplist.ParseIPEntry(entry)
		if err != nil {
			continue
		}
		if prefix.Addr().Is4() && prefixIntersects(indexV4, prefix) {
			return true
		}
		if !prefix.Addr().Is4() && prefixIntersects(indexV6, prefix) {
			return true
		}
	}
	return false
}

// prefixIntersects 报告 p 是否与「升序、不相交」前缀集里的任一网段相交。CIDR 前缀
// 相交只有两种形态：某个网段覆盖 p 的首地址，或 p 覆盖某个网段的首地址——各一次
// 二分即可判定，覆盖相等、嵌套与跨段聚合出来的更大网段。
func prefixIntersects(sorted []netip.Prefix, p netip.Prefix) bool {
	if !p.IsValid() || len(sorted) == 0 {
		return false
	}
	first := p.Addr()
	covering := sort.Search(len(sorted), func(i int) bool { return sorted[i].Addr().Compare(first) > 0 })
	if covering > 0 && sorted[covering-1].Contains(first) {
		return true
	}
	last := prefixLastAddr(p)
	covered := sort.Search(len(sorted), func(i int) bool { return sorted[i].Addr().Compare(first) >= 0 })
	return covered < len(sorted) && sorted[covered].Addr().Compare(last) <= 0
}

// prefixLastAddr 返回网段的最后一个地址（主机位全部置 1）。IPv4 地址的 16 字节
// 形态里主机位同样落在末尾字节，两种地址族共用一套置位。
func prefixLastAddr(p netip.Prefix) netip.Addr {
	raw := p.Addr().As16()
	hostBits := p.Addr().BitLen() - p.Bits()
	for i := len(raw) - 1; hostBits > 0; i-- {
		n := min(hostBits, 8)
		raw[i] |= byte(1<<n - 1)
		hostBits -= n
	}
	return netip.AddrFrom16(raw).Unmap()
}
