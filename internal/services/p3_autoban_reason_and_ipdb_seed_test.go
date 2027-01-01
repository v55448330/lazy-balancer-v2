package services

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 构造向量桶彼此独立的最小合法 v4 xdb：114.114 探针桶与 1.2 桶各自指向独立段块，
// 其余向量桶指针保持 0（未使用桶）。
func buildMultiBucketXDBForTest(t *testing.T) []byte {
	t.Helper()
	type seg struct {
		start, end uint32
		region     string
	}
	segs := []seg{
		{start: 0x01020300, end: 0x010203FF, region: "美国|0|0|0|US"},
		{start: 0x72727200, end: 0x727272FF, region: "中国|北京市|北京市|电信|CN"},
	}
	const headerSize = 256
	const vectorSize = 256 * 256 * 8
	buf := make([]byte, headerSize+vectorSize)
	regionPtrs := make([]uint32, len(segs))
	for i, s := range segs {
		regionPtrs[i] = uint32(len(buf))
		buf = append(buf, []byte(s.region)...)
	}
	blockPtrs := make([]uint32, len(segs))
	for i, s := range segs {
		block := make([]byte, 14)
		binary.LittleEndian.PutUint32(block[0:], s.start)
		binary.LittleEndian.PutUint32(block[4:], s.end)
		binary.LittleEndian.PutUint16(block[8:], uint16(len(s.region)))
		binary.LittleEndian.PutUint32(block[10:], regionPtrs[i])
		blockPtrs[i] = uint32(len(buf))
		buf = append(buf, block...)
	}
	for i, s := range segs {
		b0, b1 := byte(s.start>>24), byte(s.start>>16)
		idx := headerSize + (int(b0)*256+int(b1))*8
		binary.LittleEndian.PutUint32(buf[idx:], blockPtrs[i])
		binary.LittleEndian.PutUint32(buf[idx+4:], blockPtrs[i]+14)
	}
	binary.LittleEndian.PutUint16(buf[0:], 2)
	binary.LittleEndian.PutUint16(buf[2:], 1)
	binary.LittleEndian.PutUint32(buf[8:], blockPtrs[0])
	binary.LittleEndian.PutUint32(buf[12:], blockPtrs[len(blockPtrs)-1])
	binary.LittleEndian.PutUint16(buf[16:], 4)
	binary.LittleEndian.PutUint16(buf[18:], 4)
	return buf
}

func withIPv4OnlyForTest(t *testing.T) {
	t.Helper()
	off := false
	old := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = &off
	t.Cleanup(func() { ip2RegionV6EnabledOverride = old })
}

func safeLookupRegion(ip string) (region string, panicVal any) {
	defer func() {
		if r := recover(); r != nil {
			// LookupRegion 在 Search 外层非 defer 持有该互斥锁，panic 时不会走到 Unlock；
			// 测试侧捕获 panic 后补齐释放，避免后续查询/清理永久阻塞。
			ip2regionSearchMu.Unlock()
			panicVal = r
		}
	}()
	return LookupRegion(ip), nil
}

func TestP3IP2RegionValidateAcceptsIntactMultiBucketXDB(t *testing.T) {
	withIPv4OnlyForTest(t)
	path := filepath.Join(t.TempDir(), "valid.xdb")
	if err := os.WriteFile(path, buildMultiBucketXDBForTest(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateIP2RegionFile(path); err != nil {
		t.Fatalf("完整合法的 xdb 应通过导入校验，实际报错: %v", err)
	}
	withIP2RegionPaths(t, path, filepath.Join(filepath.Dir(path), "missing-dist.xdb"))
	if err := Reload(); err != nil {
		t.Fatalf("完整合法的 xdb 应通过 Reload，实际报错: %v", err)
	}
	got, panicked := safeLookupRegion("114.114.114.1")
	if panicked != nil || !strings.Contains(got, "中国") {
		t.Fatalf("合法库探针网段查询异常: region=%q panic=%v", got, panicked)
	}
	other, panicked := safeLookupRegion("1.2.3.4")
	if panicked != nil || !strings.Contains(other, "US") {
		t.Fatalf("合法库非探针网段查询异常: region=%q panic=%v", other, panicked)
	}
}

func TestP3IP2RegionValidateRejectsNonProbeBucketCorruption(t *testing.T) {
	withIPv4OnlyForTest(t)
	dir := t.TempDir()
	live := filepath.Join(dir, "ip2region.xdb")

	// 先在役一份完整库，验证损坏文件热换失败后旧库仍可用。
	if err := os.WriteFile(live, buildMultiBucketXDBForTest(t), 0o644); err != nil {
		t.Fatal(err)
	}
	withIP2RegionPaths(t, live, filepath.Join(dir, "missing-dist.xdb"))
	if err := Reload(); err != nil {
		t.Fatalf("预置合法库 Reload 失败: %v", err)
	}

	corrupt := buildMultiBucketXDBForTest(t)
	const bucket88Off = 256 + (8*256+8)*8
	badPtr := uint32(len(corrupt)) + 4096
	binary.LittleEndian.PutUint32(corrupt[bucket88Off:], badPtr)
	binary.LittleEndian.PutUint32(corrupt[bucket88Off+4:], badPtr+14)
	corruptPath := filepath.Join(dir, "corrupt-nonprobe.xdb")
	if err := os.WriteFile(corruptPath, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ValidateIP2RegionFile(corruptPath); err == nil {
		t.Errorf("非探针向量桶（8.8/16）指针越出文件尾时，导入校验 ValidateIP2RegionFile 必须返回错误，实际返回 nil")
	}
	if err := os.WriteFile(live, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Reload(); err == nil {
		t.Errorf("非探针向量桶指针越界的 xdb，Reload 必须拒绝并返回错误，实际返回 nil")
	}
	_, panicVal := safeLookupRegion("8.8.8.8")
	if panicVal != nil {
		t.Errorf("查询落在受损非探针网段的 8.8.8.8 不得发生越界 panic，实际 panic: %v", panicVal)
	}
	probe, probePanic := safeLookupRegion("114.114.114.1")
	if probePanic != nil || probe == "" {
		t.Errorf("拒绝损坏文件后原在役探针库查询应保持可用: region=%q panic=%v", probe, probePanic)
	}
}

func TestP3IP2RegionValidateRejectsInvertedNonProbeBucketPointers(t *testing.T) {
	withIPv4OnlyForTest(t)
	corrupt := buildMultiBucketXDBForTest(t)
	// 非探针桶 ePtr < sPtr：段范围倒置，同样属于结构损坏。
	const bucket99Off = 256 + (9*256+9)*8
	binary.LittleEndian.PutUint32(corrupt[bucket99Off:], 525000)
	binary.LittleEndian.PutUint32(corrupt[bucket99Off+4:], 524800)
	path := filepath.Join(t.TempDir(), "inverted.xdb")
	if err := os.WriteFile(path, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateIP2RegionFile(path); err == nil {
		t.Errorf("非探针向量桶 ePtr < sPtr 时导入校验必须拒绝，实际返回 nil")
	}
}

func TestP3CRSSeedMissingSetupInSnapshotFallsBackToDist(t *testing.T) {
	root := t.TempDir()
	liveDir := filepath.Join(root, "waf", "crs")
	snapshotDir := filepath.Join(root, "data", "crs")
	distDir := filepath.Join(root, "waf.dist", "crs")

	// dist 带完整 rules 与可用 crs-setup.conf；快照版本非内置版本但缺 crs-setup.conf。
	writeTestFile(t, filepath.Join(distDir, "rules", crsRulesProbeFile), "SecRule dist init")
	writeTestFile(t, filepath.Join(distDir, "crs-setup.conf"), "# dist crs setup content\n")
	writeTestFile(t, filepath.Join(snapshotDir, "rules", crsRulesProbeFile), "SecRule snap init")
	writeTestFile(t, filepath.Join(snapshotDir, crsVersionFile), "v4.99.0\n")

	// 容器重建后 live 为空，启动从选中快照播种。
	err := seedCRSRulesFrom(liveDir, snapshotDir, distDir)
	setupData, readErr := os.ReadFile(filepath.Join(liveDir, "crs-setup.conf"))
	if err != nil || readErr != nil || strings.TrimSpace(string(setupData)) != "# dist crs setup content" {
		t.Errorf("快照缺 crs-setup.conf 而 dist 有可用副本时，应从 dist 兜底补齐并播种成功: err=%v readErr=%v setup=%q", err, readErr, string(setupData))
	}
	if marker := readCRSVersionMarker(liveDir); marker == "" {
		t.Errorf("必需文件全部就位后应写入版本标记，实际为空")
	}
}

func TestP3CRSSeedMissingSetupWithoutDistFallbackFailsClosed(t *testing.T) {
	root := t.TempDir()
	liveDir := filepath.Join(root, "waf", "crs")
	snapshotDir := filepath.Join(root, "data", "crs")
	distDir := filepath.Join(root, "waf.dist", "crs")

	// 快照与 dist 均缺 crs-setup.conf：必须报错且不写成功版本标记。
	writeTestFile(t, filepath.Join(distDir, "rules", crsRulesProbeFile), "SecRule dist init")
	writeTestFile(t, filepath.Join(snapshotDir, "rules", crsRulesProbeFile), "SecRule snap init")
	writeTestFile(t, filepath.Join(snapshotDir, crsVersionFile), "v4.99.0\n")

	err := seedCRSRulesFrom(liveDir, snapshotDir, distDir)
	if err == nil {
		t.Errorf("快照与 dist 均缺 crs-setup.conf 时播种必须返回非 nil 错误，实际返回 nil（假报成功）")
	}
	if marker := readCRSVersionMarker(liveDir); marker != "" {
		t.Errorf("crs-setup.conf 未就位时不得写入成功 VERSION 标记，实际写入 %q", marker)
	}
	if _, statErr := os.Stat(filepath.Join(liveDir, "crs-setup.conf")); statErr == nil {
		// 文件存在但来源无效时也绝不能配合成功标记；此处只核对标记已在上条断言。
	}
}

func TestP3PersistCRSSnapshotRejectsLiveMissingSetup(t *testing.T) {
	root := t.TempDir()
	liveDir := filepath.Join(root, "waf", "crs")
	snapshotDir := filepath.Join(root, "data", "crs")

	writeTestFile(t, filepath.Join(liveDir, "rules", crsRulesProbeFile), "SecRule live init")
	writeTestFile(t, filepath.Join(liveDir, crsVersionFile), "v4.99.0\n")
	// live 缺 crs-setup.conf：持久化快照必须显式报错，不得产出半套快照。
	err := persistCRSSnapshotFrom(liveDir, snapshotDir, "v4.99.0")
	if err == nil {
		t.Errorf("live 缺 crs-setup.conf 时 persistCRSSnapshotFrom 必须返回错误，实际返回 nil 且生成残缺快照")
	}
	if marker := readCRSVersionMarker(snapshotDir); marker != "" {
		t.Errorf("缺少必需 setup 文件的快照不得写入成功版本标记，实际快照 VERSION=%q", marker)
	}
}

func TestP3CRSSeedAndPersistWithCompleteSetupSucceed(t *testing.T) {
	root := t.TempDir()
	liveDir := filepath.Join(root, "waf", "crs")
	snapshotDir := filepath.Join(root, "data", "crs")
	distDir := filepath.Join(root, "waf.dist", "crs")

	writeTestFile(t, filepath.Join(distDir, "rules", crsRulesProbeFile), "SecRule dist init")
	writeTestFile(t, filepath.Join(distDir, "crs-setup.conf"), "# dist crs setup\n")
	writeTestFile(t, filepath.Join(snapshotDir, "rules", crsRulesProbeFile), "SecRule snap init")
	writeTestFile(t, filepath.Join(snapshotDir, "crs-setup.conf"), "# snapshot crs setup\n")
	writeTestFile(t, filepath.Join(snapshotDir, crsVersionFile), "v4.99.0\n")

	if err := seedCRSRulesFrom(liveDir, snapshotDir, distDir); err != nil {
		t.Fatalf("完整快照播种应成功，实际报错: %v", err)
	}
	setupData, err := os.ReadFile(filepath.Join(liveDir, "crs-setup.conf"))
	if err != nil || strings.TrimSpace(string(setupData)) != "# snapshot crs setup" {
		t.Fatalf("完整快照播种后 live setup 内容不符: %q err=%v", string(setupData), err)
	}
	if marker := readCRSVersionMarker(liveDir); marker != "v4.99.0" {
		t.Fatalf("完整快照播种后 live VERSION 应为 v4.99.0，实际 %q", marker)
	}
	if err := persistCRSSnapshotFrom(liveDir, snapshotDir, "v4.99.0"); err != nil {
		t.Fatalf("live 完整时持久化快照应成功，实际报错: %v", err)
	}
}
