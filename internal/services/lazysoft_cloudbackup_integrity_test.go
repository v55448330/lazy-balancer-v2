package services

// 完整性错误归一与容量声明校验：密钥格式错误、密钥不匹配、分块被改写都必须收敛
// 为 ErrCloudBackupIntegrity（HTTP 层据此返回 400「密钥不正确或备份被改写」），
// 不得伪装成「云端备份不可用」；备份头的容量声明（分块数、明文大小）必须在任何
// 按头整数分配内存之前校验，畸形头按完整性错误拒绝，不得触发 makeslice panic
// 或先按头整数预分配巨量内存再校验。

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"runtime"
	"testing"
	"time"
)

func integrityProbeBackup(t *testing.T) (CloudBackupHeader, [][]byte, *ecdh.PrivateKey, *ecdh.PrivateKey) {
	t.Helper()
	device, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header, chunks, err := SealCloudBackup([]byte("integrity-probe"), CloudBackupMeta{}, device, tenant.PublicKey())
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return header, chunks, device, tenant
}

func TestOpenCloudBackup_wrongKeyAndTamperAreIntegrityTyped(t *testing.T) {
	header, chunks, _, tenant := integrityProbeBackup(t)

	// Given: 密钥格式错误（非法 base32 字符）→ 完整性错误，不是云端不可用
	if _, err := OpenCloudBackup(header, chunks, nil, "not-a-key!!"); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("格式错误的恢复密钥必须归入完整性错误: %v (%T)", err, err)
	}

	// Given: 密钥格式合法但不匹配这份数据密钥 → 同样是完整性错误
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCloudBackup(header, chunks, nil, FormatRecoveryKey(other)); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("不匹配的恢复密钥必须归入完整性错误: %v (%T)", err, err)
	}

	// Given: 分块被篡改 → 完整性错误，且保留分块索引供排障
	tampered := append([][]byte(nil), chunks...)
	tampered[0][len(tampered[0])-1] ^= 1
	_, err = OpenCloudBackup(header, tampered, nil, FormatRecoveryKey(tenant))
	if !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("被篡改的分块必须归入完整性错误: %v", err)
	}
	var chunkErr *CloudBackupChunkError
	if !errors.As(err, &chunkErr) || chunkErr.Index != 0 {
		t.Fatalf("篡改错误应保留分块索引: %v", err)
	}
}

func TestDecodeCloudBackup_headerCapacityValidatedBeforeAllocation(t *testing.T) {
	header, chunks, _, _ := integrityProbeBackup(t)

	// 负分块数：按完整性错误拒绝，不得 panic（此前先 make(0, count) 再校验）
	negativeCount := header
	negativeCount.ChunkCount = -1
	if _, _, err := DecodeCloudBackup(EncodeCloudBackup(negativeCount, chunks)); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("chunk_count=-1 必须按完整性错误拒绝: %v", err)
	}

	// 巨量分块数声明：必须在分配前拒绝——若按头整数先分配，这里会先花数秒做巨量 make
	hugeCount := header
	hugeCount.ChunkCount = 1 << 40
	start := time.Now()
	if _, _, err := DecodeCloudBackup(EncodeCloudBackup(hugeCount, chunks)); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("chunk_count=1<<40 必须按完整性错误拒绝: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("容量声明必须在分配前校验（decode 耗时 %v，说明按头整数做了分配）", elapsed)
	}

	// 负明文大小：解码层同样拒绝（解密层按它分配明文缓冲）
	negativeSize := header
	negativeSize.PlaintextSize = -1
	if _, _, err := DecodeCloudBackup(EncodeCloudBackup(negativeSize, chunks)); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("plaintext_size=-1 必须按完整性错误拒绝: %v", err)
	}

	// 巨量明文大小声明：在分配前拒绝
	hugeSize := header
	hugeSize.PlaintextSize = 1 << 40
	if _, _, err := DecodeCloudBackup(EncodeCloudBackup(hugeSize, chunks)); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("plaintext_size=1<<40 必须按完整性错误拒绝: %v", err)
	}

	// 分块数与明文大小矛盾：不是受支持的备份形态
	inconsistent := header
	inconsistent.ChunkCount = header.ChunkCount + 1
	if _, _, err := DecodeCloudBackup(EncodeCloudBackup(inconsistent, chunks)); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("分块数与明文大小矛盾必须按完整性错误拒绝: %v", err)
	}

	// 分块大小不是支持值：统一按完整性错误拒绝
	badChunkSize := header
	badChunkSize.ChunkSize = cloudBackupChunkSize + 1
	if _, _, err := DecodeCloudBackup(EncodeCloudBackup(badChunkSize, chunks)); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("分块大小不是支持值必须按完整性错误拒绝: %v", err)
	}
}

// 伪造形态加固：头校验只保证「声明自洽」——512 个微小分块 + 声明 4GiB 能通过
// 「分块数 == ceil(size/cs)」一致性校验。分配前还必须按各密文分块的实际帧长推算
// 明文总长（每块明文 = 块长 − 16 字节认证标签）并与头声明核对，一致才允许按该总长
// 分配；否则在分配前按完整性错误拒绝。
// RED/GREEN 判别量是真实分配量（runtime MemStats TotalAlloc 前后差），不是函数
// 返回值——旧实现在返回同一个完整性错误之前已经完成了 4GiB 预分配。
func TestOpenCloudBackup_derivedPlaintextValidatedBeforeAllocation(t *testing.T) {
	header, _, device, _ := integrityProbeBackup(t)

	// Given: 512 个微小密文分块 + 头声明 4GiB 明文（凑满 ceil(4GiB/8MiB)=512 块）
	count := 512
	chunks := make([][]byte, count)
	for index := range chunks {
		chunks[index] = bytes.Repeat([]byte{0xA5}, 33)
	}
	forged := header
	forged.PlaintextSize = 4 << 30
	forged.ChunkCount = count

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := OpenCloudBackup(forged, chunks, device, "")
	runtime.ReadMemStats(&after)

	// Then: 按完整性错误拒绝，且观测分配量远小于声明的 4GiB
	if !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("伪造容量声明必须按完整性错误拒绝: %v", err)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 256<<20 {
		t.Fatalf("必须在分配前拒绝（观测到 %.1f MiB 分配）", float64(delta)/(1<<20))
	}

	// 全形状：真实多块备份、最后一块偏小 → 推算与声明一致，正常解密（回归钉）。
	// 中间块长度不符（截断 1 字节）→ 推算矛盾，分配前拒绝。
	realDevice, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	realTenant, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := make([]byte, cloudBackupChunkSize+17)
	for i := range plaintext {
		plaintext[i] = byte(i % 251)
	}
	honestHeader, honestChunks, err := SealCloudBackup(plaintext, CloudBackupMeta{}, realDevice, realTenant.PublicKey())
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if got, err := OpenCloudBackup(honestHeader, honestChunks, realDevice, ""); err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("最后一块偏小的真实备份必须照常解密: err=%v equal=%v", err, bytes.Equal(got, plaintext))
	}

	short := append([]byte(nil), honestChunks[0][:len(honestChunks[0])-1]...)
	truncated := append([][]byte{short}, honestChunks[1:]...)
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, err := OpenCloudBackup(honestHeader, truncated, realDevice, ""); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("中间块长度不符必须按完整性错误拒绝: %v", err)
	}
	runtime.ReadMemStats(&after)
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 256<<20 {
		t.Fatalf("长度不符必须在分配前拒绝（观测到 %.1f MiB 分配）", float64(delta)/(1<<20))
	}
}

func TestOpenCloudBackup_headerCapacityValidatedBeforeAllocation(t *testing.T) {
	header, chunks, device, _ := integrityProbeBackup(t)

	// 负明文大小：不得 panic（此前先 make([]byte, 0, size) 再校验）
	negative := header
	negative.PlaintextSize = -1
	if _, err := OpenCloudBackup(negative, chunks, device, ""); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("plaintext_size=-1 必须按完整性错误拒绝: %v", err)
	}

	// 巨量明文声明：数据密钥能解开也必须先拒绝容量声明，不得按头整数预分配
	huge := header
	huge.PlaintextSize = 1 << 40
	start := time.Now()
	if _, err := OpenCloudBackup(huge, chunks, device, ""); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("plaintext_size=1<<40 必须按完整性错误拒绝: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("明文容量必须在分配前校验（open 耗时 %v，说明按头整数做了分配）", elapsed)
	}

	// 明文大小与实际解出的字节数矛盾：完整性错误（既有行为，钉住不回退）
	mismatched := header
	mismatched.PlaintextSize = int64(len("integrity-probe")) + 1
	if _, err := OpenCloudBackup(mismatched, chunks, device, ""); !errors.Is(err, ErrCloudBackupIntegrity) {
		t.Fatalf("明文大小与实际字节矛盾必须按完整性错误拒绝: %v", err)
	}
}
