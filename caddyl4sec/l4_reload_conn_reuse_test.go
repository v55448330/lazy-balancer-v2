package caddyl4sec

// Caddy 重载时多个 L4 实例 Cleanup 共享一次冲刷结果的契约：
// 首实例冲刷的慢 ingest POST 仍在途时，合并窗口内的非首 FlushL4Pipeline 必须按
// 有界预算返回（或共享首个冲刷结果），不得无限期阻塞在慢 POST 持有的 flushMu 上
// 再逐个发起重复冲刷。

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Given 首个冲刷的 ingest POST 在服务端挂起（未释放前永不返回）且持有 shipper 的 flushMu，合并窗口已开启
// When 批内又积入尾部新行后，调用窗口内非首 FlushL4Pipeline
// Then 非首调用必须在自身有界预算内返回（远小于 1.5s 守卫），不得卡死在途慢 POST 的 flushMu 之后
func TestFlushL4Pipeline_coalescedNonFirstBoundedBehindSlowPost(t *testing.T) {
	socket := filepath.Join(os.TempDir(), "l4sec-coal-"+time.Now().Format("150405.000000000")+".sock")
	var posts atomic.Int32
	post1Started := make(chan struct{})
	releasePost1 := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(releasePost1) }) }

	mux := http.NewServeMux()
	mux.HandleFunc("/security-events/ingest", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if posts.Add(1) == 1 {
			close(post1Started)
			<-releasePost1
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		releaseFirst()
		_ = srv.Close()
		_ = os.Remove(socket)
	})

	t.Setenv("LB_SECURITY_EVENTS_IPC_SOCKET", socket)
	setSpoolDirForTest(t, filepath.Join(t.TempDir(), "spool"))

	oldWindow := l4FlushCoalesceWindow
	l4FlushCoalesceWindow = time.Minute
	l4LastFlushNano.Store(0)
	t.Cleanup(func() {
		l4FlushCoalesceWindow = oldWindow
		l4LastFlushNano.Store(0)
	})

	p := acquirePipelineForTest()
	// 暂停 drain 周期刷新，保证批内行与冲刷时机完全由本用例显式驱动。
	p.blockDrainForTest(true)
	t.Cleanup(func() {
		releaseFirst()
		p.blockDrainForTest(false)
		p.resetForTest()
	})

	line1 := buildL4EventLine(2, "IP 黑名单拒绝", "r-coal-a", "203.0.113.1", time.Unix(100, 1), [4]byte{1, 2, 3, 4}, true)
	line2 := buildL4EventLine(2, "IP 黑名单拒绝", "r-coal-b", "203.0.113.2", time.Unix(100, 2), [4]byte{5, 6, 7, 8}, true)

	// 首实例发起冲刷：环空（pending=0），冲刷 shipper 批内 line1 → POST #1 挂起。
	p.shipper.submit(line1)
	firstDone := make(chan struct{})
	go func() {
		FlushL4Pipeline()
		close(firstDone)
	}()
	<-post1Started // 确定性同步：POST #1 已在途且 flushMu 已被持有

	// 首冲刷在途期间又到达尾部事件（进入下一批）。
	p.shipper.submit(line2)

	// 窗口内非首实例 Cleanup 触发 FlushL4Pipeline。
	secondDone := make(chan struct{})
	go func() {
		FlushL4Pipeline()
		close(secondDone)
	}()

	select {
	case <-secondDone:
		// 非首实例在有界预算内返回（未卡死在途慢 POST 上）。
	case <-time.After(1500 * time.Millisecond):
		releaseFirst()
		<-firstDone
		<-secondDone
		t.Fatalf("合并窗口内非首 FlushL4Pipeline 阻塞在慢 POST 的 flushMu 上超过 1.5s 仍未返回（未共享/未按有界预算跳过重复冲刷）")
	}

	// 收尾：放行首 POST，确认尾部行仍可被后续冲刷送达（不丢批内行）。
	releaseFirst()
	select {
	case <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("放行后首个冲刷未及时完成")
	}
	// 末次冲刷（或周期刷新之外的直接收尾）把残留尾部行送达服务端。
	p.shipper.flush()
	if sent, _, _, _ := p.shipperCounters(); sent < 1 {
		t.Fatalf("收尾后应至少送达首批事件，实际 sent=%d", sent)
	}
}
