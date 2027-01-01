package services

import (
	"context"
	"sync"
	"testing"
	"time"
)

// 快照缓存的「构建锁」与「发布锁」必须分离：此前单锁覆盖只读事务 + WAF 全树
// 哈希 + X.509 解析，导入/CRS 交换长持 wafFileMu 时首个 Pull 阻塞在构建里、
// 其余从端 Pull 全部排在锁后（集群面瞬间停顿）。本测试走真实缓存构建入口
// cachedSnapshot，在 buildFullSnapshot 内的既有行隔离观察点暂停构建，断言
// 构建锁确实被持有期间 cache.mu 保护的字段读写仍能立即完成——两把锁被合并回
// 一把、构建改持发布锁 cache.mu、或不再持构建锁，均判红。

func TestClusterSnapshotCache_buildLockDoesNotBlockFieldReaders(t *testing.T) {
	service, database := newClusterTestService(t)
	// 植入一条 JSON 畸形自定义规则，使 buildFullSnapshot → buildSnapshot 必经
	// warnCorruptedSnapshotRow 观察点；坏行被隔离不影响快照整体成功。
	if _, err := database.Exec(`INSERT INTO security_custom_rules (id,name,conditions) VALUES (991,'bad-lock-probe-rule','{not-json')`); err != nil {
		t.Fatalf("seed corrupted custom rule: %v", err)
	}

	value, _ := clusterSnapshotCaches.LoadOrStore(database, &clusterSnapshotCache{})
	cache := value.(*clusterSnapshotCache)

	enteredBuild := make(chan struct{})
	releaseBuild := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseBuild) }) }

	resetSnapshotRowIsolationThrottle()
	snapshotRowIsolationHook = func(string, any, error) {
		select {
		case enteredBuild <- struct{}{}:
		default:
		}
		<-releaseBuild
	}

	buildDone := make(chan error, 1)
	go func() {
		_, _, _, err := service.cachedSnapshot(context.Background())
		buildDone <- err
	}()

	// 有序收尾：先放行构建并等其退出，再还原全局观察点与限频状态。
	defer func() {
		release()
		select {
		case <-buildDone:
		case <-time.After(15 * time.Second):
			t.Errorf("放行后快照构建未结束")
		}
		snapshotRowIsolationHook = nil
		resetSnapshotRowIsolationThrottle()
	}()

	select {
	case <-enteredBuild:
	case err := <-buildDone:
		t.Fatalf("构建在到达暂停观察点前已结束: err=%v（夹具未命中真实构建临界区）", err)
	case <-time.After(15 * time.Second):
		t.Fatal("快照构建 15s 内未到达 buildFullSnapshot 内观察点")
	}

	// 非空校验：此刻真实构建确实持有构建锁，且暂停点位于 buildFullSnapshot 内。
	if cache.buildMu.TryLock() {
		cache.buildMu.Unlock()
		t.Fatal("构建观察点暂停期间 buildMu 未被持有——未处于真实构建临界区")
	}

	// When 另一 goroutine 在构建暂停期间经发布锁 cache.mu 读写缓存字段
	readDone := make(chan struct{})
	go func() {
		cache.mu.Lock()
		_ = cache.initialized
		_ = cache.version
		cache.switches = cache.switches
		cache.mu.Unlock()
		close(readDone)
	}()

	// Then 字段读写不被构建阻塞立即完成（构建锁仍持有中）
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("真实构建临界区内字段读写被阻塞（构建改持发布锁 cache.mu 或锁被合并）")
	}
}
