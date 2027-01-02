package services

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuntimePatrolStepReceivesDeadlineCtxAndSingleflightAcrossTimeout(t *testing.T) {
	restoreTimeout := SetRuntimePatrolTimeoutForTest(80 * time.Millisecond)
	t.Cleanup(restoreTimeout)

	// Save and isolate patrol schedule counters so unrelated steps never run in this test.
	dues := []*atomic.Int64{
		&runtimePatrolRefreshNextDue, &runtimePatrolWatchdogNextDue, &runtimePatrolSweepNextDue,
		&runtimePatrolExpiryStepsNextDue, &runtimePatrolAutotuneNextDue, &runtimePatrolHeartbeatNextDue,
	}
	savedDues := make([]int64, len(dues))
	farFuture := time.Now().Add(10 * time.Minute).UnixNano()
	for i, d := range dues {
		savedDues[i] = d.Load()
		d.Store(farFuture)
	}
	t.Cleanup(func() {
		for i, d := range dues {
			d.Store(savedDues[i])
		}
	})

	oldLicense, oldAPIKey := runtimePatrolLicenseStep, runtimePatrolAPIKeyStep
	t.Cleanup(func() { runtimePatrolLicenseStep, runtimePatrolAPIKeyStep = oldLicense, oldAPIKey })
	runtimePatrolAPIKeyStep = func(context.Context) {}

	var calls atomic.Int32
	firstCtxCh := make(chan context.Context, 1)
	secondCallCh := make(chan struct{})
	var closeSecondOnce sync.Once
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(releaseFirst) }) })

	runtimePatrolLicenseStep = func(ctx context.Context) {
		n := calls.Add(1)
		if n == 1 {
			firstCtxCh <- ctx
			// Simulate a step whose slow I/O tail keeps running even after cancellation until released.
			select {
			case <-releaseFirst:
			case <-time.After(2 * time.Second):
			}
			return
		}
		closeSecondOnce.Do(func() { close(secondCallCh) })
	}

	// Tick 1: due, step exceeds 80ms budget and is allowed to return at tick level.
	runtimePatrolExpiryStepsNextDue.Store(0)
	start := time.Now()
	if err := runtimePatrolTick(context.Background()); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("tick 1 was blocked past step budget: %v", time.Since(start))
	}

	var firstCtx context.Context
	select {
	case firstCtx = <-firstCtxCh:
	case <-time.After(time.Second):
		t.Fatal("license step never invoked on first due tick")
	}

	var problems []string

	// Defect A: work body must receive a derived ctx that is canceled at the step timeout.
	select {
	case <-firstCtx.Done():
	case <-time.After(400 * time.Millisecond):
		problems = append(problems, "work body context was NOT canceled after the 80ms step timeout (outer ctx passed instead of derived stepCtx)")
	}

	// Defect B: while the timed-out run is still executing (releaseFirst still open), a new due tick must NOT start an overlapping run.
	runtimePatrolExpiryStepsNextDue.Store(0)
	if err := runtimePatrolTick(context.Background()); err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	select {
	case <-secondCallCh:
		problems = append(problems, "a second concurrent execution of the same patrol step started while the previous slow run was still in flight")
	default:
	}

	// Positive control: after the first goroutine actually exits, the singleflight marker releases and the next due tick runs again.
	callsBeforeReleaseExit := calls.Load()
	releaseOnce.Do(func() { close(releaseFirst) })
	deadline := time.Now().Add(time.Second)
	ranAfterExit := false
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		runtimePatrolExpiryStepsNextDue.Store(0)
		_ = runtimePatrolTick(context.Background())
		if calls.Load() > callsBeforeReleaseExit {
			ranAfterExit = true
			break
		}
	}
	if !ranAfterExit {
		problems = append(problems, "step never ran again after its in-flight execution exited (singleflight marker leaked)")
	}

	if len(problems) > 0 {
		t.Fatalf("patrol step lifecycle defects: %s", strings.Join(problems, " | "))
	}
}
