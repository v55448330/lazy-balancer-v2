package caddyl4sec

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestL4SpoolSealsActiveWithinBoundedAgeDespiteSubIdleWrites(t *testing.T) {
	dir := t.TempDir()
	s := openL4Spool(dir, 1<<20, 1000)
	defer s.close()

	countSealed := func() int {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), l4SpoolSealedPrefix) && strings.HasSuffix(e.Name(), l4SpoolFileSuffix) {
				n++
			}
		}
		return n
	}

	// Seed first write on the active file.
	if _, err := s.appendLines([][]byte{[]byte(`{"rule_id":"seed"}`)}); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	base := time.Now()

	// Simulate continuous failed batches arriving every 200ms (silence always 200ms < 2s idle),
	// while age advances well past maxActiveAge (500ms). Active must seal once age >= bound.
	for step := 1; step <= 8; step++ {
		vNow := base.Add(time.Duration(step) * 150 * time.Millisecond) // up to 1.2s
		s.mu.Lock()
		if s.active == nil || s.activePath == "" {
			// Re-open next active like production appendLines does after a seal.
			s.mu.Unlock()
			if _, err := s.appendLines([][]byte{[]byte(`{"rule_id":"more"}`)}); err != nil {
				t.Fatalf("append step %d: %v", step, err)
			}
			s.mu.Lock()
		}
		s.lastWrite = vNow.Add(-200 * time.Millisecond)
		s.mu.Unlock()

		if err := s.sealIfIdle(vNow, l4SpoolIdleSeal); err != nil {
			t.Fatalf("sealIfIdle step %d: %v", step, err)
		}
		if vNow.Sub(base) < 500*time.Millisecond && countSealed() != 0 {
			t.Fatalf("active sealed prematurely at age %v before maxActiveAge", vNow.Sub(base))
		}
	}

	if got := countSealed(); got == 0 {
		t.Fatal("L4 active spool never sealed under continuous sub-idle writes past maxActiveAge — panel rescan only consumes sealed files, so rows stall")
	}
}
