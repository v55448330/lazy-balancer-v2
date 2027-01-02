package caddygeoip

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestSnapshotAuditMessagesSkipsOversizedItemAndKeepsLaterSmallRules(t *testing.T) {
	in := []plugintypes.AuditLogMessage{
		auditCompactMessage{id: 101, msg: "first-rule", sample: strings.Repeat("s", 200), hits: 2},
		auditCompactMessage{id: 102, msg: strings.Repeat("B", 500), sample: strings.Repeat("m", 200), hits: 1},
		auditCompactMessage{id: 103, msg: "tail", sample: "x", hits: 1},
	}
	// Compute exact serialized size of item 1 (as folded cand with empty raw) and item 3.
	sz1 := estimateAuditMessageBytes(auditCompactMessage{id: 101, msg: "first-rule", sample: strings.Repeat("s", 200), raw: "", hits: 2})
	sz3 := estimateAuditMessageBytes(auditCompactMessage{id: 103, msg: "tail", sample: "x", raw: "", hits: 1})
	maxBytes := sz1 + sz3 + 4

	out, dropped := snapshotAuditMessages(in, maxBytes, 10)
	if len(out) != 2 || dropped != 1 {
		t.Fatalf("budget packing dropped too many rules: got %d kept, %d dropped; want 2 kept (ids 101,103) and 1 dropped (oversized id 102)", len(out), dropped)
	}
	if out[0].Data().ID() != 101 || out[1].Data().ID() != 103 {
		t.Fatalf("kept rule ids = [%d %d], want [101 103]", out[0].Data().ID(), out[1].Data().ID())
	}
}
