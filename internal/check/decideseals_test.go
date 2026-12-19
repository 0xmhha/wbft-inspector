package check_test

import (
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestDecideSeals decides WBFT-SM-047 on the honest simulator run: each of
// the node's seven decisions hands over the sealers of the PREPAREs and
// COMMITs it stored for the decided view, after its STATE to Committed.
// The tests change the node's own records (no signed data).
func TestDecideSeals(t *testing.T) {
	const req = "WBFT-SM-047"
	blocks := simBlocks(t, 0, 8)
	nth := func(r []rec, kind string, k int, match func(rec) bool) string {
		for _, x := range r {
			if x["kind"] == kind && (match == nil || match(x)) {
				if k == 0 {
					return seqOf(x)
				}
				k--
			}
		}
		t.Fatalf("no %s", kind)
		return ""
	}
	// The third decision is of block 3 in round 0 with the PREPARE
	// sealers [1 2 3] and the COMMIT sealers [1 2 3].
	third := func(r []rec) string { return nth(r, "FINALIZE_HANDOVER", 2, nil) }
	view3 := func(x rec) bool {
		v, _ := x["view"].(map[string]any)
		return v["seq"] == "3" && v["round"] == "0"
	}
	fails := func(t *testing.T, r []rec, want string) {
		t.Helper()
		res := decideSim(t, r, blocks, 1, 8)
		wantVerdict(t, res, verdict.Fail, req)
		if res[req].Fail != 1 || !strings.Contains(res[req].Violations[0].Message, want) {
			t.Errorf("%d failures %v, want one with %q", res[req].Fail, res[req].Violations, want)
		}
	}
	t.Run("the honest run", func(t *testing.T) {
		res := decideSim(t, simRecs(t), blocks, 1, 8)
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 7 {
			t.Errorf("%d passed decisions, want the fixture's 7", res[req].Pass)
		}
	})
	t.Run("a COMMIT sealer that sent no stored COMMIT", func(t *testing.T) {
		r := simRecs(t)
		fails(t, set(t, r, third(r), "committed_sealers", sealers(0, 2, 3)), "COMMIT sealers [0 2 3]; the COMMITs the node stored for the view come from validators [1 2 3]")
	})
	t.Run("a PREPARE sealer missing", func(t *testing.T) {
		r := simRecs(t)
		fails(t, set(t, r, third(r), "prepared_sealers", sealers(1, 2)), "PREPARE sealers [1 2]")
	})
	t.Run("the handover in another round", func(t *testing.T) {
		r := simRecs(t)
		fails(t, set(t, r, third(r), "round", "1"), "handover of block 3 in round 1 after deciding (3, 0)")
	})
	t.Run("no STATE to Committed in the step", func(t *testing.T) {
		r := simRecs(t)
		fails(t, remove(t, r, nth(r, "STATE", 0, func(x rec) bool { return x["to"] == "Committed" && view3(x) })), "without a STATE to Committed")
	})
	t.Run("the STATE to Committed after the handover", func(t *testing.T) {
		r := simRecs(t)
		st := nth(r, "STATE", 0, func(x rec) bool { return x["to"] == "Committed" && view3(x) })
		r = insertAfter(t, r, third(r), st, nil)
		fails(t, remove(t, r, st), "before the STATE to Committed")
	})
	t.Run("Prepared not reached in the engine run", func(t *testing.T) {
		r := simRecs(t)
		r = remove(t, r, nth(r, "STATE", 0, func(x rec) bool { return x["to"] == "Prepared" && view3(x) }))
		res := decideSim(t, r, blocks, 1, 8)
		wantVerdict(t, res, verdict.CannotDecide, req)
		if res[req].Pass != 6 || res[req].Reasons[verdict.MissingData] != 1 {
			t.Errorf("%d passed, reasons %v; want 6 and one MISSING_DATA", res[req].Pass, res[req].Reasons)
		}
	})
	t.Run("headers without the epoch header", func(t *testing.T) {
		res := decideSim(t, simRecs(t), simBlocks(t, 1, 8), 1, 8)
		if res[req].Pass != 0 || res[req].Reasons[verdict.MissingAncestor] != 7 {
			t.Errorf("%d passed, reasons %v; want 7 MISSING_ANCESTOR", res[req].Pass, res[req].Reasons)
		}
	})
}
