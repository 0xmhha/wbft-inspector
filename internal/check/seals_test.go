package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// sealers returns a sealer list of the given validator indices.
func sealers(idx ...int) []any {
	out := make([]any, len(idx))
	for i, x := range idx {
		out[i] = json.Number(jsonInt(x))
	}
	return out
}

// firstOf returns the seq of the first record of a kind.
func firstOf(t *testing.T, recs []rec, kind string) string {
	t.Helper()
	for _, r := range recs {
		if r["kind"] == kind {
			return seqOf(r)
		}
	}
	t.Fatalf("no %s record", kind)
	return ""
}

// TestSealCountExact decides WBFT-SM-048 from the sealer lists of the
// node's FINALIZE_HANDOVER records and the quorums of the decided view.
func TestSealCountExact(t *testing.T) {
	const req = "WBFT-SM-048"
	t.Run("the simulator's decisions carry Q seals each", func(t *testing.T) {
		res := decide(t, loadRecs(t, "round-changes.jsonl"))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 4 {
			t.Errorf("%d passed decisions, want the fixture's 4", res[req].Pass)
		}
	})
	t.Run("an extra COMMIT seal in the decided header", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		r = set(t, r, firstOf(t, r, "FINALIZE_HANDOVER"), "committed_sealers", sealers(0, 1, 2, 3))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("an extra PREPARE seal in the decided header", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		r = set(t, r, firstOf(t, r, "FINALIZE_HANDOVER"), "prepared_sealers", sealers(0, 1, 2, 3))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("a COMMIT seal missing from the decided header", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		r = set(t, r, firstOf(t, r, "FINALIZE_HANDOVER"), "committed_sealers", sealers(0, 1))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("no PREPARE quorum of the decided view in the stream", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		for _, x := range r {
			if x["kind"] == "QUORUM" && x["what"] == "PREPARE" {
				r = remove(t, r, seqOf(x))
				break
			}
		}
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].CannotDecide != 1 || res[req].Pass != 3 {
			t.Errorf("verdict %s with %d undecided and %d passed, want 1 undecided and 3 passed", res[req].Verdict, res[req].CannotDecide, res[req].Pass)
		}
	})
	t.Run("a decision record without sealers", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		fh := firstOf(t, r, "FINALIZE_HANDOVER")
		r = set(t, r, fh, "committed_sealers", sealers())
		r = set(t, r, fh, "prepared_sealers", sealers())
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].CannotDecide != 1 {
			t.Errorf("verdict %s with %d undecided, want one undecided instance", res[req].Verdict, res[req].CannotDecide)
		}
	})
}
