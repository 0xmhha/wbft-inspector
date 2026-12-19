package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// failedFinalize turns the fixture's decision of (4, 3) in step 33 into one
// whose finalize failed (outcome row 22 of A-05 section 16): no
// FINALIZE_HANDOVER, and, when target is not empty, the ROUND-CHANGE
// broadcast for (4, target) the node sends without leaving the view, after
// arming its retry timer.
func failedFinalize(t *testing.T, target string) []rec {
	t.Helper()
	r := loadRecs(t, "round-changes.jsonl")
	r = set(t, r, "86", "row", json.Number("22"))
	r = remove(t, r, "84")
	if target == "" {
		return r
	}
	step := rec{"step": json.Number("33"), "t_wall": "2023-11-14T22:13:36.147Z", "t_mono_ns": json.Number("16147000000")}
	send := rec{"view": map[string]any{"seq": "4", "round": target}}
	for k, v := range step {
		send[k] = v
	}
	r = insertAfter(t, r, "83", "17", send)
	retry := rec{"view": map[string]any{"seq": "4", "round": "3"}, "gen": json.Number("99"), "target_round": "3"}
	for k, v := range step {
		retry[k] = v
	}
	return insertAfter(t, r, "83", "16", retry)
}

// TestRoundChangeOnFinalizeFailure decides WBFT-SM-049: after a failed
// finalize the node broadcasts a ROUND-CHANGE for round + 1 without
// changing its view or state.
func TestRoundChangeOnFinalizeFailure(t *testing.T) {
	const req = "WBFT-SM-049"
	t.Run("the simulator never fails a finalize", func(t *testing.T) {
		if n := decide(t, loadRecs(t, "round-changes.jsonl"))[req].Instances; n != 0 {
			t.Errorf("%d instances, want none", n)
		}
	})
	t.Run("a ROUND-CHANGE for the next round", func(t *testing.T) {
		wantVerdict(t, decide(t, failedFinalize(t, "4")), verdict.Pass, req)
	})
	t.Run("no ROUND-CHANGE", func(t *testing.T) {
		wantVerdict(t, decide(t, failedFinalize(t, "")), verdict.Fail, req)
	})
	t.Run("a ROUND-CHANGE for the decided round", func(t *testing.T) {
		wantVerdict(t, decide(t, failedFinalize(t, "3")), verdict.Fail, req)
	})
	t.Run("a view change before the ROUND-CHANGE", func(t *testing.T) {
		r := failedFinalize(t, "4")
		r = insertAfter(t, r, "83", "13", rec{"step": json.Number("33"), "view": map[string]any{"seq": "4", "round": "4"},
			"t_wall": "2023-11-14T22:13:36.147Z", "t_mono_ns": json.Number("16147000000"), "requested_round": "4"})
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("a node that advances on a header failure", func(t *testing.T) {
		r := failedFinalize(t, "")
		r[0]["improvements"] = []any{map[string]any{"name": "advance_on_commit_header_failure", "source": "node"}}
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[verdict.NotInBuild] != 1 {
			t.Errorf("verdict %s, reasons %v; want NOT_IN_BUILD", res[req].Verdict, res[req].Reasons)
		}
	})
}
