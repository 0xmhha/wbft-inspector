package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestRoundZeroProposalTime decides WBFT-TIMER-043: a proposer sends the
// round-0 PRE-PREPARE of height h no earlier than Time(h - 1) + BP(h) on its
// wall clock. The fixture's node proposes block 5 at 22:13:37.002 (record
// seq 104, without a view: the view is the one it entered); block 4 has
// the time 1700000016 (22:13:36) and the block period is 1 s.
func TestRoundZeroProposalTime(t *testing.T) {
	const req = "WBFT-TIMER-043"
	// The node also requested builds without waiting for rounds 2 and 3 of
	// height 4 (seq 14 and 35); such a build may have built block 5.
	noRoundBuilds := func(t *testing.T, r []rec) []rec { return remove(t, r, "14", "35") }
	t.Run("the simulator's proposal after the block period", func(t *testing.T) {
		res := decide(t, loadRecs(t, "round-changes.jsonl"))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Instances != 1 {
			t.Errorf("%d instances, want the fixture's one round-0 proposal", res[req].Instances)
		}
	})
	t.Run("a proposal half a second early", func(t *testing.T) {
		r := noRoundBuilds(t, loadRecs(t, "round-changes.jsonl"))
		r = set(t, r, "104", "t_wall", "2023-11-14T22:13:36.500Z")
		r = set(t, r, "104", "t_mono_ns", json.Number("16500000000"))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("an early proposal after a build without waiting for round 3 of the height below", func(t *testing.T) {
		r := set(t, loadRecs(t, "round-changes.jsonl"), "104", "t_wall", "2023-11-14T22:13:36.500Z")
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[verdict.ObserverScope] != 1 {
			t.Errorf("verdict %s, reasons %v, want one OBSERVER_SCOPE instance", res[req].Verdict, res[req].Reasons)
		}
	})
	t.Run("a proposal within the clock margin", func(t *testing.T) {
		r := noRoundBuilds(t, loadRecs(t, "round-changes.jsonl"))
		r = set(t, r, "104", "t_wall", "2023-11-14T22:13:36.850Z")
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[verdict.ClockUncertainty] != 1 {
			t.Errorf("verdict %s, reasons %v, want one CLOCK_UNCERTAINTY instance", res[req].Verdict, res[req].Reasons)
		}
	})
	t.Run("after a late round timeout that took the CATCH_UP branch", func(t *testing.T) {
		r := noRoundBuilds(t, loadRecs(t, "round-changes.jsonl"))
		r = set(t, r, "104", "t_wall", "2023-11-14T22:13:36.500Z")
		// The node entered (5, 0) by its round timer of (4, 3) after block 4
		// was imported.
		r = set(t, r, "95", "cause", "timeout")
		r = set(t, r, "95", "requested_round", "4")
		if n := decide(t, r)[req].Instances; n != 0 {
			t.Errorf("%d instances, want none", n)
		}
	})
}
