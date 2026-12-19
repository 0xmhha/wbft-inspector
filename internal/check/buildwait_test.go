package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// roundZeroBuild returns the seq of the BUILD_REQUEST of the fixture's
// entry into (seq, 0).
func roundZeroBuild(t *testing.T, recs []rec, seq string) string {
	t.Helper()
	for _, r := range recs {
		if r["kind"] == "BUILD_REQUEST" && r["round"] == "0" {
			if v, ok := r["view"].(map[string]any); ok && v["seq"] == seq {
				return seqOf(r)
			}
		}
	}
	t.Fatalf("no round-0 build request of sequence %s", seq)
	return ""
}

// TestBuildWait decides WBFT-TIMER-040: on entering (h, 0) with requested
// round 0 the node requests its build after the wait until Time(h - 1) +
// BP(h). In the fixture the node enters (5, 0) .. (8, 0) on new heads, with
// waits of 843, 963, 961 and 946 ms to the next block-period second, and
// block 4 .. 7 have the times 1700000016 .. 1700000019.
func TestBuildWait(t *testing.T) {
	const req = "WBFT-TIMER-040"
	t.Run("the simulator's round-0 build requests", func(t *testing.T) {
		res := decide(t, loadRecs(t, "round-changes.jsonl"))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 4 {
			t.Errorf("%d passed entries, want the fixture's 4", res[req].Pass)
		}
	})
	t.Run("a wait a second too long", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		r = set(t, r, roundZeroBuild(t, r, "5"), "wait_ms", json.Number("1843"))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("no wait although the block period has not passed", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		r = set(t, r, roundZeroBuild(t, r, "6"), "wait_ms", json.Number("0"))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("no build requested on entering the view", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		r = remove(t, r, roundZeroBuild(t, r, "7"))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("a wait within the clock margin", func(t *testing.T) {
		// 150 ms over: beyond the scheduling bound of 100 ms, within the
		// margin of 100 ms beyond it.
		r := loadRecs(t, "round-changes.jsonl")
		r = set(t, r, roundZeroBuild(t, r, "5"), "wait_ms", json.Number("993"))
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[verdict.ClockUncertainty] != 1 {
			t.Errorf("verdict %s, reasons %v, want one CLOCK_UNCERTAINTY instance", res[req].Verdict, res[req].Reasons)
		}
	})
	t.Run("the head's time is not in the input", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		for _, x := range r {
			if x["kind"] == "PREPREPARE_ACCEPT" && x["digest"] == block4Hash {
				x["digest"] = "0x" + "11" + block4Hash[4:]
			}
		}
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[verdict.MissingData] != 1 || res[req].Pass != 3 {
			t.Errorf("verdict %s, reasons %v, %d passed; want one MISSING_DATA instance and 3 passed", res[req].Verdict, res[req].Reasons, res[req].Pass)
		}
	})
}
