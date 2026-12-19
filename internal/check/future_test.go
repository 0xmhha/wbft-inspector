package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

const block6Hash = "0x581f22ebeed0a39225a8621fd12e156c2661718e362b67bf258e771984b8d0c9"

// deferral adds to the fixture the deferral of the PRE-PREPARE of block 6
// (time 1700000018, 22:13:38, accepted in step 50 at 22:13:38.012): in step
// 49 at 22:13:<wall> the node arms a future timer for durationMs, records
// the deferred proposal and the IGNORE outcome of the PRE-PREPARE (row 14).
func deferral(t *testing.T, wall, mono string, durationMs int, digest string) []rec {
	t.Helper()
	r := loadRecs(t, "round-changes.jsonl")
	view := map[string]any{"seq": "6", "round": "0"}
	at := func(kind string, more rec) rec {
		x := rec{"kind": kind, "step": json.Number("49"), "t_wall": "2023-11-14T22:13:" + wall + "Z", "t_mono_ns": json.Number(mono), "engine_run": json.Number("1")}
		for k, v := range more {
			x[k] = v
		}
		return x
	}
	outcome := at("MSG_OUTCOME", rec{"view": view, "check": "PROCESS", "code": json.Number("18"), "dedup_key": r[index(t, r, "155")]["dedup_key"],
		"outcome": "IGNORE", "peer": r[index(t, r, "155")]["peer"], "row": json.Number("14"), "via": "direct"})
	r = insertNew(t, r, "147", outcome)
	r = insertNew(t, r, "147", at("PROPOSAL_DEFERRED", rec{"view": view, "digest": digest, "wait_ns": json.Number(jsonInt(durationMs * 1000000))}))
	return insertNew(t, r, "147", at("TIMER_ARM", rec{"view": view, "timer": "future", "gen": json.Number("1"), "duration_ms": json.Number(jsonInt(durationMs))}))
}

// TestFuturePreprepareDeferral decides WBFT-TIMER-030: a PRE-PREPARE whose
// time is after the clock plus the allowed future block time (0 in the
// fixture's configuration) is not accepted or relayed, and defers it with a
// future timer of Time - now.
func TestFuturePreprepareDeferral(t *testing.T) {
	const req = "WBFT-TIMER-030"
	t.Run("the fixture's acceptances are not of future proposals", func(t *testing.T) {
		res := decide(t, loadRecs(t, "round-changes.jsonl"))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 4 {
			t.Errorf("%d passed, want the fixture's 4 acceptances", res[req].Pass)
		}
	})
	t.Run("a deferral until the header time", func(t *testing.T) {
		res := decide(t, deferral(t, "37.500", "17500000000", 500, block6Hash))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 5 {
			t.Errorf("%d passed, want the deferral and 4 acceptances", res[req].Pass)
		}
	})
	t.Run("a deferral timer of another duration", func(t *testing.T) {
		wantVerdict(t, decide(t, deferral(t, "37.500", "17500000000", 900, block6Hash)), verdict.Fail, req)
	})
	t.Run("a deferral of a proposal that is not in the future", func(t *testing.T) {
		wantVerdict(t, decide(t, deferral(t, "38.005", "18005000000", 0, block6Hash)), verdict.Fail, req)
	})
	t.Run("a deferred PRE-PREPARE relayed", func(t *testing.T) {
		r := deferral(t, "37.500", "17500000000", 500, block6Hash)
		r = insertAfter(t, r, "147", "154", rec{"step": json.Number("49"), "t_wall": "2023-11-14T22:13:37.500Z", "t_mono_ns": json.Number("17500000000")})
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("an accepted PRE-PREPARE two seconds in the future", func(t *testing.T) {
		r := set(t, loadRecs(t, "round-changes.jsonl"), "151", "block_time", json.Number("1700000020"))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("a deferral of a proposal no node accepted", func(t *testing.T) {
		res := decide(t, deferral(t, "37.500", "17500000000", 500, "0x"+"a1"+block6Hash[4:]))
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[verdict.MissingData] != 1 {
			t.Errorf("verdict %s, reasons %v; want one MISSING_DATA instance", res[req].Verdict, res[req].Reasons)
		}
	})
}
