package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// twoDeferrals adds to the fixture two future PRE-PREPAREs of view (6, 0)
// that the node defers one after the other (step 901 at 22:13:37.500 and
// step 902 at 22:13:37.600), the first for firstMs milliseconds and the
// second for 400 ms, and, when cancel is set, the cancellation of the
// first timer when the second is armed.
func twoDeferrals(t *testing.T, firstMs int, cancel bool) []rec {
	t.Helper()
	r := loadRecs(t, "round-changes.jsonl")
	view := map[string]any{"seq": "6", "round": "0"}
	at := func(step, wall, mono string) rec {
		return rec{"step": json.Number(step), "t_wall": "2023-11-14T22:13:" + wall + "Z", "t_mono_ns": json.Number(mono), "engine_run": json.Number("1")}
	}
	with := func(base rec, more rec) rec {
		for k, v := range more {
			base[k] = v
		}
		return base
	}
	first := at("901", "37.500", "17500000000")
	second := at("902", "37.600", "17600000000")
	recs := []rec{
		with(at("901", "37.500", "17500000000"), rec{"kind": "TIMER_ARM", "view": view, "timer": "future", "gen": json.Number("1"),
			"duration_ms": json.Number(jsonInt(firstMs)), "deadline_mono_ns": json.Number(jsonInt(17500000000 + firstMs*1000000))}),
		with(first, rec{"kind": "PROPOSAL_DEFERRED", "view": view, "digest": "0x" + "a1" + block5Hash[4:], "wait_ns": json.Number(jsonInt(firstMs * 1000000))}),
	}
	if cancel {
		recs = append(recs, with(at("902", "37.600", "17600000000"), rec{"kind": "TIMER_CANCEL", "timer": "future", "gen": json.Number("1")}))
	}
	recs = append(recs,
		with(at("902", "37.600", "17600000000"), rec{"kind": "TIMER_ARM", "view": view, "timer": "future", "gen": json.Number("2"),
			"duration_ms": json.Number("400"), "deadline_mono_ns": json.Number("18000000000")}),
		with(second, rec{"kind": "PROPOSAL_DEFERRED", "view": view, "digest": "0x" + "a2" + block5Hash[4:], "wait_ns": json.Number("400000000")}))
	after := "147"
	for i := len(recs) - 1; i >= 0; i-- {
		r = insertNew(t, r, after, recs[i])
	}
	return r
}

// expiry adds the expiry of the first deferred timer, handled as live
// (stale false), in step 903 at 22:13:38.000.
func expiry(t *testing.T, r []rec) []rec {
	t.Helper()
	// Before the proposal submission of seq 148, after the deferrals.
	return insertNew(t, r, seqOf(r[index(t, r, "148")-1]), rec{"step": json.Number("903"), "t_wall": "2023-11-14T22:13:38.000Z", "t_mono_ns": json.Number("18000000000"),
		"engine_run": json.Number("1"), "kind": "TIMER_FIRE", "view": map[string]any{"seq": "6", "round": "0"}, "timer": "future",
		"gen": json.Number("1"), "stale": false})
}

// TestSingleDeferredProposal decides WBFT-TIMER-032: arming a
// future-PRE-PREPARE timer cancels the previous one, whose PRE-PREPARE is
// then not re-processed from the timer unless it had already expired.
func TestSingleDeferredProposal(t *testing.T) {
	const req = "WBFT-TIMER-032"
	t.Run("the fixture defers no proposal", func(t *testing.T) {
		if n := decide(t, loadRecs(t, "round-changes.jsonl"))[req].Instances; n != 0 {
			t.Errorf("%d instances, want none", n)
		}
	})
	t.Run("the first timer is cancelled", func(t *testing.T) {
		wantVerdict(t, decide(t, twoDeferrals(t, 500, true)), verdict.Pass, req)
	})
	t.Run("the replaced timer's expiry handled as live", func(t *testing.T) {
		// Its deadline 22:13:38.000 is after the second arm.
		r := expiry(t, twoDeferrals(t, 500, false))
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("no cancellation record and no measured scheduler", func(t *testing.T) {
		res := decide(t, twoDeferrals(t, 500, false))
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[verdict.ObserverScope] != 1 {
			t.Errorf("verdict %s, reasons %v; want one OBSERVER_SCOPE instance", res[req].Verdict, res[req].Reasons)
		}
	})
	t.Run("the replaced timer had expired before the second arm", func(t *testing.T) {
		// Armed for 50 ms at 37.500, expired at 37.550, before the second
		// arm at 37.600: its queued expiry may still be handled.
		r := expiry(t, twoDeferrals(t, 50, false))
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide {
			t.Errorf("verdict %s, want CANNOT_DECIDE", res[req].Verdict)
		}
	})
}
