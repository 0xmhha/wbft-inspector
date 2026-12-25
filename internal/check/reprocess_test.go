package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// insertBefore inserts the new record r before the record seq.
func insertBefore(t *testing.T, recs []rec, before string, r rec) []rec {
	t.Helper()
	i := index(t, recs, before)
	n := rec{"v": json.Number("1"), "node": recs[i]["node"], "run": recs[i]["run"], "seq": json.Number(jsonInt(900000 + len(recs)))}
	for k, v := range r {
		n[k] = v
	}
	return append(recs[:i:i], append([]rec{n}, recs[i:]...)...)
}

// shiftSteps adds n to the step of every record of step 50 or later, which
// leaves the steps before 50 for inserted records.
func shiftSteps(t *testing.T, recs []rec, n int) []rec {
	t.Helper()
	for _, r := range recs {
		s, ok := r["step"].(json.Number)
		if !ok {
			continue
		}
		v, err := s.Int64()
		if err != nil {
			t.Fatal(err)
		}
		if v >= 50 {
			r["step"] = json.Number(jsonInt(int(v) + n))
		}
	}
	return recs
}

// reprocessed turns the fixture's acceptance of the PRE-PREPARE of block 6
// (step 50 at 22:13:38.012, from a peer) into the processing of a deferred
// PRE-PREPARE: the node defers it in step 49 at 22:13:37.500 with a future
// timer of 500 ms (as for WBFT-TIMER-030), the timer expires in step 50 at
// 22:13:38.000, and the acceptance, now a backlog replay, follows in step
// 51 with the PREPARE and the relay. The fixture's steps from 50 on move by
// one, or by gap + 1 to leave steps between the expiry and the replay.
func reprocessed(t *testing.T, gap int) []rec {
	t.Helper()
	r := shiftSteps(t, deferral(t, "37.500", "17500000000", 500, block6Hash), 1+gap)
	r = insertBefore(t, r, "148", rec{"kind": "TIMER_FIRE", "view": map[string]any{"seq": "6", "round": "0"}, "step": json.Number("50"),
		"t_wall": "2023-11-14T22:13:38Z", "t_mono_ns": json.Number("18000000000"), "engine_run": json.Number("1"),
		"timer": "future", "gen": json.Number("1"), "stale": false})
	return set(t, set(t, r, "155", "via", "backlog"), "155", "peer", "0x0000000000000000000000000000000000000000")
}

// TestFuturePreprepareReprocess decides WBFT-TIMER-031: when the future
// timer expires, the node processes the deferred PRE-PREPARE again in its
// next step and, when it accepts it, sends its PREPARE and relays the
// PRE-PREPARE.
func TestFuturePreprepareReprocess(t *testing.T) {
	const req = "WBFT-TIMER-031"
	undecided := func(t *testing.T, res map[string]verdict.Result, reason verdict.Reason) {
		t.Helper()
		if res[req].Verdict != verdict.CannotDecide || res[req].Reasons[reason] != 1 {
			t.Errorf("verdict %s, reasons %v; want one %s instance", res[req].Verdict, res[req].Reasons, reason)
		}
	}
	t.Run("the fixture has no future timer expiry", func(t *testing.T) {
		res := decide(t, loadRecs(t, "round-changes.jsonl"))
		if res[req].Pass+res[req].Fail != 0 {
			t.Errorf("%+v, want no decided instance", res[req])
		}
	})
	t.Run("accepted with PREPARE and relay in the next step", func(t *testing.T) {
		res := decide(t, reprocessed(t, 0))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 1 {
			t.Errorf("%d passed, want the one expiry", res[req].Pass)
		}
	})
	t.Run("matched by view when the deferral's outcome is not in the stream", func(t *testing.T) {
		r := reprocessed(t, 0)
		for i, x := range r {
			if x["kind"] == "MSG_OUTCOME" && x["row"] == json.Number("14") {
				r = append(r[:i:i], r[i+1:]...)
				break
			}
		}
		wantVerdict(t, decide(t, r), verdict.Pass, req)
	})
	t.Run("accepted without PREPARE", func(t *testing.T) {
		wantVerdict(t, decide(t, remove(t, reprocessed(t, 0), "153")), verdict.Fail, req)
	})
	t.Run("accepted without relay, in a run without relay plans", func(t *testing.T) {
		undecided(t, decide(t, remove(t, reprocessed(t, 0), "154")), verdict.ObserverScope)
	})
	t.Run("accepted without relay, in a run that records relay plans", func(t *testing.T) {
		r := remove(t, reprocessed(t, 0), "154")
		r = insertAfter(t, r, "162", "162", rec{"kind": "RELAY_TARGETS", "cause": nil, "payload_sha256": nil, "available": true,
			"candidates": []any{}, "targets": []any{}, "suppressed": []any{}, "output_index": json.Number("2")})
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("processed again and not accepted", func(t *testing.T) {
		r := remove(t, reprocessed(t, 0), "151", "152", "153", "154")
		r = set(t, set(t, set(t, r, "155", "outcome", "IGNORE"), "155", "check", "OLD"), "155", "row", json.Number("2"))
		wantVerdict(t, decide(t, r), verdict.Pass, req)
	})
	t.Run("not processed again", func(t *testing.T) {
		r := set(t, reprocessed(t, 0), "155", "via", "direct")
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("processed after another input", func(t *testing.T) {
		r := reprocessed(t, 1)
		r = insertBefore(t, r, "148", rec{"kind": "MSG_OUTCOME", "view": map[string]any{"seq": "6", "round": "0"}, "step": json.Number("51"),
			"t_wall": "2023-11-14T22:13:38Z", "t_mono_ns": json.Number("18000000000"), "engine_run": json.Number("1"),
			"check": "FUTURE", "code": json.Number("20"), "dedup_key": "0x" + "c1" + block6Hash[4:], "outcome": "IGNORE",
			"peer": "0x8cfa211236457d10adb726260b959857b66a82a5", "row": json.Number("5"), "via": "direct"})
		undecided(t, decide(t, r), verdict.ObserverScope)
	})
	// A correct node: the height ended with a block from a peer while the
	// expiry waited in the queue, and the node had accepted no PRE-PREPARE
	// yet. The result for the PRE-PREPARE is OK, and nothing is voted for.
	t.Run("processed again in the next sequence", func(t *testing.T) {
		r := remove(t, reprocessed(t, 0), "149", "150", "151", "152", "153")
		r = set(t, set(t, r, "155", "check", "EXTRA_SEAL"), "155", "row", json.Number("8"))
		wantVerdict(t, decide(t, r), verdict.Pass, req)
	})
	// A correct node that was killed: the outcome is the last record of its
	// step, so the records before it can be the last ones of the stream.
	t.Run("the stream ends in the step of the processing", func(t *testing.T) {
		r := reprocessed(t, 0)
		undecided(t, decide(t, r[:index(t, r, "154")]), verdict.MissingData)
	})
	t.Run("a stale expiry is left out", func(t *testing.T) {
		r := reprocessed(t, 0)
		for _, x := range r {
			if x["kind"] == "TIMER_FIRE" && x["timer"] == "future" {
				x["stale"] = true
			}
		}
		res := decide(t, r)
		if res[req].Pass+res[req].Fail != 0 {
			t.Errorf("%+v, want no decided instance", res[req])
		}
	})
}

// TestDroppedFutureExpiryOfDeferredStart: a node with defer_validator_start
// whose validator set of the next height is not available waits for it. It
// ignores every other input then, also a future timer expiry that was
// queued before, so the deferred PRE-PREPARE is not processed again. That
// is the option's behaviour, so WBFT-TIMER-031 is undecided (NOT_IN_BUILD).
// The same stream of a node without the option fails.
func TestDroppedFutureExpiryOfDeferredStart(t *testing.T) {
	const req = "WBFT-TIMER-031"
	public := []any{map[string]any{"name": "one_round0_proposal", "source": "profile"},
		map[string]any{"name": "bad_block_release_mark", "source": "profile"}}
	for _, c := range []struct {
		option string
		want   verdict.Verdict
	}{{"defer_validator_start", verdict.CannotDecide}, {"keep_stopped_peers", verdict.Fail}} {
		r := set(t, reprocessed(t, 0), "155", "via", "direct")
		r[0]["improvements"] = append(append([]any(nil), public...), map[string]any{"name": c.option, "source": "node"})
		res := decide(t, r)
		wantVerdict(t, res, c.want, req)
		if c.want == verdict.CannotDecide && res[req].Reasons[verdict.NotInBuild] != 1 {
			t.Errorf("%s: reasons %v, want NOT_IN_BUILD", c.option, res[req].Reasons)
		}
	}
}
