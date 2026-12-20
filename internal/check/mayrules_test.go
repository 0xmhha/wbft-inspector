package check_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// The MAY rules of A-05 that allow a behaviour (WBFT-SM-078, -080, -081,
// -082, -091) are observed: one PASS instance per occurrence, never a
// failure, NOT_EXERCISED without an occurrence.

// simNodeRecs returns the records of another node's event stream of the
// fixture testdata/simulator/normal.
func simNodeRecs(t *testing.T, name string) []rec {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(simDir, name))
	if err != nil {
		t.Fatal(err)
	}
	var out []rec
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		d := json.NewDecoder(bytes.NewReader(l))
		d.UseNumber()
		var r rec
		if err := d.Decode(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// wantObserved checks that req has n PASS instances and no other.
func wantObserved(t *testing.T, res map[string]verdict.Result, req string, n int) {
	t.Helper()
	r := res[req]
	if r.Verdict != verdict.Pass || r.Pass != n || r.Instances != n {
		t.Fatalf("%s: %s, %d passed of %d; want %d observed", req, r.Verdict, r.Pass, r.Instances, n)
	}
	if len(r.Violations) != 0 || r.CannotDecide != 0 {
		t.Fatalf("%s: %d failed, %d undecided", req, r.Fail, r.CannotDecide)
	}
}

// wantNotExercised checks that req has no instance.
func wantNotExercised(t *testing.T, res map[string]verdict.Result, req string) {
	t.Helper()
	if r := res[req]; r.Instances != 0 {
		t.Errorf("%s: %d instances (%s), want none", req, r.Instances, r.Verdict)
	}
}

// observedMessages returns the messages of the PASS instances of req.
func observedMessages(t *testing.T, recs []rec, req string) []string {
	t.Helper()
	var out []string
	for _, x := range outcome(t, recs).Instances[req] {
		if x.Verdict == verdict.Pass {
			out = append(out, x.Message)
		}
	}
	return out
}

// TestOwnVoteAsExtraSeal observes WBFT-SM-078 on the honest normal run.
// Node 0x6ec929ec reached Prepared in (5, 0) on other validators'
// PREPAREs before its own PREPARE was delivered to itself (seq 261, row 10:
// stored as an extra seal). The checkers of the seal lists and of the
// headers do not count it as a failure. Node 0x24667eec's stream of the
// same run has no such outcome.
func TestOwnVoteAsExtraSeal(t *testing.T) {
	const req = "WBFT-SM-078"
	recs := simNodeRecs(t, "events-sim-1-6ec929ec-1.jsonl")
	res := decideSim(t, recs, simBlocks(t, 0, 8), 1, 8)
	wantObserved(t, res, req, 1)
	noFail(t, res)
	msgs := observedMessages(t, simNodeRecs(t, "events-sim-1-6ec929ec-1.jsonl"), req)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "MAY") || !strings.Contains(msgs[0], "own PREPARE of (5, 0)") {
		t.Errorf("messages %q", msgs)
	}
	wantNotExercised(t, decideSim(t, simRecs(t), simBlocks(t, 0, 8), 1, 8), req)
}

// TestLateTimeoutBeforeNewHead observes WBFT-SM-080 on copies of
// round-changes.jsonl. The node decided (4, 3) in step 33, its round timer
// of (4, 3) (gen 12) still running; the application announced head 4
// (NEW_HEAD, seq 94) before the core processed it in step 36. The copies
// add a live expiry of that timer in step 35, between the two: the timeout
// was processed before the NewHead.
func TestLateTimeoutBeforeNewHead(t *testing.T) {
	const req = "WBFT-SM-080"
	expiry := func(t *testing.T, after string) []rec {
		r := loadRecs(t, "round-changes.jsonl")
		at := r[index(t, r, after)]
		return insertAfter(t, r, after, "12", rec{"gen": json.Number("12"), "view": map[string]any{"seq": "4", "round": "3"},
			"step": json.Number("35"), "t_mono_ns": at["t_mono_ns"], "t_wall": at["t_wall"]})
	}
	t.Run("case 2: the node stays in the decided sequence", func(t *testing.T) {
		r := expiry(t, "94")
		res := decide(t, r)
		wantObserved(t, res, req, 1)
		if msgs := observedMessages(t, expiry(t, "94"), req); len(msgs) != 1 || !strings.Contains(msgs[0], "head 4 was announced") || !strings.Contains(msgs[0], "case 2") {
			t.Errorf("messages %q", msgs)
		}
	})
	t.Run("case 3: the node catches up through the timeout", func(t *testing.T) {
		// After the expiry, the step enters (5, 0) by CATCH_UP with the
		// timeout's target round 4.
		catchUp := func(t *testing.T) []rec {
			r := expiry(t, "94")
			enter := rec{}
			for k, v := range r[index(t, r, "95")] {
				enter[k] = v
			}
			enter["step"], enter["cause"], enter["requested_round"] = json.Number("35"), "timeout", "4"
			i := index(t, r, "94") + 2
			return append(r[:i:i], append([]rec{enter}, r[i:]...)...)
		}
		wantObserved(t, decide(t, catchUp(t)), req, 1)
		if msgs := observedMessages(t, catchUp(t), req); len(msgs) != 1 || !strings.Contains(msgs[0], "case 3") {
			t.Errorf("messages %q", msgs)
		}
	})
	t.Run("an expiry before the head is announced is not an instance", func(t *testing.T) {
		wantNotExercised(t, decide(t, expiry(t, "90")), req)
	})
	t.Run("the honest stream has no instance", func(t *testing.T) {
		wantNotExercised(t, decide(t, loadRecs(t, "round-changes.jsonl")), req)
	})
}

// TestStaleRetryProcessed observes WBFT-SM-081 on round-changes.jsonl. Its
// retry timer of gen 2 (round 1, armed at seq 7) was replaced by gen 3
// when the node entered (4, 2) at seq 16, and its expiry, already queued,
// was processed at seq 19. A copy adds the expiry of gen 7 (round 3,
// cancelled at seq 55 when the node accepted the PRE-PREPARE of (4, 3))
// in step 35, after the decision.
func TestStaleRetryProcessed(t *testing.T) {
	const req = "WBFT-SM-081"
	t.Run("an expiry of a replaced retry timer", func(t *testing.T) {
		recs := loadRecs(t, "round-changes.jsonl")
		wantObserved(t, decide(t, recs), req, 1)
		if msgs := observedMessages(t, loadRecs(t, "round-changes.jsonl"), req); len(msgs) != 1 || !strings.Contains(msgs[0], "retry timer gen 2 of round 1 (replaced by gen 3)") {
			t.Errorf("messages %q", msgs)
		}
	})
	cancelled := func(t *testing.T, g string) []rec {
		r := loadRecs(t, "round-changes.jsonl")
		at := r[index(t, r, "89")]
		return insertAfter(t, r, "89", "19", rec{"gen": json.Number(g), "view": map[string]any{"seq": "4", "round": "3"},
			"step": json.Number("35"), "stale": false, "t_mono_ns": at["t_mono_ns"], "t_wall": at["t_wall"]})
	}
	t.Run("an expiry of a cancelled retry timer", func(t *testing.T) {
		wantObserved(t, decide(t, cancelled(t, "7")), req, 2)
		msgs := observedMessages(t, cancelled(t, "7"), req)
		if len(msgs) != 2 || !strings.Contains(strings.Join(msgs, "\n"), "retry timer gen 7 of round 3 (cancelled)") {
			t.Errorf("messages %q", msgs)
		}
	})
	t.Run("an expiry of a retry timer the run did not arm", func(t *testing.T) {
		wantObserved(t, decide(t, cancelled(t, "99")), req, 1)
	})
}

// TestTwoRoundZeroProposals observes WBFT-SM-082 on copies of the honest
// normal run of node 0x24667eec, the proposer of (4, 0): it broadcast its
// PRE-PREPARE of (4, 0) once (seq 169, step 38). A copy adds a second
// broadcast PRE-PREPARE of (4, 0) with other bytes in the same step.
func TestTwoRoundZeroProposals(t *testing.T) {
	const req = "WBFT-SM-082"
	second := func(t *testing.T, sha string) []rec {
		r := simRecs(t)
		return insertAfter(t, r, "169", "169", rec{"payload_sha256": sha,
			"dedup_key": "0x00000000000000000000000000000000000000000000000000000000000000aa"})
	}
	const other = "0x00000000000000000000000000000000000000000000000000000000000000bb"
	t.Run("two proposals for (4, 0)", func(t *testing.T) {
		wantObserved(t, decide(t, second(t, other)), req, 1)
		if msgs := observedMessages(t, second(t, other), req); len(msgs) != 1 || !strings.Contains(msgs[0], "a second PRE-PREPARE of (4, 0)") {
			t.Errorf("messages %q", msgs)
		}
	})
	t.Run("the same proposal sent again is not an instance", func(t *testing.T) {
		r := simRecs(t)
		wantNotExercised(t, decide(t, second(t, r[index(t, r, "169")]["payload_sha256"].(string))), req)
	})
	t.Run("the honest stream has no instance", func(t *testing.T) {
		wantNotExercised(t, decide(t, simRecs(t)), req)
	})
}

// TestRoundChangeAfterDecision observes WBFT-SM-091 on copies of
// round-changes.jsonl. The node handed over the block of (4, 3) in step 33
// (seq 84), its application announced head 4 at seq 94, and the core
// processed it in step 36. The copies add a step 35 in which the round
// timer of (4, 3) expires, the node enters (4, 4) and broadcasts its
// ROUND-CHANGE.
func TestRoundChangeAfterDecision(t *testing.T) {
	const req = "WBFT-SM-091"
	timeout := func(t *testing.T, after, round string) []rec {
		r := loadRecs(t, "round-changes.jsonl")
		at := r[index(t, r, after)]
		when := rec{"step": json.Number("35"), "t_mono_ns": at["t_mono_ns"], "t_wall": at["t_wall"]}
		with := func(x rec) rec {
			for k, v := range when {
				x[k] = v
			}
			return x
		}
		copyOf := func(seq string, change rec) rec {
			x := rec{}
			for k, v := range r[index(t, r, seq)] {
				x[k] = v
			}
			for k, v := range change {
				x[k] = v
			}
			return with(x)
		}
		add := []rec{
			copyOf("12", rec{"gen": json.Number("12"), "view": map[string]any{"seq": "4", "round": "3"}}),
			copyOf("13", rec{"view": map[string]any{"seq": "4", "round": round}, "requested_round": round}),
			copyOf("40", rec{"dedup_key": "0x00000000000000000000000000000000000000000000000000000000000000cc"}),
		}
		i := index(t, r, after) + 1
		return append(r[:i:i], append(add, r[i:]...)...)
	}
	t.Run("before the head is announced", func(t *testing.T) {
		wantObserved(t, decide(t, timeout(t, "89", "4")), req, 1)
		msgs := observedMessages(t, timeout(t, "89", "4"), req)
		if len(msgs) != 1 || !strings.Contains(msgs[0], "ROUND-CHANGE of (4, 4) 0 ms after it handed over the block of (4, 3)") ||
			!strings.Contains(msgs[0], "round_timeout(3) is 16000 ms") {
			t.Errorf("messages %q", msgs)
		}
	})
	t.Run("after the head is announced, before the node processed it", func(t *testing.T) {
		msgs := observedMessages(t, timeout(t, "94", "4"), req)
		if len(msgs) != 1 || !strings.Contains(msgs[0], "10 ms after") || !strings.Contains(msgs[0], "head 4 was announced") {
			t.Errorf("messages %q", msgs)
		}
	})
	t.Run("a ROUND-CHANGE for another round is not an instance", func(t *testing.T) {
		wantNotExercised(t, decide(t, timeout(t, "89", "5")), req)
	})
	t.Run("the honest stream has no instance", func(t *testing.T) {
		wantNotExercised(t, decide(t, loadRecs(t, "round-changes.jsonl")), req)
	})
}
