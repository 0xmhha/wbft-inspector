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
