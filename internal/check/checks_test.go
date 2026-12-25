package check_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/catalog"
	"github.com/0xmhha/wbft-inspector/internal/check"
	_ "github.com/0xmhha/wbft-inspector/internal/check/all"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// The fixtures are event streams of one node written by the wbft
// simulator: round-changes.jsonl is a node restarted in the middle of a
// height (write-ahead-log replay, re-armed timers), with round-timer
// expiries, retries (one for a past round), the F+1 rule and PRE-PREPARE
// acceptance; engine-stop.jsonl is a node whose engine is stopped.
// The tests change single records and expect the checker of the rule the
// change breaks to fail, while the unchanged streams must not fail.

type rec = map[string]any

func loadRecs(t *testing.T, name string) []rec {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "events", name))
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

func seqOf(r rec) string { return string(r["seq"].(json.Number)) }

func index(t *testing.T, recs []rec, seq string) int {
	t.Helper()
	for i, r := range recs {
		if seqOf(r) == seq {
			return i
		}
	}
	t.Fatalf("no record with seq %s", seq)
	return -1
}

func remove(t *testing.T, recs []rec, seqs ...string) []rec {
	for _, s := range seqs {
		i := index(t, recs, s)
		recs = append(recs[:i:i], recs[i+1:]...)
	}
	return recs
}

func set(t *testing.T, recs []rec, seq, field string, v any) []rec {
	recs[index(t, recs, seq)][field] = v
	return recs
}

// insertAfter inserts a copy of the record seq with the given changes
// after the record after.
func insertAfter(t *testing.T, recs []rec, after, like string, change rec) []rec {
	n := rec{}
	for k, v := range recs[index(t, recs, like)] {
		n[k] = v
	}
	for k, v := range change {
		if v == nil {
			delete(n, k)
		} else {
			n[k] = v
		}
	}
	i := index(t, recs, after) + 1
	recs = append(recs[:i:i], append([]rec{n}, recs[i:]...)...)
	return recs
}

// decide writes the records with consecutive seq numbers and runs every
// checker on them.
func decide(t *testing.T, recs []rec) map[string]verdict.Result {
	t.Helper()
	out := outcome(t, recs)
	res := map[string]verdict.Result{}
	for id, insts := range out.Instances {
		res[id] = verdict.Aggregate(insts)
	}
	return res
}

// outcome is decide without the aggregation.
func outcome(t *testing.T, recs []rec) *check.Outcome {
	t.Helper()
	return outcomeOfFiles(t, recs)
}

// outcomeOfFiles is outcome for the event files of several nodes, each
// numbered on its own.
func outcomeOfFiles(t *testing.T, files ...[]rec) *check.Outcome {
	t.Helper()
	return outcomeOnClock(t, "shared-host", files...)
}

// outcomeOnClock is outcomeOfFiles with a clock model.
func outcomeOnClock(t *testing.T, model string, files ...[]rec) *check.Outcome {
	t.Helper()
	var paths []string
	dir := t.TempDir()
	for n, recs := range files {
		var buf bytes.Buffer
		for i, r := range recs {
			r["seq"] = json.Number(strings.TrimSpace(jsonInt(i)))
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			buf.Write(append(b, '\n'))
		}
		p := filepath.Join(dir, "events"+jsonInt(n)+".jsonl")
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	set, err := events.Load(paths)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Errors) > 0 {
		t.Fatalf("stream errors: %v", set.Errors)
	}
	cb, err := os.ReadFile(filepath.Join("..", "..", "testdata", "chain-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := params.ParseGenesis(cb)
	if err != nil {
		t.Fatal(err)
	}
	in := &check.Inputs{Events: set, Config: cfg, Given: map[check.Kind]bool{check.Events: true, check.ChainConfig: true},
		Clock: check.Clock{Model: model, SchedMs: 100, Margin: 100}}
	sel := map[string]bool{}
	for _, r := range catalog.Rows() {
		sel[r.Requirement] = true
	}
	out := check.Run(context.Background(), in, sel)
	if len(out.Errors) > 0 {
		t.Fatalf("checker errors: %v", out.Errors)
	}
	return out
}

func jsonInt(i int) string { b, _ := json.Marshal(i); return string(b) }

func noFail(t *testing.T, res map[string]verdict.Result) {
	t.Helper()
	for id, r := range res {
		if r.Verdict == verdict.Fail {
			t.Errorf("%s: FAIL: %s", id, r.Violations[0].Message)
		}
	}
}

func wantVerdict(t *testing.T, res map[string]verdict.Result, v verdict.Verdict, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if got := res[id].Verdict; got != v {
			msg := ""
			if len(res[id].Violations) > 0 {
				msg = res[id].Violations[0].Message
			}
			t.Errorf("%s: verdict %s, want %s %s", id, got, v, msg)
		}
	}
}

func TestFixturesHaveNoFailures(t *testing.T) {
	res := decide(t, loadRecs(t, "round-changes.jsonl"))
	noFail(t, res)
	wantVerdict(t, res, verdict.Pass,
		"WBFT-SM-011", "WBFT-SM-013", "WBFT-SM-014", "WBFT-SM-020", "WBFT-SM-039", "WBFT-SM-043",
		"WBFT-SM-046", "WBFT-SM-050", "WBFT-SM-057", "WBFT-SM-077", "WBFT-SM-089",
		"WBFT-TIMER-002", "WBFT-TIMER-003", "WBFT-TIMER-005", "WBFT-TIMER-010", "WBFT-TIMER-012",
		"WBFT-TIMER-015", "WBFT-TIMER-016", "WBFT-TIMER-020", "WBFT-TIMER-021", "WBFT-TIMER-022", "WBFT-TIMER-023",
		"WBFT-TIMER-041")
	// This legacy event-only fixture does not measure callback queue insertion.
	// Explicit cancellations still pass; deadline passage and later FIREs
	// leave the remaining instances undecidable rather than inventing a pass.
	wantVerdict(t, res, verdict.CannotDecide, "WBFT-SM-030", "WBFT-TIMER-013")
	for _, id := range []string{"WBFT-SM-030", "WBFT-TIMER-013"} {
		if res[id].Pass == 0 || res[id].CannotDecide == 0 {
			t.Fatal("legacy explicit cancellation or unknown coverage lost", id, res[id])
		}
	}
	res = decide(t, loadRecs(t, "engine-stop.jsonl"))
	noFail(t, res)
	wantVerdict(t, res, verdict.Pass, "WBFT-TIMER-018")
}

func TestEventMutationVerdicts(t *testing.T) {
	cases := []struct {
		name   string
		file   string
		mutate func(*testing.T, []rec) []rec
		expect []string
		want   verdict.Verdict
	}{
		{"round timer not armed on entering a view", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "15") },
			[]string{"WBFT-SM-030", "WBFT-TIMER-010"}, verdict.Fail},
		{"round timer with a wrong duration", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return set(t, r, "15", "duration_ms", json.Number("7000")) },
			[]string{"WBFT-TIMER-005", "WBFT-TIMER-002", "WBFT-TIMER-010"}, verdict.Fail},
		{"retry timer not cancelled when the round timer is armed", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "37") },
			[]string{"WBFT-SM-030", "WBFT-TIMER-013"}, verdict.CannotDecide},
		{"no ROUND-CHANGE after a round-timer expiry", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "17") },
			[]string{"WBFT-TIMER-015"}, verdict.Fail},
		{"a FUTURE message relayed", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec {
				return insertAfter(t, r, "47", "41", rec{"step": json.Number("24"), "code": json.Number("19"), "dedup_key": r[index(t, r, "48")]["dedup_key"]})
			},
			[]string{"WBFT-SM-013"}, verdict.Fail},
		{"a FUTURE message with outcome ACCEPT", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return set(t, r, "48", "outcome", "ACCEPT") },
			[]string{"WBFT-SM-020"}, verdict.Fail},
		{"a relay with other bytes", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec {
				return set(t, r, "41", "dedup_key", "0x0000000000000000000000000000000000000000000000000000000000000001")
			},
			[]string{"WBFT-SM-011"}, verdict.Fail},
		{"an own message never processed by the node", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "43") },
			[]string{"WBFT-SM-014"}, verdict.Fail},
		{"build for round 2 waits", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return set(t, r, "14", "wait_ms", json.Number("500")) },
			[]string{"WBFT-TIMER-041"}, verdict.Fail},
		{"retry expiry without a ROUND-CHANGE", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "8") },
			[]string{"WBFT-SM-077", "WBFT-TIMER-021"}, verdict.Fail},
		{"retry expiry for a past round sends a ROUND-CHANGE", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec {
				return insertAfter(t, r, "20", "8", rec{"step": json.Number("13")})
			},
			[]string{"WBFT-SM-077", "WBFT-TIMER-022"}, verdict.Fail},
		{"retry timer with a doubled duration", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return set(t, r, "16", "duration_ms", json.Number("4000")) },
			[]string{"WBFT-TIMER-020", "WBFT-TIMER-003"}, verdict.Fail},
		{"retry timer cancelled on its own", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return set(t, r, "37", "step", json.Number("999")) },
			[]string{"WBFT-TIMER-023"}, verdict.Fail},
		{"F+1 rule without start_new_round", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "34") },
			[]string{"WBFT-SM-057"}, verdict.Fail},
		{"ROUND-CHANGE without a cause", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return set(t, r, "33", "what", "ROUND_CHANGE") },
			[]string{"WBFT-SM-089"}, verdict.Fail},
		{"PRE-PREPARE accepted without entering Preprepared", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "58") },
			[]string{"WBFT-SM-039"}, verdict.Fail},
		{"expiry of a superseded round timer changes the view", "round-changes.jsonl",
			func(t *testing.T, r []rec) []rec {
				// Inserted in reverse order: the expiry comes first.
				r = insertAfter(t, r, "60", "13", rec{"step": json.Number("900"), "t_mono_ns": json.Number("16117000000")})
				return insertAfter(t, r, "60", "12", rec{"step": json.Number("900"), "gen": json.Number("11"), "t_mono_ns": json.Number("16117000000")})
			},
			[]string{"WBFT-TIMER-014"}, verdict.Fail},
		{"engine stopped with a timer armed", "engine-stop.jsonl",
			func(t *testing.T, r []rec) []rec { return remove(t, r, "114") },
			[]string{"WBFT-TIMER-018"}, verdict.Fail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := decide(t, c.mutate(t, loadRecs(t, c.file)))
			// Removing only an event cannot distinguish a missing cancellation
			// from an expiry queued during processing. A measured active-timer
			// mutation remains a FAIL in TestMeasuredLiveTimerWithoutCancellationFails.
			wantVerdict(t, res, c.want, c.expect...)
		})
	}
}

// TestExpiryOnStoppedHost: a machine that stands still for 3 s holds up the
// timers of all its nodes. A round timer that expires late is a failure
// unless no node recorded anything from the deadline (10.405 s) until the
// tolerance (0.2 s) before the expiry (13.405 s).
func TestExpiryOnStoppedHost(t *testing.T) {
	start := time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC)
	stamp := func(r rec, ms int64) {
		r["t_mono_ns"] = json.Number(strconv.FormatInt(ms*1_000_000, 10))
		r["t_wall"] = start.Add(time.Duration(ms) * time.Millisecond).Format(time.RFC3339Nano)
	}
	// late is the fixture with everything from the expiry in record 12 on
	// 3 s later.
	late := func(t *testing.T) []rec {
		recs := loadRecs(t, "round-changes.jsonl")
		for _, r := range recs[index(t, recs, "12"):] {
			ns, _ := r["t_mono_ns"].(json.Number).Int64()
			stamp(r, ns/1_000_000+3000)
			if n, ok := r["deadline_mono_ns"].(json.Number); ok {
				ns, _ := n.Int64()
				r["deadline_mono_ns"] = json.Number(strconv.FormatInt(ns+3_000_000_000, 10))
			}
		}
		return recs
	}
	// other returns the records of another node at the given times.
	other := func(node string, ms ...int64) (recs []rec) {
		for i, at := range ms {
			r := rec{"v": json.Number("1"), "node": node, "run": "other", "kind": "HEALTH", "what": "head_mismatch"}
			if i == 0 {
				r["kind"] = "NODE_START"
			}
			stamp(r, at)
			recs = append(recs, r)
		}
		return recs
	}
	const b = "0x00000000000000000000000000000000000000bb"
	own := loadRecs(t, "round-changes.jsonl")[0]["node"].(string)
	for _, tt := range []struct {
		name  string
		model string
		files [][]rec
		want  string
	}{
		{"both nodes silent", "shared-host", [][]rec{late(t), other(b, 6000, 10000, 13500)}, "CANNOT_DECIDE OBSERVER_SCOPE"},
		{"the other records before the deadline", "shared-host", [][]rec{late(t), other(b, 6000, 10404, 13500)}, "CANNOT_DECIDE OBSERVER_SCOPE"},
		{"the other records at the deadline", "shared-host", [][]rec{late(t), other(b, 6000, 10405, 13500)}, "FAIL"},
		{"the other records within the tolerance", "shared-host", [][]rec{late(t), other(b, 6000, 13206, 13500)}, "CANNOT_DECIDE OBSERVER_SCOPE"},
		{"the other records just before it", "shared-host", [][]rec{late(t), other(b, 6000, 13205, 13500)}, "FAIL"},
		{"no other node", "shared-host", [][]rec{late(t)}, "FAIL"},
		{"the other stopped before", "shared-host", [][]rec{late(t), other(b, 6000, 10000)}, "FAIL"},
		{"the other started after", "shared-host", [][]rec{late(t), other(b, 13300, 13500)}, "FAIL"},
		{"another run of the same node", "shared-host", [][]rec{late(t), other(own, 6000, 10000, 13500)}, "FAIL"},
		{"clocks of several hosts", "ntp", [][]rec{late(t), other(b, 6000, 10000, 13500)}, "FAIL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out := outcomeOnClock(t, tt.model, tt.files...)
			for _, req := range []string{"WBFT-TIMER-002", "WBFT-TIMER-005"} {
				var got []string
				for _, i := range out.Instances[req] {
					if strings.Contains(i.Message, "expired 7000 ms") {
						got = append(got, strings.TrimSpace(string(i.Verdict)+" "+string(i.Reason)))
					}
				}
				if !slices.Equal(got, []string{tt.want}) {
					t.Errorf("%s: %v, want %s", req, got, tt.want)
				}
				window := "from 2023-11-14T22:13:30.405Z to 2023-11-14T22:13:33.205Z"
				if named := strings.Contains(fmt.Sprint(out.Instances[req]), window); named != (tt.want != "FAIL") {
					t.Errorf("%s: the message names the time without records: %v", req, named)
				}
			}
		})
	}
	// The wall clock is set forward by 3 s at 12 s, while the timer is late:
	// the other node's record at 11 s keeps the time of the clock before.
	forward := func(recs []rec, from int64) []rec {
		for _, r := range recs {
			if ns, _ := r["t_mono_ns"].(json.Number).Int64(); ns >= from*1_000_000 {
				r["t_wall"] = start.Add(time.Duration(ns) + 3*time.Second).Format(time.RFC3339Nano)
			}
		}
		return recs
	}
	for _, i := range outcomeOfFiles(t, forward(late(t), 12000), forward(other(b, 6000, 10000, 11000, 13500), 12000)).Instances["WBFT-TIMER-005"] {
		if strings.Contains(i.Message, "expired 7000 ms") && i.Verdict != verdict.Fail {
			t.Errorf("the other node recorded something before the clock was set: %s", i.Verdict)
		}
	}
	// The node recorded something itself.
	recs := late(t)
	recs = insertAfter(t, recs, "11", "2", rec{"t_mono_ns": json.Number("12000000000"), "t_wall": "2023-11-14T22:13:32Z"})
	for _, i := range outcomeOfFiles(t, recs, other(b, 6000, 10000, 13500)).Instances["WBFT-TIMER-005"] {
		if strings.Contains(i.Message, "expired 7000 ms") && i.Verdict != verdict.Fail {
			t.Errorf("the node recorded something itself: %s", i.Verdict)
		}
	}
}

func TestDecisionAndCommitRules(t *testing.T) {
	recs := loadRecs(t, "round-changes.jsonl")
	// Find the first decision of the stream.
	var quorumSeq, committedSeq string
	for i, r := range recs {
		if r["kind"] == "STATE" && r["to"] == "Committed" {
			committedSeq = seqOf(r)
			quorumSeq = seqOf(recs[i-1])
			break
		}
	}
	if committedSeq == "" || recs[index(t, recs, quorumSeq)]["what"] != "COMMIT" {
		t.Fatal("fixture has no COMMIT quorum followed by Committed")
	}
	t.Run("decide without Committed", func(t *testing.T) {
		wantVerdict(t, decide(t, remove(t, loadRecs(t, "round-changes.jsonl"), committedSeq)), verdict.Fail, "WBFT-SM-046")
	})
	t.Run("round timer cancelled at the decision", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		// The live round timer at the decision is the last round-timer arm
		// before it.
		var gen any
		for _, x := range r[:index(t, r, committedSeq)] {
			if x["kind"] == "TIMER_ARM" && x["timer"] == "round" {
				gen = x["gen"]
			}
		}
		like := ""
		for _, x := range r {
			if x["kind"] == "TIMER_CANCEL" && x["timer"] == "round" {
				like = seqOf(x)
				break
			}
		}
		st := r[index(t, r, committedSeq)]
		r = insertAfter(t, r, committedSeq, like, rec{"gen": gen, "step": st["step"], "t_mono_ns": st["t_mono_ns"]})
		wantVerdict(t, decide(t, r), verdict.Fail, "WBFT-SM-050", "WBFT-TIMER-016")
	})
	t.Run("PREPARE quorum below Q", func(t *testing.T) {
		r := loadRecs(t, "round-changes.jsonl")
		for _, x := range r {
			if x["kind"] == "QUORUM" && x["what"] == "PREPARE" {
				x["count"] = json.Number("2")
				break
			}
		}
		wantVerdict(t, decide(t, r), verdict.Fail, "WBFT-SM-043")
	})
}

func TestWithoutChainConfigDurationsAreUndecided(t *testing.T) {
	set, err := events.Load([]string{filepath.Join("..", "..", "testdata", "events", "round-changes.jsonl")})
	if err != nil {
		t.Fatal(err)
	}
	in := &check.Inputs{Events: set, Given: map[check.Kind]bool{check.Events: true}, Clock: check.Clock{SchedMs: 100, Margin: 100}}
	out := check.Run(context.Background(), in, map[string]bool{"WBFT-TIMER-005": true, "WBFT-TIMER-020": true})
	for _, id := range []string{"WBFT-TIMER-005", "WBFT-TIMER-003"} {
		r := verdict.Aggregate(out.Instances[id])
		if r.Verdict != verdict.CannotDecide || r.Reason != verdict.MissingData {
			t.Errorf("%s: %s %s, want CANNOT_DECIDE MISSING_DATA", id, r.Verdict, r.Reason)
		}
	}
}

// A failure on a node that declares optional behaviours is not a verdict
// the public build can give.
func TestOptionalBehavioursMakeFailuresUndecided(t *testing.T) {
	r := remove(t, loadRecs(t, "round-changes.jsonl"), "15")
	r[0]["improvements"] = []any{map[string]any{"id": "X", "source": "node"}}
	res := decide(t, r)
	for _, id := range []string{"WBFT-SM-030", "WBFT-TIMER-010"} {
		if res[id].Verdict == verdict.Fail || res[id].Reasons[verdict.NotInBuild] == 0 {
			t.Errorf("%s: %s, reasons %v; want the failure turned into NOT_IN_BUILD", id, res[id].Verdict, res[id].Reasons)
		}
	}
}

// A failure that an unknown declaration makes undecided is recorded as an
// observation per node and requirement, with the unknown names and the
// number of failed instances; a known behaviour adds no such observation.
func TestUnknownBehaviourFailuresAreObserved(t *testing.T) {
	undecided := func(out *check.Outcome) map[string]check.Observation {
		m := map[string]check.Observation{}
		for _, o := range out.Observations {
			if o.Kind == check.UndecidedFailure {
				m[o.Requirements[0]] = o
			}
		}
		return m
	}
	// Two round entries without their timer: two failed instances.
	r := remove(t, loadRecs(t, "round-changes.jsonl"), "15", "38")
	r[0]["improvements"] = []any{rec{"name": "one_round0_proposal", "source": "profile"}, rec{"name": "future_option", "source": "node"}, rec{"source": "node"}}
	out := outcome(t, r)
	obs := undecided(out)
	o, ok := obs["WBFT-SM-030"]
	switch {
	case !ok:
		t.Fatalf("no observation for WBFT-SM-030: %+v", out.Observations)
	case o.Count != 2 || len(o.Labels) != 1 || o.Labels[0] != "future_option" || o.Node == "" || o.Checker != "sm.round_timer_on_entry":
		t.Errorf("observation %+v", o)
	case !strings.Contains(o.Note, "a declaration without a name") || o.Instance.Verdict != verdict.Fail:
		t.Errorf("note %q, instance %s", o.Note, o.Instance.Verdict)
	}
	for _, x := range out.Instances["WBFT-SM-030"] {
		if x.Verdict == verdict.Fail {
			t.Errorf("instance %s stayed FAIL", x.Key)
		}
	}
	// The observations follow the order of the requirements.
	var prev string
	for _, o := range out.Observations {
		if o.Kind == check.UndecidedFailure {
			if o.Requirements[0] < prev {
				t.Errorf("observation of %s after %s", o.Requirements[0], prev)
			}
			prev = o.Requirements[0]
		}
	}
	r = remove(t, loadRecs(t, "round-changes.jsonl"), "15", "38")
	r[0]["improvements"] = []any{rec{"name": "one_round0_proposal", "source": "profile"}, rec{"name": "commit_watchdog", "source": "node"}}
	if obs := undecided(outcome(t, r)); len(obs) != 0 {
		t.Errorf("known behaviours: %+v", obs)
	}
}

// Nodes declaring public defaults keep unrelated failures. An unrecognized
// declaration makes those failures undecided.
func TestPublicBehavioursKeepFailures(t *testing.T) {
	public := []any{map[string]any{"name": "one_round0_proposal", "source": "profile"},
		map[string]any{"name": "bad_block_release_mark", "source": "profile"}}
	for _, profile := range [][]string{nil, {"parent_epoch_lookup"}, {"integer_quorum", "checked_proposer_policy"}, {"parent_epoch_lookup", "integer_quorum", "checked_proposer_policy"}} {
		declarations := append([]any(nil), public...)
		for _, name := range profile {
			declarations = append(declarations, map[string]any{"name": name, "source": "profile"})
		}
		r := remove(t, loadRecs(t, "round-changes.jsonl"), "15")
		r[0]["improvements"] = declarations
		res := decide(t, r)
		for _, id := range []string{"WBFT-SM-030", "WBFT-TIMER-010"} {
			if res[id].Verdict != verdict.Fail {
				t.Errorf("profile=%v, %s: %s, reasons %v; want FAIL", profile, id, res[id].Verdict, res[id].Reasons)
			}
		}
		r = remove(t, loadRecs(t, "round-changes.jsonl"), "15")
		r[0]["improvements"] = append(append([]any(nil), declarations...), map[string]any{"name": "other", "source": "node"})
		res = decide(t, r)
		for _, id := range []string{"WBFT-SM-030", "WBFT-TIMER-010"} {
			if res[id].Verdict == verdict.Fail || res[id].Reasons[verdict.NotInBuild] == 0 {
				t.Errorf("profile=%v, %s with another behaviour: %s, reasons %v; want NOT_IN_BUILD", profile, id, res[id].Verdict, res[id].Reasons)
			}
		}
	}
}

// The decided-import mitigations keep the failures of a node that declares
// them: commit_watchdog changes only WBFT-SM-050, WBFT-TIMER-015,
// WBFT-TIMER-016 and WBFT-TIMER-017, and bind_prior_head and
// verify_merged_prev_seals change no requirement.
func TestMitigationBehavioursKeepFailures(t *testing.T) {
	public := []any{map[string]any{"name": "one_round0_proposal", "source": "profile"},
		map[string]any{"name": "bad_block_release_mark", "source": "profile"}}
	for _, enabled := range [][]string{{"bind_prior_head"}, {"verify_merged_prev_seals"}, {"commit_watchdog"},
		{"commit_watchdog", "bind_prior_head", "verify_merged_prev_seals"}} {
		declarations := append([]any(nil), public...)
		for _, name := range enabled {
			declarations = append(declarations, map[string]any{"name": name, "source": "node"})
		}
		// A round timer cancelled at the decision and replaced (WBFT-SM-050,
		// WBFT-TIMER-016) and a round entered without its timer
		// (WBFT-SM-030, WBFT-TIMER-010).
		r := remove(t, decidedTimerReplacement(t), "15")
		r[0]["improvements"] = declarations
		res := decide(t, r)
		for _, id := range []string{"WBFT-SM-030", "WBFT-TIMER-010"} {
			if res[id].Verdict != verdict.Fail {
				t.Errorf("%v, %s: %s, reasons %v; want FAIL", enabled, id, res[id].Verdict, res[id].Reasons)
			}
		}
		watchdog := slices.Contains(enabled, "commit_watchdog")
		for _, id := range []string{"WBFT-SM-050", "WBFT-TIMER-016"} {
			switch {
			case watchdog && (res[id].Verdict != verdict.CannotDecide || res[id].Reasons[verdict.NotInBuild] == 0):
				t.Errorf("%v, %s: %s, reasons %v; want NOT_IN_BUILD", enabled, id, res[id].Verdict, res[id].Reasons)
			case !watchdog && res[id].Verdict != verdict.Fail:
				t.Errorf("%v, %s: %s, reasons %v; want FAIL", enabled, id, res[id].Verdict, res[id].Reasons)
			}
		}
	}
}

// wbftNodeOptions are the optional behaviours a wbft node declares when its
// operator enables them (consensus.KnownImprovements less RestartSafety).
var wbftNodeOptions = []string{
	"commit_watchdog", "advance_on_commit_failure", "reset_height_state", "scan_ready_backlog",
	"cancel_stale_retries", "follow_higher_rounds", "bind_prepared_certificate", "drop_unbound_extra_seals",
	"resume_round_proposals", "refresh_round_certificates", "clear_current_extra_seals", "validate_round_proposals",
	"cap_initial_round_timeout", "use_future_time_allowance", "limit_future_proposal_wait", "require_initial_round_budget",
	"preserve_round_deadline", "keep_stopped_peers", "bind_fresh_proposal_author", "bind_prior_head",
	"verify_merged_prev_seals", "check_epoch_info_presence", "defer_validator_start", "drop_legacy_inbound",
	"prev_seal_by_parent_hash", "allow_32_byte_vanity", "advance_on_commit_header_failure",
	"disconnect_invalid_signers", "pause_on_resync", "limit_first_sync_stop", "require_low_s_messages",
	"require_canonical_round_changes", "ignore_local_bad_blocks",
}

// A node that enables one wbft node option keeps its failures of every
// requirement the option does not change; those it changes are undecided.
func TestNodeOptionsKeepUnrelatedFailures(t *testing.T) {
	public := []any{map[string]any{"name": "one_round0_proposal", "source": "profile"},
		map[string]any{"name": "bad_block_release_mark", "source": "profile"}}
	for _, name := range wbftNodeOptions {
		changed, known := check.PublicBehaviours[name]
		if !known {
			t.Errorf("%s is not a known behaviour", name)
		}
		// A round entered without its timer (WBFT-SM-030, WBFT-TIMER-010).
		r := remove(t, loadRecs(t, "round-changes.jsonl"), "15")
		r[0]["improvements"] = append(append([]any(nil), public...), map[string]any{"name": name, "source": "node"})
		res := decide(t, r)
		for _, id := range []string{"WBFT-SM-030", "WBFT-TIMER-010"} {
			switch {
			case slices.Contains(changed, id) && (res[id].Verdict != verdict.CannotDecide || res[id].Reasons[verdict.NotInBuild] == 0):
				t.Errorf("%s, %s: %s, reasons %v; want NOT_IN_BUILD", name, id, res[id].Verdict, res[id].Reasons)
			case !slices.Contains(changed, id) && res[id].Verdict != verdict.Fail:
				t.Errorf("%s, %s: %s, reasons %v; want FAIL", name, id, res[id].Verdict, res[id].Reasons)
			}
		}
	}
}

// A node that enables advance_on_commit_header_failure leaves the decided
// view when the decided header cannot be assembled, so the rule that it stays
// in Committed (WBFT-SM-050) is undecided on it. The round timer rule of the
// decided view (WBFT-TIMER-016) is not changed and stays a failure.
func TestHeaderFailureOptionLeavesDecidedViewUndecided(t *testing.T) {
	public := []any{map[string]any{"name": "one_round0_proposal", "source": "profile"},
		map[string]any{"name": "bad_block_release_mark", "source": "profile"}}
	r := decidedTimerReplacement(t)
	r[0]["improvements"] = append(append([]any(nil), public...), map[string]any{"name": "advance_on_commit_header_failure", "source": "node"})
	res := decide(t, r)
	if res["WBFT-SM-050"].Verdict != verdict.CannotDecide || res["WBFT-SM-050"].Reasons[verdict.NotInBuild] == 0 {
		t.Errorf("WBFT-SM-050: %s, reasons %v; want NOT_IN_BUILD", res["WBFT-SM-050"].Verdict, res["WBFT-SM-050"].Reasons)
	}
	wantVerdict(t, res, verdict.Fail, "WBFT-TIMER-016")
}

func TestRegistryMatchesCatalog(t *testing.T) {
	for _, c := range check.All() {
		for _, id := range c.Requirements() {
			row, ok := catalog.RowOf(id)
			if !ok {
				t.Errorf("checker %s decides %s, which has no catalog row", c.Name(), id)
				continue
			}
			if row.Checker != c.Name() {
				t.Errorf("%s: catalog names checker %s, registered %s", id, row.Checker, c.Name())
			}
		}
	}
}

// A node's declarations count only for the run that made them: a node that
// declared a behaviour in one run and only the public defaults in a later
// run keeps the failures of the later run. A failure of a run whose
// declarations the input does not hold (no NODE_START) stays undecided.
func TestOptionalBehavioursScopedToRun(t *testing.T) {
	public := []any{map[string]any{"name": "one_round0_proposal", "source": "profile"},
		map[string]any{"name": "bad_block_release_mark", "source": "profile"}}
	for _, other := range []string{"cap_initial_round_timeout", "unknown_option"} {
		first := loadRecs(t, "round-changes.jsonl")
		for _, r := range first {
			r["run"] = "first"
		}
		first[0]["improvements"] = append(append([]any(nil), public...), map[string]any{"name": other, "source": "node"})
		second := remove(t, loadRecs(t, "round-changes.jsonl"), "15")
		for _, r := range second {
			r["run"] = "second"
		}
		second[0]["improvements"] = append([]any(nil), public...)
		out := outcomeOfFiles(t, first, second)
		for _, id := range []string{"WBFT-SM-030", "WBFT-TIMER-010"} {
			if res := verdict.Aggregate(out.Instances[id]); res.Verdict != verdict.Fail {
				t.Errorf("%s in the first run, %s: %s, reasons %v; want FAIL", other, id, res.Verdict, res.Reasons)
			}
		}
		// Without the later run's NODE_START its declarations are not known.
		second = second[1:]
		out = outcomeOfFiles(t, first, second)
		for _, id := range []string{"WBFT-TIMER-010"} {
			if res := verdict.Aggregate(out.Instances[id]); res.Verdict == verdict.Fail || res.Reasons[verdict.NotInBuild] == 0 {
				t.Errorf("%s in the first run, %s without the later NODE_START: %s, reasons %v; want NOT_IN_BUILD", other, id, res.Verdict, res.Reasons)
			}
		}
	}
}
