package check_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// watchdogTrace is a node that decided a block at sequence 4 and whose round
// timer then expires in view (4, 3) while the import of the decided block is
// still pending. The node declares the given node options on top of its
// restart-safety defaults. With late false the timer is armed again for the
// same view and no start_new_round(4) follows (WBFT-TIMER-015); with late
// true the expiry enters view (4, 4) on the catch-up branch, where the
// requirement is (5, 0) (WBFT-TIMER-017).
func watchdogTrace(t *testing.T, late bool, options ...string) []rec {
	t.Helper()
	r := loadRecs(t, "round-changes.jsonl")
	enter := rec{}
	for k, v := range r[index(t, r, "95")] { // a catch-up round entry
		enter[k] = v
	}
	r = r[:index(t, r, "84")+1] // up to the decision (STATE Committed)
	declarations := []any{rec{"name": "one_round0_proposal", "source": "profile"}, rec{"name": "bad_block_release_mark", "source": "profile"}}
	for _, name := range options {
		declarations = append(declarations, rec{"name": name, "source": "node"})
	}
	r[0]["improvements"] = declarations
	expiry := rec{}
	for k, v := range r[index(t, r, "12")] { // a round-timer expiry
		expiry[k] = v
	}
	expiry["view"] = map[string]any{"seq": "4", "round": "3"}
	expiry["gen"] = json.Number("12")
	expiry["step"] = json.Number("40")
	expiry["t_mono_ns"] = json.Number("32117000000")
	expiry["t_wall"] = "2023-11-14T22:13:52.117Z"
	if late {
		enter["view"] = map[string]any{"seq": "4", "round": "4"}
		enter["requested_round"] = "4"
		enter["step"] = json.Number("40")
		enter["t_mono_ns"] = json.Number("32117000000")
		enter["t_wall"] = "2023-11-14T22:13:52.117Z"
		return append(r, expiry, enter)
	}
	rearm := rec{}
	for k, v := range r[index(t, r, "56")] { // a round-timer arm
		rearm[k] = v
	}
	rearm["gen"] = json.Number("13")
	rearm["step"] = json.Number("40")
	rearm["t_mono_ns"] = json.Number("32117000000")
	rearm["deadline_mono_ns"] = json.Number("48117000000")
	rearm["t_wall"] = "2023-11-14T22:13:52.117Z"
	// The step is over: a record of the next one follows.
	next := rec{"kind": "MSG_OUTCOME", "check": "PREFILTER_BASIC", "outcome": "IGNORE", "step": json.Number("41"), "seq": json.Number("1000")}
	for _, k := range []string{"v", "node", "run", "t_wall", "t_mono_ns", "engine_run"} {
		next[k] = rearm[k]
	}
	return append(r, expiry, rearm, next)
}

// watchdogRequirement is the requirement each trace of watchdogTrace fails.
func watchdogRequirement(late bool) string {
	if late {
		return "WBFT-TIMER-017"
	}
	return "WBFT-TIMER-015"
}

// Without the option the expiry must start round 4 (WBFT-TIMER-015) and,
// after the head advanced, enter (5, 0) (WBFT-TIMER-017); both fail whatever
// else the node declares.
func TestRoundTimerExpiryFailsWithoutWatchdog(t *testing.T) {
	for _, late := range []bool{false, true} {
		id := watchdogRequirement(late)
		for _, options := range [][]string{nil, {"bind_prior_head", "verify_merged_prev_seals"}, {"advance_on_commit_failure"}} {
			res := decide(t, watchdogTrace(t, late, options...))
			wantVerdict(t, res, verdict.Fail, id)
			want := "round-timer expiry in (4, 3) without start_new_round(4)"
			if late {
				want = "late expiry entered (4, 4), want (h+1, 0)"
			}
			if v := res[id].Violations; len(v) == 0 || v[0].Message != want {
				t.Errorf("%v, %s: violations %v; want message %q", options, id, v, want)
			}
		}
	}
}

// commit_watchdog renews its monitor of the decided block's import instead
// of starting the next round, so a node that declares it leaves
// WBFT-TIMER-015 and WBFT-TIMER-017 undecided; every other failure of the
// trace stays.
func TestRoundTimerExpiryWithWatchdogIsUndecided(t *testing.T) {
	for _, late := range []bool{false, true} {
		id := watchdogRequirement(late)
		without := decide(t, watchdogTrace(t, late))
		for _, options := range [][]string{{"commit_watchdog"}, {"commit_watchdog", "bind_prior_head", "verify_merged_prev_seals"}} {
			res := decide(t, watchdogTrace(t, late, options...))
			if res[id].Verdict != verdict.CannotDecide || res[id].Reasons[verdict.NotInBuild] == 0 {
				t.Errorf("%v, %s: %s, reasons %v; want NOT_IN_BUILD", options, id, res[id].Verdict, res[id].Reasons)
			}
			changed := []string{"WBFT-TIMER-015", "WBFT-TIMER-017", "WBFT-SM-050", "WBFT-TIMER-016"}
			for other, w := range without {
				if w.Verdict == verdict.Fail && !slices.Contains(changed, other) && res[other].Verdict != verdict.Fail {
					t.Errorf("%v, %s: %s, reasons %v; want FAIL as without the option", options, other, res[other].Verdict, res[other].Reasons)
				}
			}
		}
	}
}

// The undecided verdict belongs to the node that declares the option: in a
// run of two nodes with the same trace the other one keeps its failure.
func TestRoundTimerExpiryUndecidedOnlyOnDeclaringNode(t *testing.T) {
	const declaring, other = "0x24667eecdc879d40c9396d604ef787f341fff494", "0x00000000000000000000000000000000000000a1"
	for _, late := range []bool{false, true} {
		id := watchdogRequirement(late)
		plain := watchdogTrace(t, late)
		for _, r := range plain {
			r["node"] = other
		}
		out := outcomeOfFiles(t, watchdogTrace(t, late, "commit_watchdog"), plain)
		got := map[string]verdict.Verdict{}
		for _, x := range out.Instances[id] {
			got[x.Node] = x.Verdict
		}
		if got[declaring] != verdict.CannotDecide {
			t.Errorf("%s, node declaring the option: %v; want CANNOT_DECIDE", id, got)
		}
		if got[other] != verdict.Fail {
			t.Errorf("%s, node without the option: %v; want FAIL", id, got)
		}
	}
}
