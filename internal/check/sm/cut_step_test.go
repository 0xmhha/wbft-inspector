package sm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
)

// TestCutStep decides steps at the end of a run. A process that is killed
// between two records of a step leaves the first part of the step only. The
// records of the PREPARE quorum are those of a validator that was killed after
// it entered Prepared and before it recorded its COMMIT.
func TestCutStep(t *testing.T) {
	const (
		first  = `"kind":"ROUND_ENTER","view":{"seq":"6","round":"0"},"step":60,"branch":"CATCH_UP","cause":"new_head","requested_round":"0","engine_run":1`
		own    = `"kind":"SEND","view":{"seq":"6","round":"0"},"step":68,"code":19,"cause":"broadcast","dedup_key":"0xab","engine_run":1`
		quorum = `"kind":"QUORUM","view":{"seq":"6","round":"0"},"step":70,"count":3,"engine_run":1,"quorum":3,"what":"PREPARE"`
		state  = `"kind":"STATE","view":{"seq":"6","round":"0"},"step":70,"engine_run":1,"from":"Preprepared","to":"Prepared"`
		commit = `"kind":"SEND","view":{"seq":"6","round":"0"},"step":70,"code":20,"cause":"broadcast","dedup_key":"0xcd","engine_run":1`
		// of a goroutine that belongs to no step
		other = `"kind":"NEW_HEAD","number":"6","hash":"0xef"`
		next  = `"kind":"MSG_OUTCOME","view":{"seq":"6","round":"0"},"step":71,"check":"PROCESS","code":19,"outcome":"ACCEPT","engine_run":1`
		stop  = `"kind":"ENGINE_STOP","engine_run":1`
		again = `RESTART`

		decided = `"kind":"QUORUM","view":{"seq":"6","round":"0"},"step":70,"count":3,"engine_run":1,"quorum":3,"what":"COMMIT"`
		fPlus1  = `"kind":"QUORUM","view":{"seq":"6","round":"0"},"step":70,"count":2,"engine_run":1,"quorum":2,"what":"F_PLUS_ONE"`
		enter   = `"kind":"ROUND_ENTER","view":{"seq":"6","round":"1"},"step":70,"branch":"ROUND_CHANGE","cause":"f_plus_one","requested_round":"1","engine_run":1`
		arm     = `"kind":"TIMER_ARM","view":{"seq":"6","round":"0"},"step":70,"timer":"round","gen":3,"duration_ms":"2000","engine_run":1`
		accept  = `"kind":"PREPREPARE_ACCEPT","view":{"seq":"6","round":"0"},"step":70,"engine_run":1`
	)
	prepared, commits := preparedTransition{check.Base{ID: "prepared"}}, decideOnCommitQuorum{check.Base{ID: "decide"}}
	for _, c := range []struct {
		name    string
		checker interface {
			Run(context.Context, *check.Inputs, check.Emitter) error
		}
		records []string
		want    string
	}{
		{"complete", prepared, []string{own, quorum, state, commit}, "PASS  Prepared, then COMMIT"},
		{"no COMMIT, the next step follows", prepared, []string{own, quorum, state, next}, "FAIL  no COMMIT sent"},
		{"no COMMIT, the engine stops", prepared, []string{own, quorum, state, stop}, "FAIL  no COMMIT sent"},
		{"killed before the COMMIT", prepared, []string{own, quorum, state}, "CANNOT_DECIDE MISSING_DATA no COMMIT sent, but the records of the run end in this step"},
		{"the same, a record of no step follows", prepared, []string{own, quorum, state, other}, "CANNOT_DECIDE MISSING_DATA no COMMIT sent, but the records of the run end in this step"},
		{"the same, the process starts again", prepared, []string{own, quorum, state, again, next}, "CANNOT_DECIDE MISSING_DATA no COMMIT sent, but the records of the run end in this step"},
		{"killed before Prepared", prepared, []string{own, quorum}, "CANNOT_DECIDE MISSING_DATA PREPARE quorum without entering Prepared, but the records of the run end in this step"},
		{"not Prepared, the next step follows", prepared, []string{own, quorum, next}, "FAIL  PREPARE quorum without entering Prepared"},
		{"a quorum that is none", prepared, []string{own, strings.Replace(quorum, `"count":3`, `"count":2`, 1)}, "FAIL  PREPARE quorum reported with 2 of 3"},
		{"killed before Committed", commits, []string{own, decided}, "CANNOT_DECIDE MISSING_DATA COMMIT quorum without deciding (no Committed state), but the records of the run end in this step"},
		{"not Committed, the next step follows", commits, []string{own, decided, next}, "FAIL  COMMIT quorum without deciding (no Committed state)"},
		{"killed before the round starts", fPlusOne{}, []string{own, fPlus1}, "CANNOT_DECIDE MISSING_DATA F+1 rule fired without start_new_round, but the records of the run end in this step"},
		{"killed before the ROUND-CHANGE", fPlusOne{}, []string{own, fPlus1, enter}, "CANNOT_DECIDE MISSING_DATA no ROUND-CHANGE sent, but the records of the run end in this step"},
		{"no ROUND-CHANGE, the next step follows", fPlusOne{}, []string{own, fPlus1, enter, next}, "FAIL  no ROUND-CHANGE sent"},
		{"killed before Preprepared", acceptOrder{}, []string{own, arm, accept}, "CANNOT_DECIDE MISSING_DATA PRE-PREPARE accepted without entering Preprepared, but the records of the run end in this step"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got sink
			if err := c.checker.Run(context.Background(), &check.Inputs{Events: loadRecords(t, append([]string{first}, c.records...))}, &got); err != nil {
				t.Fatal(err)
			}
			if len(got) == 0 {
				t.Fatal("no instance")
			}
			if s := string(got[0].Verdict) + " " + string(got[0].Reason) + " " + got[0].Message; s != c.want {
				t.Errorf("got  %s\nwant %s", s, c.want)
			}
		})
	}
}

// loadRecords loads the records of one node; RESTART begins another process.
func loadRecords(t *testing.T, records []string) *events.Set {
	t.Helper()
	var lines []string
	run := 1
	for i, r := range records {
		if r == "RESTART" {
			run++
			continue
		}
		lines = append(lines, fmt.Sprintf(`{"v":1,"node":"0x%040d","run":"run-%d","seq":%d,"t_wall":"2026-01-01T00:00:00.%03dZ","t_mono_ns":%d,%s}`, 1, run, i, i, i*1000, r))
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := events.Load([]string{path})
	if err != nil || len(set.Errors) > 0 {
		t.Fatal(err, set.Errors)
	}
	return set
}
