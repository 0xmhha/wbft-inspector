package timer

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

// TestCutStep decides timer steps at the end of a run: a process that is
// killed between two records of a step leaves the first part of the step only.
func TestCutStep(t *testing.T) {
	const (
		first = `"kind":"ROUND_ENTER","view":{"seq":"6","round":"0"},"step":60,"branch":"CATCH_UP","cause":"new_head","requested_round":"0","engine_run":1`
		build = `"kind":"BUILD_REQUEST","view":{"seq":"6","round":"0"},"step":60,"round":"0","wait_ms":0`
		arm   = `"kind":"TIMER_ARM","view":{"seq":"6","round":"0"},"step":60,"timer":"round","gen":3,"duration_ms":"2000","engine_run":1`
		fire  = `"kind":"TIMER_FIRE","view":{"seq":"6","round":"0"},"step":70,"timer":"round","gen":3,"stale":false,"engine_run":1`
		enter = `"kind":"ROUND_ENTER","view":{"seq":"6","round":"1"},"step":70,"branch":"ROUND_CHANGE","cause":"round_timeout","requested_round":"1","engine_run":1`
		next  = `"kind":"MSG_OUTCOME","view":{"seq":"6","round":"0"},"step":71,"check":"PROCESS","code":19,"outcome":"ACCEPT","engine_run":1`
		cut   = ", but the records of the run end in this step"
	)
	for _, c := range []struct {
		name    string
		checker interface {
			Run(context.Context, *check.Inputs, check.Emitter) error
		}
		records []string
		want    string
	}{
		{"expiry, killed before the round starts", expiryActions{}, []string{first, build, arm, fire}, "CANNOT_DECIDE MISSING_DATA round-timer expiry in (6, 0) without start_new_round(1)" + cut},
		{"expiry, no new round, the next step follows", expiryActions{}, []string{first, build, arm, fire, next}, "FAIL  round-timer expiry in (6, 0) without start_new_round(1)"},
		{"round 0, killed before the build request", buildWait{}, []string{first}, "CANNOT_DECIDE MISSING_DATA entered (6, 0) without requesting a build" + cut},
		{"round 0, no build request, the next step follows", buildWait{}, []string{first, next}, "FAIL  entered (6, 0) without requesting a build"},
		{"round 1, killed before the build request", buildNoWait{}, []string{first, build, arm, fire, enter}, "CANNOT_DECIDE MISSING_DATA no build requested on start_new_round(1)" + cut},
		{"round 1, no build request, the next step follows", buildNoWait{}, []string{first, build, arm, fire, enter, next}, "FAIL  no build requested on start_new_round(1)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var lines []string
			for i, r := range c.records {
				lines = append(lines, fmt.Sprintf(`{"v":1,"node":"0x%040d","run":"run-1","seq":%d,"t_wall":"2026-01-01T00:00:00.%03dZ","t_mono_ns":%d,%s}`, 1, i, i, i*1000, r))
			}
			path := filepath.Join(t.TempDir(), "events.jsonl")
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			set, err := events.Load([]string{path})
			if err != nil || len(set.Errors) > 0 {
				t.Fatal(err, set.Errors)
			}
			var got sink
			if err := c.checker.Run(context.Background(), &check.Inputs{Events: set}, &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("%d instances", len(got))
			}
			if s := string(got[0].Verdict) + " " + string(got[0].Reason) + " " + got[0].Message; s != c.want {
				t.Errorf("got  %s\nwant %s", s, c.want)
			}
		})
	}
}
