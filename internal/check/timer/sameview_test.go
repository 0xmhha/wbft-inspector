package timer

import (
	"context"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestNoTouchSameView decides WBFT-TIMER-011 on the public synthetic
// scheduler fixture (frames/testdata/scheduler-source), whose steps are a
// start (arming the round and retry timers), a message that enters
// (10, 1), and two timer expiries. A copy of the scheduler trace names one
// step a NewHead step; no signed data is involved.
func TestNoTouchSameView(t *testing.T) {
	es, err := events.Load([]string{schedulerFixture + "/events.jsonl"})
	if err != nil || len(es.Errors) != 0 {
		t.Fatal(err, es.Errors)
	}
	run := func(t *testing.T, step float64, change func([]map[string]any)) []string {
		t.Helper()
		rows := schedulerRows(t)
		for _, r := range rows {
			if r["type"] == "scheduler_step" && r["step"] == step {
				r["input_kind"] = "new_head"
			}
		}
		if change != nil {
			change(rows)
		}
		var got sink
		c := noTouchSameView{check.Base{ID: "timer.no_touch_same_view"}}
		if err := c.Run(context.Background(), &check.Inputs{Events: es, Frames: []*frames.Dump{schedulerDump(t, rows)}}, &got); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, i := range got {
			out = append(out, string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
		}
		return out
	}
	one := func(t *testing.T, got []string, want string) {
		t.Helper()
		if len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("got %v, want one instance with %q", got, want)
		}
	}
	t.Run("the fixture has no NewHead step", func(t *testing.T) {
		if got := run(t, -1, nil); len(got) != 0 {
			t.Errorf("instances %v", got)
		}
	})
	t.Run("a NewHead step that only takes a timer expiry", func(t *testing.T) {
		one(t, run(t, 3, nil), "PASS  NewHead step 3 of engine run 1 that entered no view: no timer operation")
	})
	t.Run("a NewHead step that arms the timers", func(t *testing.T) {
		one(t, run(t, 1, nil), "FAIL  NewHead step 1 of engine run 1 that entered no view: arm of the round timer (output 1), arm of the retry timer (output 2), TIMER_ARM")
	})
	t.Run("a NewHead step that enters a view", func(t *testing.T) {
		if got := run(t, 2, nil); len(got) != 0 {
			t.Errorf("instances %v", got)
		}
	})
	t.Run("a scheduler trace with a wrong step count", func(t *testing.T) {
		one(t, run(t, 3, func(rows []map[string]any) {
			rows[0]["scheduler_trace"].(map[string]any)["steps"] = "5"
		}), string(verdict.CannotDecide)+" "+string(verdict.MissingData))
	})
}
