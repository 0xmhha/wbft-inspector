package check_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// shiftWall moves t_wall of the record seq and of every later record by d:
// the node's wall clock was set forward (d > 0) or back just before that
// record. The monotonic times stay.
func shiftWall(t *testing.T, recs []rec, seq string, d time.Duration) []rec {
	t.Helper()
	for _, r := range recs[index(t, recs, seq):] {
		w, err := time.Parse(time.RFC3339Nano, r["t_wall"].(string))
		if err != nil {
			t.Fatal(err)
		}
		r["t_wall"] = w.Add(d).UTC().Format(time.RFC3339Nano)
	}
	return recs
}

// shiftMono moves t_mono_ns of the record seq and of every later record by
// d; the wall times stay.
func shiftMono(t *testing.T, recs []rec, seq string, d time.Duration) []rec {
	t.Helper()
	for _, r := range recs[index(t, recs, seq):] {
		m, err := r["t_mono_ns"].(json.Number).Int64()
		if err != nil {
			t.Fatal(err)
		}
		r["t_mono_ns"] = json.Number(jsonInt(int(m + int64(d))))
	}
	return recs
}

// TestMonotonicTimers decides WBFT-TIMER-001 on copies of honest simulator
// streams whose node's wall clock jumps while a timer runs. In
// round-changes.jsonl the round timer armed (re-armed after a restart) at
// seq 1 for 4 s expires live at seq 12, and the retry timer armed at seq
// 20 for 2 s expires live at seq 22. In the clock_skew stream the future
// timer armed at seq 261 for 941 ms expires live at seq 267. The copies
// change only the unsigned t_wall and t_mono_ns of the records. What the
// node computed from its wall clock after the jump (a build wait) is not
// recomputed, so only this requirement is looked at.
func TestMonotonicTimers(t *testing.T) {
	const req = "WBFT-TIMER-001"
	jumps := func(t *testing.T, shift func(*testing.T, []rec, string, time.Duration) []rec, d time.Duration) []rec {
		r := loadRecs(t, "round-changes.jsonl")
		return shift(t, shift(t, r, "12", d), "22", d)
	}
	t.Run("the timers keep their monotonic duration across a jump", func(t *testing.T) {
		res := decide(t, jumps(t, shiftWall, 5*time.Second))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 2 || res[req].Instances != 2 {
			t.Errorf("%d passed of %d, want the round timer of seq 1 and the retry timer of seq 20", res[req].Pass, res[req].Instances)
		}
	})
	t.Run("timers that follow a wall clock set back fail", func(t *testing.T) {
		// A timer on the wall clock expires 5 s later on the monotonic
		// clock when the wall clock is set back by 5 s.
		res := decide(t, jumps(t, shiftMono, 5*time.Second))
		wantVerdict(t, res, verdict.Fail, req)
		if res[req].Fail != 2 {
			t.Errorf("%d failed, want the round timer of seq 1 and the retry timer of seq 20", res[req].Fail)
		}
		if v := res[req].Violations; len(v) == 0 || !strings.Contains(v[0].Message, "the wall clock moved -5000 ms") {
			t.Errorf("violations %v do not name the jump", v)
		}
	})
	t.Run("an expiry within the clock tolerance is undecided", func(t *testing.T) {
		r := shiftMono(t, jumps(t, shiftWall, 5*time.Second), "12", 150*time.Millisecond)
		res := decide(t, r)
		if x := res[req]; x.Pass != 1 || x.CannotDecide != 1 || x.Reasons[verdict.ClockUncertainty] != 1 {
			t.Errorf("%d passed, %d undecided (%v); want the retry timer passed and the round timer CLOCK_UNCERTAINTY", x.Pass, x.CannotDecide, x.Reasons)
		}
	})
	t.Run("a jump within the clock tolerance is no instance", func(t *testing.T) {
		res := decide(t, jumps(t, shiftWall, 150*time.Millisecond))
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none", res[req].Instances)
		}
	})
	t.Run("without a jump there is no instance", func(t *testing.T) {
		res := decide(t, loadRecs(t, "round-changes.jsonl"))
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none", res[req].Instances)
		}
	})
	t.Run("a future timer keeps its wait across a jump", func(t *testing.T) {
		res := decideSkew(t, shiftWall(t, skewRecs(t), "264", 5*time.Second))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 1 || res[req].Instances != 1 {
			t.Errorf("%d passed of %d, want the future timer of seq 261", res[req].Pass, res[req].Instances)
		}
	})
	t.Run("a future timer recomputed after a jump fails", func(t *testing.T) {
		// The wall clock is set forward by 5 s at seq 266, 21 ms after the
		// arm; a node that recomputes the wait from the wall clock finds
		// the proposal's time passed and expires the timer at once.
		r := shiftWall(t, skewRecs(t), "266", 5*time.Second)
		fire := r[index(t, r, "267")]
		fire["t_mono_ns"] = json.Number("4080000000")
		fire["t_wall"] = "2023-11-14T22:13:29.08Z"
		res := decideSkew(t, r)
		wantVerdict(t, res, verdict.Fail, req)
		if v := res[req].Violations; len(v) == 0 || !strings.Contains(v[0].Message, "expired 21 ms after it was armed") {
			t.Errorf("violations %v do not name the expiry", v)
		}
	})
}
