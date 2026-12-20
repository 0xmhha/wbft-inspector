package timer

import (
	"context"
	"fmt"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(monotonic{check.Base{ID: "timer.monotonic", Reqs: []string{"WBFT-TIMER-001"}, Kinds: []check.Kind{check.Events}}})
}

// monotonic decides WBFT-TIMER-001: every timer duration is measured on a
// monotonic clock, and a wait computed once from the wall clock (the
// future-PRE-PREPARE timer) is not recomputed when the wall clock changes
// while it runs.
//
// Every record carries the node's wall-clock time (t_wall) and monotonic
// time (t_mono_ns); within a run their difference changes only when the
// wall clock is set. An instance is a round, retry or future timer whose
// live expiry is recorded and whose difference at the expiry differs from
// the one at the arm by more than the clock tolerance (--sched-ms plus
// --margin-ms). The monotonic time from the arm to the expiry is measured
// as for the duration checkers (WBFT-TIMER-005, -020, -031), and the
// wall-clock time is that plus the jump.
//   - pass: the monotonic time matches duration_ms (WBFT-TIMER-005's band);
//   - fail: it does not, and the wall-clock time shows a timer that ran on
//     the wall clock: after a wall clock set back, an expiry late on the
//     monotonic clock whose wall-clock time matches duration_ms; after a
//     wall clock set forward, an expiry early on the monotonic clock when
//     the wall-clock time had reached duration_ms;
//   - otherwise undecided (CLOCK_UNCERTAINTY), and OBSERVER_SCOPE where the
//     arm of a restored timer has no measured origin.
//
// Without a wall-clock jump during a timer there is no instance: the
// simulator's clocks have a fixed skew, so its streams leave the
// requirement not exercised.
type monotonic struct{ check.Base }

func (c monotonic) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-001"
	timing := check.NewTimerTiming(in)
	tolerance := int64((in.Clock.SchedMs + in.Clock.Margin) * 1e6)
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		if e.Kind != "TIMER_FIRE" {
			return
		}
		kind := e.Str("timer")
		tm := st.Armed[kind]
		if (kind != events.TimerRound && kind != events.TimerRetry && kind != events.TimerFuture) || tm == nil || tm.Gen != gen(e) {
			return // not a timer of this chapter's durations, or not the live one
		}
		if er, ok := e.Int("engine_run"); ok && er != tm.EngineRun {
			return
		}
		arm := r.Events[tm.ArmIndex]
		jump, ok := wallJump(arm, e)
		if !ok || (jump <= tolerance && -jump <= tolerance) {
			return
		}
		want := tm.DurationMs * 1_000_000
		d, why, origin := timing.Elapsed(arm, e)
		more := append([]*events.Event{e}, origin...)
		wall := d + jump
		msg := fmt.Sprintf("%s timer gen %d of %s (%d ms) expired %d ms after it was armed on the monotonic clock and %d ms on the wall clock; the wall clock moved %d ms in between",
			kind, tm.Gen, arm.View, tm.DurationMs, d/1_000_000, wall/1_000_000, jump/1_000_000)
		var inst verdict.Instance
		switch mono := in.Clock.Timing(d, want); {
		case why != "":
			inst = check.Undecided(req, arm, verdict.ObserverScope, why, more...)
		case mono == verdict.Pass:
			inst = check.Pass(req, arm, msg, more...)
		case mono == verdict.Fail && followedWall(in.Clock, d, wall, want):
			inst = check.Fail(req, arm, msg+": the timer ran on the wall clock", more...)
		default:
			inst = check.Undecided(req, arm, verdict.ClockUncertainty, msg, more...)
		}
		out.Emit(timing.Evidence(inst, e))
	})
	return nil
}

// wallJump returns how far the node's wall clock moved against its
// monotonic clock from record a to record b (nanoseconds).
func wallJump(a, b *events.Event) (int64, bool) {
	wa, err := time.Parse(time.RFC3339Nano, a.TWall)
	if err != nil {
		return 0, false
	}
	wb, err := time.Parse(time.RFC3339Nano, b.TWall)
	if err != nil {
		return 0, false
	}
	return (wb.UnixNano() - b.TMono) - (wa.UnixNano() - a.TMono), true
}

// followedWall reports whether an expiry d after the arm on the monotonic
// clock and wall after it on the wall clock is that of a timer of want
// nanoseconds on the wall clock: one early on the monotonic clock when the
// wall-clock time had reached want, or one late on it whose wall-clock time
// matches want.
func followedWall(c check.Clock, d, wall, want int64) bool {
	if d < want {
		return c.AtLeast(wall, want) == verdict.Pass
	}
	return c.Timing(wall, want) == verdict.Pass
}
