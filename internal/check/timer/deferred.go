package timer

import (
	"context"
	"fmt"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(singleDeferred{check.Base{ID: "timer.single_deferred", Reqs: []string{"WBFT-TIMER-032"}, Kinds: []check.Kind{check.Events}}})
}

// singleDeferred decides WBFT-TIMER-032: a node keeps at most one deferred
// PRE-PREPARE. Arming a future-PRE-PREPARE timer cancels the previous one,
// whose PRE-PREPARE is then not re-processed from the timer, unless that
// timer had already expired and its event was waiting to be handled.
//
// One instance per future-timer arm while another future timer was armed
// when the step began. The cancellation is judged as for WBFT-TIMER-033
// (check.TimerCancellation): a TIMER_CANCEL of the previous timer in the
// step passes, and without one only a measured scheduler source of the
// frame dumps can tell a missing cancellation from a queued expiry
// (otherwise OBSERVER_SCOPE). A later expiry of the previous timer handled
// as live (TIMER_FIRE with stale false) fails, unless its deadline had
// passed when the new timer was armed.
type singleDeferred struct{ check.Base }

func (c singleDeferred) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-032"
	source := check.NewTimerCancellation(in)
	var ss check.StepStart
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		if e.Step == nil {
			return
		}
		before := ss.Observe(r, i, st)
		prev := before[events.TimerFuture]
		if !isArm(events.TimerFuture)(e) || prev == nil {
			return
		}
		if fire := liveFire(r, i, prev); fire != nil && !prev.Expired(e.TMono) {
			out.Emit(check.Fail(req, e, fmt.Sprintf("future timer gen %d replaced by gen %d, but its expiry was handled as live", prev.Gen, gen(e)), fire))
			return
		}
		v, why, records := source.Judge(r, i, prev, e)
		out.Emit(check.SchedulerEvidence(check.New(req, e, v, verdict.ObserverScope,
			fmt.Sprintf("future timer gen %d replaced by gen %d: %s", prev.Gen, gen(e), why)), records))
	})
	return nil
}

// liveFire returns the first TIMER_FIRE after record i of the future timer
// tm, in its engine run, that is not marked stale, or nil.
func liveFire(r *events.Run, i int, tm *events.Timer) *events.Event {
	for j := i + 1; j < len(r.Events); j++ {
		x := r.Events[j]
		if x.Kind == "ENGINE_STOP" {
			return nil
		}
		er, _ := x.Int("engine_run")
		if x.Kind != "TIMER_FIRE" || x.Str("timer") != events.TimerFuture || gen(x) != tm.Gen || er != tm.EngineRun {
			continue
		}
		if stale, ok := x.Bool("stale"); ok && !stale {
			return x
		}
		return nil
	}
	return nil
}
