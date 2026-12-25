package timer

import (
	"context"
	"fmt"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(futureReprocess{check.Base{ID: "timer.future_reprocess", Reqs: []string{"WBFT-TIMER-031"},
		Kinds: []check.Kind{check.Events}, ReadsLogs: true}})
}

// futureReprocess decides WBFT-TIMER-031: when the future-PRE-PREPARE timer
// expires, the node processes the deferred PRE-PREPARE again, checked
// against its view and state at that moment, and, if it accepts it, sends
// its PREPARE and relays the PRE-PREPARE (WBFT-NET-041).
//
// One instance per expiry of a live future timer (TIMER_FIRE with stale
// false); the expiry of a cancelled or replaced timer is WBFT-TIMER-032's.
// The deferred PRE-PREPARE is the one whose MSG_OUTCOME is in the step that
// armed the timer (the TIMER_ARM of the same generation and engine run);
// without that record it is the PRE-PREPARE of the timer's view. The node
// processes it again as the next input of its core, so the outcome must be
// in the step after the expiry: a backlog replay (via backlog) of that
// PRE-PREPARE.
//
//   - An outcome other than ACCEPT passes: the node processed it again.
//     So does an ACCEPT of the class EXTRA_SEAL: the node was in the next
//     sequence already and held no proposal of the one before, so the
//     result is OK without an acceptance (WBFT-SM-063), and no PREPARE is
//     due.
//   - An ACCEPT passes with an own PREPARE broadcast and a relay of the
//     PRE-PREPARE (a relay SEND or the relay plan RELAY_TARGETS) in that
//     step. A missing PREPARE fails unless the signer refused it or the
//     node was not seen to be a validator (check.MissingSend). A missing
//     relay fails in a run that records relay plans and lost no record,
//     and is undecided (OBSERVER_SCOPE) otherwise, since without the plan
//     every target may have held the message.
//   - No such outcome in that step fails when the engine run holds none
//     later either, and is undecided (OBSERVER_SCOPE) when it holds one in
//     a later step: the stream does not show whether the inputs before it
//     were queued before the expiry. An expiry after which the engine
//     stopped, or the stream ended, before the next step was over is
//     undecided: the outcome is the last record of a step, and a node that
//     is killed leaves the records before it.
type futureReprocess struct{ check.Base }

func (c futureReprocess) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-031"
	member := check.Members(in)
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "TIMER_FIRE" || e.Str("timer") != events.TimerFuture || e.Step == nil || e.View == nil {
			return
		}
		if stale, ok := e.Bool("stale"); !ok || stale {
			return
		}
		key := deferredKey(r, i)
		reprocess := func(x *events.Event) bool {
			if x.Kind != "MSG_OUTCOME" || x.Code() != events.CodePreprepare || x.Str("via") != "backlog" || x.Str("check") == "prefilter" {
				return false
			}
			if key != "" {
				return x.Str("dedup_key") == key
			}
			return e.View.Equal(x.View)
		}
		what := fmt.Sprintf("future timer gen %d of %s expired", gen(e), e.View)
		next, j, stopped, over := *e.Step+1, -1, false, false
		for k := i + 1; k < len(r.Events); k++ {
			x := r.Events[k]
			if x.Kind == "ENGINE_STOP" || x.Kind == "ENGINE_START" {
				stopped = true
				break
			}
			if x.Step == nil || *x.Step <= *e.Step {
				continue
			}
			if j < 0 {
				j = k // the first record of a later step
			}
			over = over || *x.Step > next
			if reprocess(x) {
				if *x.Step != next {
					out.Emit(check.Undecided(req, e, verdict.ObserverScope, fmt.Sprintf(
						"%s; the deferred PRE-PREPARE was processed again in step %d, after other inputs that may have been queued before the expiry", what, *x.Step), x))
					return
				}
				c.accepted(req, e, r, k, what, member, out)
				return
			}
		}
		switch {
		case j < 0 && stopped:
			out.Emit(check.Undecided(req, e, verdict.ObserverScope, what+"; the engine stopped before it processed another input"))
		case j < 0:
			out.Emit(check.Undecided(req, e, verdict.MissingData, what+"; the stream ends before the next input"))
		case !over:
			out.Emit(check.Undecided(req, e, verdict.MissingData, what+"; the engine run ends before the next step is over", r.Events[j]))
		case len(r.Lost) > 0:
			out.Emit(check.Undecided(req, e, verdict.MissingData, what+"; no processing of the deferred PRE-PREPARE recorded, and the stream lost records"))
		default:
			out.Emit(check.Fail(req, e, what+"; the node did not process the deferred PRE-PREPARE again", r.Events[j]))
		}
	})
	return nil
}

// accepted judges the step of the outcome k of the deferred PRE-PREPARE
// processed again.
func (c futureReprocess) accepted(req string, e *events.Event, r *events.Run, k int, what string, member check.Member, out check.Emitter) {
	o := r.Events[k]
	if o.Str("outcome") != "ACCEPT" || o.Str("check") == "EXTRA_SEAL" {
		out.Emit(check.Pass(req, e, fmt.Sprintf("%s; the deferred PRE-PREPARE was processed again in the next step: %s (check %s)", what, o.Str("outcome"), o.Str("check")), o))
		return
	}
	s := check.StepOf(r, k)
	_, prepare := s.Find(-1, func(x *events.Event) bool { return x.IsSend(events.CodePrepare, "broadcast") })
	_, relay := s.Find(-1, func(x *events.Event) bool {
		return x.IsSend(events.CodePreprepare, "relay") || x.Kind == "RELAY_TARGETS" && x.Code() == events.CodePreprepare
	})
	what += "; the deferred PRE-PREPARE was accepted in the next step"
	switch {
	case prepare == nil:
		out.Emit(check.MissingSend(req, e, s, member, e.View.Seq, "PREPARE", o))
	case relay != nil:
		out.Emit(check.Pass(req, e, what+", with the PREPARE and the relay", o, prepare, relay))
	case plans(r) && len(r.Lost) == 0 && !r.FromLog:
		out.Emit(check.Fail(req, e, what+" without a relay, while the node records its relay plans", o, prepare))
	default:
		out.Emit(check.Undecided(req, e, verdict.ObserverScope, what+"; no relay record, and every target may already have held the message", o, prepare))
	}
}

// deferredKey returns the dedup key of the PRE-PREPARE deferred by the
// timer that expires at record i: the MSG_OUTCOME of the PRE-PREPARE in the
// step of the TIMER_ARM of the same generation and engine run, or "".
func deferredKey(r *events.Run, i int) string {
	e := r.Events[i]
	er, _ := e.Int("engine_run")
	for k := i - 1; k >= 0; k-- {
		x := r.Events[k]
		if x.Kind == "ENGINE_START" {
			return ""
		}
		if xr, _ := x.Int("engine_run"); !isArm(events.TimerFuture)(x) || gen(x) != gen(e) || xr != er || x.Step == nil {
			continue
		}
		if _, o := check.StepOf(r, k).Find(-1, func(y *events.Event) bool {
			return y.Kind == "MSG_OUTCOME" && y.Code() == events.CodePreprepare && y.Str("check") != "prefilter"
		}); o != nil {
			return o.Str("dedup_key")
		}
		return ""
	}
	return ""
}

// plans reports whether the run records relay plans (RELAY_TARGETS).
func plans(r *events.Run) bool {
	for _, x := range r.Events {
		if x.Kind == "RELAY_TARGETS" {
			return true
		}
	}
	return false
}
