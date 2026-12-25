package timer

import (
	"context"
	"fmt"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(futureDefer{check.Base{ID: "timer.future_preprepare_defer", Reqs: []string{"WBFT-TIMER-030"},
		Kinds: []check.Kind{check.Events, check.ChainConfig}}})
}

// futureDefer decides WBFT-TIMER-030: a node that finds, while processing a
// PRE-PREPARE for its current view, Time(proposal) > floor((now + AFBT *
// 10^9) / 10^9) does not accept or relay it and arms a future-PRE-PREPARE
// timer of Time(proposal) * 10^9 - now nanoseconds.
//
// now is the node's wall clock during the step: the step's time (the
// records of a step carry the time the step began) or later, within the
// scheduling bound (--sched-ms). AFBT comes from the chain configuration.
//
// One instance per PREPREPARE_ACCEPT: it passes when the proposal's time is
// not ahead of the step's time plus AFBT, and fails when it is ahead even
// of that time plus the scheduling bound and the margin (--margin-ms);
// between the two it is undecided (CLOCK_UNCERTAINTY).
//
// One instance per PROPOSAL_DEFERRED: the step must neither accept that
// proposal nor relay the PRE-PREPARE, and must arm a future timer. The
// proposal's time comes from an accepted PRE-PREPARE of it (often the
// node's own, when the timer expired); without one the instance is
// undecided (MISSING_DATA). A deferral of a proposal not ahead of the
// step's time plus AFBT fails, and the timer's duration must be Time *
// 10^9 minus the step's time, less up to the scheduling bound and the
// millisecond truncation of the record; beyond the margin it fails.
//
// An outcome that fails on the step's time but not on the wall clock as it
// was set to before the next record is undecided (CLOCK_UNCERTAINTY).
type futureDefer struct{ check.Base }

func (c futureDefer) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-030"
	chain := newChainTimes(in)
	sched := int64(in.Clock.SchedMs * 1e6)
	margin := int64(in.Clock.Margin * 1e6)
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Step == nil || e.View == nil || (e.Kind != "PREPREPARE_ACCEPT" && e.Kind != "PROPOSAL_DEFERRED") {
			return
		}
		n := e.View.SeqBig()
		at, ok := wallNs(e)
		if n == nil || !ok {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "the record carries no wall-clock time or sequence"))
			return
		}
		afbt := int64(in.Config.At(n).AllowedFutureBlockTime) * 1_000_000_000
		// future reports whether a proposal of time t is in the future at
		// the wall-clock time now: now + AFBT < t * 10^9.
		future := func(t, now int64) bool { return now+afbt < t*1_000_000_000 }
		// after is the step's time on the wall clock of the next record.
		set := clockSetIn(in.Clock, r, i)
		after := at + set
		if e.Kind == "PREPREPARE_ACCEPT" {
			t, ok := e.Int("block_time")
			if !ok {
				out.Emit(check.Undecided(req, e, verdict.MissingData, "PRE-PREPARE accepted without its block time"))
				return
			}
			msg := fmt.Sprintf("accepted the PRE-PREPARE of %s with time %d at %s, allowed future block time %d s", e.View, t, e.TWall, afbt/1_000_000_000)
			switch {
			case !future(t, at):
				out.Emit(check.Pass(req, e, msg))
			case future(t, at+sched+margin) && !future(t, after+sched+margin):
				out.Emit(check.Undecided(req, e, verdict.ClockUncertainty, msg+"; "+setBy(set)+" before the next record"))
			case future(t, at+sched+margin):
				out.Emit(check.Fail(req, e, msg+": the proposal was in the future"))
			default:
				out.Emit(check.Undecided(req, e, verdict.ClockUncertainty, msg+": in the future only within the scheduling bound and the margin"))
			}
			return
		}
		s := check.StepOf(r, i)
		digest := strings.ToLower(e.Str("digest"))
		if _, x := s.Find(-1, func(x *events.Event) bool {
			return x.Kind == "PREPREPARE_ACCEPT" && strings.ToLower(x.Str("digest")) == digest
		}); x != nil {
			out.Emit(check.Fail(req, e, "the node accepted the PRE-PREPARE it deferred", x))
			return
		}
		if _, x := s.Find(-1, func(x *events.Event) bool {
			return (x.IsSend(events.CodePreprepare, "relay") || x.Kind == "RELAY_TARGETS") && x.Code() == events.CodePreprepare
		}); x != nil {
			out.Emit(check.Fail(req, e, "the node relayed the PRE-PREPARE it deferred", x))
			return
		}
		_, arm := s.Find(-1, isArm(events.TimerFuture))
		if arm == nil {
			out.Emit(check.Fail(req, e, "deferred a PRE-PREPARE of "+e.View.String()+" without arming a future timer"))
			return
		}
		b := chain.block(digest)
		switch {
		case b == nil:
			out.Emit(check.Undecided(req, e, verdict.MissingData, "no node of the input accepted the deferred proposal "+digest+", so its time is unknown", arm))
			return
		case b.conflict != nil:
			out.Emit(check.Undecided(req, e, verdict.InconsistentInput, "two accepted proposals of block "+digest+" carry different times", arm, b.from, b.conflict))
			return
		}
		gotMs, _ := arm.Int("duration_ms")
		judge := func(at int64) (verdict.Verdict, string) {
			if !future(b.time, at) {
				return verdict.Fail, fmt.Sprintf("deferred the proposal of time %d at %s, which is not in the future with an allowed future block time of %d s",
					b.time, e.TWall, afbt/1_000_000_000)
			}
			want := b.time*1_000_000_000 - at
			msg := fmt.Sprintf("deferred the proposal of time %d at %s with a future timer of %d ms; Time - now is %d ms", b.time, e.TWall, gotMs, want/1_000_000)
			got := gotMs * 1_000_000
			lo, hi := want-sched-1_000_000, want
			switch {
			case got >= lo && got <= hi:
				return verdict.Pass, msg
			case got < lo-margin || got > hi+margin:
				return verdict.Fail, msg
			}
			return verdict.CannotDecide, msg
		}
		v, msg := judge(at)
		if v == verdict.Fail {
			if w, _ := judge(after); w != verdict.Fail {
				v = verdict.CannotDecide
				msg += "; " + setBy(set) + " before the next record"
			}
		}
		out.Emit(check.New(req, e, v, verdict.ClockUncertainty, msg, arm, b.from))
	})
	return nil
}
