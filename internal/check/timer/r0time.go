package timer

import (
	"context"
	"fmt"
	"math/big"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(r0NotEarly{check.Base{ID: "timer.r0_not_early", Reqs: []string{"WBFT-TIMER-043"},
		Kinds: []check.Kind{check.Events, check.ChainConfig}}})
}

// r0NotEarly decides WBFT-TIMER-043: a proposer does not send the round-0
// PRE-PREPARE of height h before its wall clock reached Time(h - 1) +
// BP(h), except after a late round timeout that took the CATCH_UP branch
// into (h, 0); and the reference may send it earlier when a build started
// without waiting for a round r >= 1 of height h - 1 read the head after
// block h - 1 and so built block h.
//
// One instance per own PRE-PREPARE broadcast for a view (h, 0) (the view of
// the record, or the one the node entered last when the record has none),
// unless the node entered that view by the late-timeout CATCH_UP branch
// (cause timeout). Time(h - 1) is the time of the block the nodes decided
// or took as head at h - 1, from an accepted PRE-PREPARE of it. The record
// carries the time its step began, and the node sends during the step, so
// a send stamped at or after Time(h - 1) + BP(h) passes and one stamped
// more than the scheduling bound (--sched-ms) and the margin (--margin-ms)
// before it fails. An early send after the node requested a build without
// waiting for a round >= 1 of height h - 1 in the same run is undecided
// (OBSERVER_SCOPE): the stream does not show which build the proposal came
// from. The node waits on its monotonic clock for a time computed when it
// entered the view, so an early send is undecided (CLOCK_UNCERTAINTY) too
// when the wall clock was set back in between and the send is not early on
// the clock as it was before. A sequence whose head time no input gives is
// undecided (MISSING_DATA), and a send within the margin CLOCK_UNCERTAINTY.
type r0NotEarly struct{ check.Base }

func (c r0NotEarly) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-043"
	chain := newChainTimes(in)
	sched := int64(in.Clock.SchedMs * 1e6)
	margin := int64(in.Clock.Margin * 1e6)
	var run *events.Run
	var enter *events.Event             // the run's last ROUND_ENTER
	var noWait map[string]*events.Event // sequence -> a build request of round >= 1 without wait
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		if r != run {
			run, enter, noWait = r, nil, map[string]*events.Event{}
		}
		e := r.Events[i]
		switch {
		case e.Kind == "ROUND_ENTER":
			enter = e
			return
		case e.Kind == "BUILD_REQUEST" && e.View != nil && check.Cmp(e.Str("round"), "1") >= 0:
			if w, _ := e.Int("wait_ms"); w == 0 {
				noWait[e.View.Seq] = e
			}
			return
		case !e.IsSend(events.CodePreprepare, "broadcast"):
			return
		}
		v := e.View
		if v == nil {
			v = st.View
		}
		if v == nil || check.Cmp(v.Round, "0") != 0 {
			return
		}
		if enter != nil && enter.View.Equal(v) && enter.Str("branch") == "CATCH_UP" && enter.Str("cause") == "timeout" {
			return // the late-timeout CATCH_UP case: the build did not wait
		}
		n := v.SeqBig()
		if n == nil || n.Sign() <= 0 {
			out.Emit(check.Undecided(req, e, verdict.InconsistentInput, "PRE-PREPARE for sequence "+v.Seq+", which has no head below it"))
			return
		}
		below := new(big.Int).Sub(n, big.NewInt(1)).String()
		tp, head, why, inconsistent := chain.headTime(below)
		if why != "" {
			reason := verdict.MissingData
			if inconsistent {
				reason = verdict.InconsistentInput
			}
			out.Emit(check.Undecided(req, e, reason, "the time of block "+below+" is unknown: "+why))
			return
		}
		at, ok := wallNs(e)
		if !ok {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "the send record carries no wall-clock time", head))
			return
		}
		bp := int64(in.Config.At(n).BlockPeriodSeconds)
		due := (tp + bp) * 1_000_000_000
		msg := fmt.Sprintf("round-0 PRE-PREPARE of %s sent at %s, Time(%s) + BP = %d + %d s", v, e.TWall, below, tp, bp)
		early := func(at int64) bool { return at+sched < due-margin }
		var set int64
		if enter != nil && enter.View.Equal(v) {
			set = clockSet(in.Clock, enter, e)
		}
		switch {
		case at >= due:
			out.Emit(check.Pass(req, e, msg, head))
		case noWait[below] != nil:
			out.Emit(check.Undecided(req, e, verdict.ObserverScope, msg+"; the node requested a build without waiting for round "+
				noWait[below].Str("round")+" of height "+below+", which may have built this block", head, noWait[below]))
		case early(at) && !early(at-set):
			out.Emit(check.Undecided(req, e, verdict.ClockUncertainty, msg+"; "+setBy(set)+" after the node entered the view", head, enter))
		case early(at):
			out.Emit(check.Fail(req, e, msg+fmt.Sprintf(": %d ms early", (due-at)/1_000_000), head))
		default:
			out.Emit(check.Undecided(req, e, verdict.ClockUncertainty, msg+": early by less than the scheduling bound and the margin", head))
		}
	})
	return nil
}
