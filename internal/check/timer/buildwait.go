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
	check.Register(buildWait{check.Base{ID: "timer.build_wait", Reqs: []string{"WBFT-TIMER-040"},
		Kinds: []check.Kind{check.Events, check.ChainConfig}}})
}

// buildWait decides WBFT-TIMER-040: on entering (h, 0) through
// start_new_round with argument 0, a node starts building block h after
// the wait w = Time(h - 1) + BP(h) - now, at once when w <= 0. As for
// WBFT-TIMER-041, the wait is the one of the node's build request.
//
// One instance per ROUND_ENTER into round 0 with requested round 0: the
// step must hold a BUILD_REQUEST whose wait_ms matches w, with now the
// wall-clock time of the step (the records of a step carry the time the
// step began) and Time(h - 1) the time of the block the nodes decided or
// took as head at h - 1, from an accepted PRE-PREPARE of it. The node
// reads its clock during the step and truncates the wait to milliseconds,
// so the wait passes within the scheduling bound (--sched-ms) and one
// millisecond of w, and fails beyond the margin (--margin-ms) past that;
// between the two it is undecided (CLOCK_UNCERTAINTY), and so is a wait that
// fails on the step's time but not on the wall clock as it was set to before
// the next record. An entry whose head time no input gives is undecided
// (MISSING_DATA).
type buildWait struct{ check.Base }

func (c buildWait) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-040"
	chain := newChainTimes(in)
	sched := int64(in.Clock.SchedMs * 1e6)
	margin := int64(in.Clock.Margin * 1e6)
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "ROUND_ENTER" || e.Step == nil || e.View == nil || check.Cmp(e.View.Round, "0") != 0 ||
			check.Cmp(e.Str("requested_round"), "0") != 0 {
			return
		}
		s := check.StepOf(r, i)
		_, b := s.Find(i, check.IsKind("BUILD_REQUEST"))
		if b == nil {
			out.Emit(check.Missing(req, e, s, "entered "+e.View.String()+" without requesting a build"))
			return
		}
		n := e.View.SeqBig()
		if n == nil || n.Sign() <= 0 {
			out.Emit(check.Undecided(req, e, verdict.InconsistentInput, "entered sequence "+e.View.Seq+", which has no head below it", b))
			return
		}
		tp, head, why, inconsistent := chain.headTime(new(big.Int).Sub(n, big.NewInt(1)).String())
		if why != "" {
			reason := verdict.MissingData
			if inconsistent {
				reason = verdict.InconsistentInput
			}
			out.Emit(check.Undecided(req, e, reason, "the head's time is unknown: "+why, b))
			return
		}
		at, ok := wallNs(b)
		if !ok {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "the build request carries no wall-clock time", b))
			return
		}
		bp := int64(in.Config.At(n).BlockPeriodSeconds)
		gotMs, _ := b.Int("wait_ms")
		got := gotMs * 1_000_000
		judge := func(at int64) (want int64, v verdict.Verdict) {
			want = (tp+bp)*1_000_000_000 - at
			lo, hi := max(0, want-sched-1_000_000), max(0, want+sched)
			switch {
			case got >= lo && got <= hi:
				return want, verdict.Pass
			case got < lo-margin || got > hi+margin:
				return want, verdict.Fail
			}
			return want, verdict.CannotDecide
		}
		want, v := judge(at)
		msg := fmt.Sprintf("entered %s at %s: build wait %d ms, Time(head) + BP = %d + %d s gives %d ms", e.View, b.TWall, gotMs, tp, bp, max(0, want)/1_000_000)
		if v == verdict.Fail {
			set := clockSetIn(in.Clock, r, i)
			if _, after := judge(at + set); after != verdict.Fail {
				v = verdict.CannotDecide
				msg += "; " + setBy(set) + " before the next record"
			}
		}
		out.Emit(check.New(req, e, v, verdict.ClockUncertainty, msg, b, head))
	})
	return nil
}
