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
	check.Register(headerTime{check.Base{ID: "timer.header_time", Reqs: []string{"WBFT-TIMER-042"},
		Kinds: []check.Kind{check.Events, check.ChainConfig}}})
}

// headerTime decides WBFT-TIMER-042: a node building block h on parent p
// sets Time = max(Time(p) + BP(h), unix_now()), with unix_now() read when
// the header is prepared.
//
// One instance per build a node reports submitted (BUILD_FINISHED with
// status submitted and the block hash) whose block some node of the input
// accepted as a proposal: the accepted PRE-PREPARE gives the header time
// and, by its sequence, the block number h. A build whose block no node
// accepted is left out, since its header is not in the input. The header
// is prepared after the build's BUILD_STARTED (assembly entry, after the
// requested wait) and before its BUILD_FINISHED, so unix_now() lies in that
// wall-clock interval of the node. Time(p) is the time of the block the
// nodes decided or took as head at h - 1, again from an accepted
// PRE-PREPARE of it; BP(h) comes from the chain configuration.
//
// With A = Time(p) + BP(h), a Time below A fails. A Time equal to A passes
// when the build started before second A ended, and fails when it started
// later. A Time above A must be the second of unix_now(): it passes when
// the interval reaches into that second and fails when it ends before it or
// starts after it. A difference within the clock margin is undecided
// (CLOCK_UNCERTAINTY).
//
// When the wall clock was set during the build, unix_now() lies in the
// interval on the clock as it was before or on the clock as it is after: the
// Time passes when it fits one of them and fails when it fits neither.
type headerTime struct{ check.Base }

func (c headerTime) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-042"
	if in.Events == nil {
		return nil
	}
	chain := newChainTimes(in)
	margin := int64(in.Clock.Margin * 1e6)
	for _, r := range in.Events.Runs {
		started := map[string]*events.Event{} // build_id -> BUILD_STARTED
		for _, e := range r.Events {
			switch {
			case e.Kind == "BUILD_STARTED":
				started[e.Str("build_id")] = e
				continue
			case e.Kind != "BUILD_FINISHED" || e.Str("status") != "submitted":
				continue
			}
			b := chain.block(e.Str("hash"))
			if b == nil {
				continue // the block never reached a node of the input as a proposal
			}
			hdr := b.from
			if b.conflict != nil {
				out.Emit(check.Undecided(req, e, verdict.InconsistentInput, "two accepted proposals of block "+e.Str("hash")+" carry different times or sequences", hdr, b.conflict))
				continue
			}
			s := started[e.Str("build_id")]
			if s == nil {
				out.Emit(check.Undecided(req, e, verdict.MissingData, "no BUILD_STARTED of build "+e.Str("build_id")+"; the time the header was prepared is unknown", hdr))
				continue
			}
			n, ok := new(big.Int).SetString(b.number, 10)
			if !ok || n.Sign() <= 0 {
				out.Emit(check.Undecided(req, e, verdict.InconsistentInput, "block "+e.Str("hash")+" was accepted for sequence "+b.number, hdr))
				continue
			}
			tp, parent, why, inconsistent := chain.headTime(new(big.Int).Sub(n, big.NewInt(1)).String())
			if why != "" {
				reason := verdict.MissingData
				if inconsistent {
					reason = verdict.InconsistentInput
				}
				out.Emit(check.Undecided(req, e, reason, "the parent's time is unknown: "+why, hdr))
				continue
			}
			ts, ok1 := wallNs(s)
			tf, ok2 := wallNs(e)
			if !ok1 || !ok2 {
				out.Emit(check.Undecided(req, e, verdict.MissingData, "the build records carry no wall-clock time", s, hdr))
				continue
			}
			bp := int64(in.Config.At(n).BlockPeriodSeconds)
			v, msg := judgeHeaderTime(b.time, tp+bp, ts, tf, margin)
			if set := clockSet(in.Clock, s, e); set != 0 {
				v, msg = judgeHeaderTime(b.time, tp+bp, ts, tf-set, margin)
				w, after := judgeHeaderTime(b.time, tp+bp, ts+set, tf, margin)
				if w == verdict.Pass || v == verdict.Fail {
					v, msg = w, after
				}
				if v == verdict.CannotDecide {
					msg += "; " + setBy(set) + " during the build"
				}
			}
			msg = fmt.Sprintf("block %s: Time %d, Time(parent) + BP = %d + %d; %s", b.number, b.time, tp, bp, msg)
			out.Emit(check.New(req, e, v, verdict.ClockUncertainty, msg, s, hdr, parent))
		}
	}
	return nil
}

// judgeHeaderTime compares the header time t (seconds) with
// max(a, floor(now)) for a now within [from, to] (Unix nanoseconds), with
// a margin in nanoseconds.
func judgeHeaderTime(t, a, from, to, margin int64) (verdict.Verdict, string) {
	const sec = int64(1e9)
	span := fmt.Sprintf("the header was prepared between %d ns and %d ns", from, to)
	switch {
	case t < a:
		return verdict.Fail, "Time is below Time(parent) + BP"
	case t == a && from < (a+1)*sec:
		return verdict.Pass, span + ", not after second Time(parent) + BP"
	case t == a && from >= (a+1)*sec+margin:
		return verdict.Fail, span + ", after second Time(parent) + BP, so Time must be that later second"
	case t == a:
		return verdict.CannotDecide, span + "; the build started within the clock margin of the next second"
	case from < (t+1)*sec && to >= t*sec:
		return verdict.Pass, span + ", within second Time"
	case to < t*sec-margin:
		return verdict.Fail, span + ", before second Time: Time is later than the wall clock when the header was prepared"
	case from >= (t+1)*sec+margin:
		return verdict.Fail, span + ", after second Time: Time is earlier than the wall clock when the header was prepared"
	}
	return verdict.CannotDecide, span + "; second Time is within the clock margin of that interval"
}
