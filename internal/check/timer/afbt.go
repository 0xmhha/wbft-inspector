package timer

import (
	"context"
	"fmt"
	"math/big"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(afbtBaseOnly{check.Base{ID: "timer.afbt_base_only", Reqs: []string{"WBFT-TIMER-004"},
		Kinds: []check.Kind{check.Events, check.ChainConfig}}})
}

// afbtBaseOnly decides WBFT-TIMER-004: AFBT is taken from the base
// configuration (anzeon.wbft.allowedFutureBlockTime); transitions do not
// change it, even when a transition carries the field.
//
// A node shows which allowance it used only where the base allowance a and
// the allowance b a transition carries lead to different results for a
// PRE-PREPARE: one defers it as a proposal from the future
// (Time(proposal) > floor((now + AFBT * 10^9) / 10^9), WBFT-TIMER-030) and
// the other accepts it. b is the allowedFutureBlockTime of the last
// transition at or below the height that carries a non-zero one (a zero
// leaves the value, as for the other fields of a transition); a height
// without one, or with b = a, has no instance.
//
// One instance per PREPREPARE_ACCEPT and PROPOSAL_DEFERRED of such a
// height whose outcome a and b may judge differently. now is the step's
// wall-clock time or later, within the scheduling bound (--sched-ms) and
// the margin (--margin-ms), as for WBFT-TIMER-030; the time of a deferred
// proposal comes from an accepted PRE-PREPARE of it. The instance passes
// when the outcome agrees with a and not with b, and fails when it agrees
// with b and not with a. When the proposal's time is within that bound of
// one of the two limits, the instance is undecided (CLOCK_UNCERTAINTY).
type afbtBaseOnly struct{ check.Base }

func (c afbtBaseOnly) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-TIMER-004"
	chain := newChainTimes(in)
	late := int64(in.Clock.SchedMs*1e6) + int64(in.Clock.Margin*1e6)
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Step == nil || e.View == nil || (e.Kind != "PREPREPARE_ACCEPT" && e.Kind != "PROPOSAL_DEFERRED") {
			return
		}
		n := e.View.SeqBig()
		if n == nil {
			return
		}
		a := in.Config.At(n).AllowedFutureBlockTime
		b, block := transitionAllowance(in.Config, n)
		if block == nil || b == a {
			return
		}
		at, ok := wallNs(e)
		if !ok {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "the record carries no wall-clock time"))
			return
		}
		deferred := e.Kind == "PROPOSAL_DEFERRED"
		var t int64
		var more []*events.Event
		if deferred {
			bt := chain.block(e.Str("digest"))
			switch {
			case bt == nil:
				out.Emit(check.Undecided(req, e, verdict.MissingData, "no node of the input accepted the deferred proposal "+e.Str("digest")+", so its time is unknown"))
				return
			case bt.conflict != nil:
				out.Emit(check.Undecided(req, e, verdict.InconsistentInput, "two accepted proposals of block "+e.Str("digest")+" carry different times", bt.from, bt.conflict))
				return
			}
			t, more = bt.time, []*events.Event{bt.from}
		} else if t, ok = e.Int("block_time"); !ok {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "PRE-PREPARE accepted without its block time"))
			return
		}
		withA, withB := agreement(deferred, t, at, late, a), agreement(deferred, t, at, late, b)
		if withA == withB && withA != 0 {
			return // both allowances give this outcome, or neither does (WBFT-TIMER-030)
		}
		did := "accepted"
		if deferred {
			did = "deferred"
		}
		msg := fmt.Sprintf("%s the PRE-PREPARE of %s with time %d at %s; the base allowedFutureBlockTime of %d s %s it, the %d s of the transition at block %s %s it",
			did, e.View, t, e.TWall, a, result(t, at, late, a), b, block, result(t, at, late, b))
		switch {
		case withA == 1 && withB == -1:
			out.Emit(check.Pass(req, e, msg, more...))
		case withA == -1 && withB == 1:
			out.Emit(check.Fail(req, e, msg+": the node used the transition's allowance", more...))
		default:
			out.Emit(check.Undecided(req, e, verdict.ClockUncertainty, msg+": the time is within the scheduling bound and the margin of a limit", more...))
		}
	})
	return nil
}

// transitionAllowance returns the allowedFutureBlockTime of the last
// transition at or below height n that carries a non-zero one, with that
// transition's block, or a nil block when none does.
func transitionAllowance(c *params.Config, n *big.Int) (uint64, *big.Int) {
	var afbt uint64
	var block *big.Int
	for _, t := range c.Transitions {
		if t.Block.Cmp(n) > 0 {
			break
		}
		if t.AllowedFutureBlockTime != 0 {
			afbt, block = t.AllowedFutureBlockTime, t.Block
		}
	}
	return afbt, block
}

// futureWith reports whether a proposal of time t (Unix seconds) is in the
// future at the wall-clock time now (Unix nanoseconds) with an allowance of
// afbt seconds: now + afbt * 10^9 < t * 10^9.
func futureWith(t, now int64, afbt uint64) bool {
	bn := big.NewInt(1_000_000_000)
	ahead := new(big.Int).Sub(new(big.Int).Mul(big.NewInt(t), bn), big.NewInt(now))
	return ahead.Cmp(new(big.Int).Mul(new(big.Int).SetUint64(afbt), bn)) > 0
}

// agreement says whether deferring (deferred) or accepting a proposal of
// time t agrees with allowance afbt for every now from at to at + late (1),
// for none of them (-1), or only for some (0). A proposal in the future at
// at + late is in the future at every earlier now.
func agreement(deferred bool, t, at, late int64, afbt uint64) int {
	early, last := futureWith(t, at, afbt), futureWith(t, at+late, afbt)
	switch {
	case early != last:
		return 0
	case early == deferred:
		return 1
	}
	return -1
}

// result names what allowance afbt makes of a proposal of time t processed
// from at to at + late.
func result(t, at, late int64, afbt uint64) string {
	switch agreement(true, t, at, late, afbt) {
	case 1:
		return "defers"
	case -1:
		return "accepts"
	}
	return "defers or accepts"
}
