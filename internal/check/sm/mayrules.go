package sm

import (
	"context"
	"fmt"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// The MAY rules of A-05 that allow a behaviour rather than require one
// (WBFT-SM-078, -080, -081, -082, -091) have no failure of their own: what
// the allowed behaviour leads to is decided by the checkers of the rules it
// touches. Their checkers observe the behaviour: one PASS instance per
// occurrence, whose message says that the behaviour is allowed and not a
// defect, and NOT_EXERCISED without one. They never fail.

func init() {
	ev := []check.Kind{check.Events}
	check.Register(ownVoteExtra{check.Base{ID: "sm.own_vote_extra", Reqs: []string{"WBFT-SM-078"}, Kinds: ev, ReadsLogs: true}})
	check.Register(lateTimeoutCatchUp{check.Base{ID: "sm.late_timeout_catchup", Reqs: []string{"WBFT-SM-080"}, Kinds: ev, ReadsLogs: true}})
	check.Register(staleRetry{check.Base{ID: "sm.stale_retry", Reqs: []string{"WBFT-SM-081"}, Kinds: ev, ReadsLogs: true}})
	check.Register(doublePreprepareR0{check.Base{ID: "sm.double_preprepare_r0", Reqs: []string{"WBFT-SM-082"}, Kinds: ev, ReadsLogs: true}})
	check.Register(postDecisionRC{check.Base{ID: "sm.post_decision_rc", Reqs: []string{"WBFT-SM-091"}, Kinds: ev, ReadsLogs: true}})
}

// observed returns the PASS instance of an allowed behaviour seen at e.
func observed(req string, e *events.Event, msg string, more ...*events.Event) verdict.Instance {
	return check.Pass(req, e, "MAY, observed (not a defect): "+msg, more...)
}

// ownVoteExtra observes WBFT-SM-078: a node's own PREPARE (COMMIT) may be
// processed after the node reached Prepared (Committed) on other
// validators' messages; it is then handled as an extra seal and is absent
// from the PreparedSeal (CommittedSeal) the node builds. One instance per
// outcome of an own PREPARE or COMMIT (MSG_OUTCOME via self) of check
// EXTRA_SEAL. The seal lists of the decision are decided by WBFT-SM-047 and
// WBFT-SM-048, the self-delivery by WBFT-SM-014 and the handling of the
// extra seal by WBFT-SM-064.
type ownVoteExtra struct{ check.Base }

func (c ownVoteExtra) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-078"
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "MSG_OUTCOME" || e.Str("via") != "self" || e.Str("check") != "EXTRA_SEAL" {
			return
		}
		what := map[int64]string{events.CodePrepare: "PREPARE", events.CodeCommit: "COMMIT"}[e.Code()]
		if what == "" {
			return
		}
		row, _ := e.Int("row")
		out.Emit(observed(req, e, fmt.Sprintf("the node's own %s of %s was processed as an extra seal (row %d), after the node had reached the state of that vote's quorum on other validators' votes", what, e.View, row)))
	})
	return nil
}

// lateTimeoutCatchUp observes WBFT-SM-080: a round timeout that fired
// before the node processed a NewHead may be processed first. The node
// then shows case 2 of A-05 section 14.2 (it stays in the sequence the head
// completes and enters round r + 1 there) or case 3 (start_new_round takes
// branch CATCH_UP with target r + 1 and the node enters (head + 1, 0)).
//
// A node records NEW_HEAD when its application announces a head, before
// the core processes it. One instance per live round-timer expiry
// processed after a NEW_HEAD of the same run whose number is at least the
// expiry's sequence, or in the step of a ROUND_ENTER of branch CATCH_UP,
// cause timeout and a requested round above 0 (case 3, which a wbft node
// cannot show: its core takes a new head only from the NewHead input). The
// actions on the expiry are decided by WBFT-TIMER-015, WBFT-TIMER-017 and
// WBFT-SM-089, the ROUND-CHANGE after the decision is WBFT-SM-091's.
type lateTimeoutCatchUp struct{ check.Base }

func (c lateTimeoutCatchUp) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-080"
	heads := map[*events.Run]*events.Event{} // the NEW_HEAD of the highest number of a run so far
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		if e.Kind == "NEW_HEAD" {
			if h := heads[r]; h == nil || check.Cmp(e.Str("number"), h.Str("number")) > 0 {
				heads[r] = e
			}
			return
		}
		if e.Kind != "TIMER_FIRE" || e.Str("timer") != events.TimerRound || e.Step == nil || e.View == nil {
			return
		}
		if tm := st.Armed[events.TimerRound]; tm == nil || tm.Gen != gen(e) {
			return // not the live timer
		}
		s := check.StepOf(r, i)
		_, catchUp := s.Find(i, func(x *events.Event) bool {
			return x.Kind == "ROUND_ENTER" && x.Str("branch") == "CATCH_UP" && x.Str("cause") == "timeout" &&
				check.Cmp(x.Str("requested_round"), "0") > 0
		})
		head := heads[r]
		announced := head != nil && check.Cmp(head.Str("number"), e.View.Seq) >= 0
		switch {
		case catchUp != nil:
			out.Emit(observed(req, e, fmt.Sprintf("the expiry of the round timer of %s took branch CATCH_UP with target round %s and entered %s (case 3 of A-05 section 14.2)",
				e.View, catchUp.Str("requested_round"), catchUp.View), catchUp, head))
		case announced:
			out.Emit(observed(req, e, fmt.Sprintf("the round timer of %s expired after head %s was announced and before the node processed it; the node stayed in sequence %s (case 2 of A-05 section 14.2)",
				e.View, head.Str("number"), e.View.Seq), head))
		}
	})
	return nil
}

// staleRetry observes WBFT-SM-081: a RetryTimeout queued before the retry
// timer was stopped may be processed after the node entered a new round or
// accepted a PRE-PREPARE. One instance per retry-timer expiry processed in
// a step while the retry timer it belongs to (armed in the same run and
// engine run) was no longer the live one: cancelled, or replaced by a
// later arm. What the node does on it (a ROUND-CHANGE when the retry's
// round is not below the current one, and the re-armed retry timer) is
// decided by WBFT-SM-077, WBFT-TIMER-021 and WBFT-TIMER-022.
type staleRetry struct{ check.Base }

func (c staleRetry) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-081"
	type key struct {
		r      *events.Run
		engine int64
		gen    int64
	}
	arms := map[key]*events.Event{}
	cancelled := map[key]*events.Event{}
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		if e.Str("timer") != events.TimerRetry {
			return
		}
		engine, _ := e.Int("engine_run")
		k := key{r, engine, gen(e)}
		switch e.Kind {
		case "TIMER_ARM":
			arms[k] = e
		case "TIMER_CANCEL":
			cancelled[k] = e
		case "TIMER_FIRE":
			arm := arms[k]
			tm := st.Armed[events.TimerRetry]
			if arm == nil || e.Step == nil || (tm != nil && tm.Gen == k.gen && tm.EngineRun == engine) {
				return // an arm the run does not show, or the live timer
			}
			how := "replaced by a later arm"
			switch {
			case cancelled[k] != nil:
				how = "cancelled"
			case tm != nil:
				how = fmt.Sprintf("replaced by gen %d", tm.Gen)
			}
			cur := "an unknown view"
			if st.View != nil {
				cur = st.View.String()
			}
			out.Emit(observed(req, e, fmt.Sprintf("the expiry of the retry timer gen %d of round %s (%s) was processed in %s",
				k.gen, arm.Str("target_round"), how, cur), arm, cancelled[k]))
		}
	})
	return nil
}

// doublePreprepareR0 observes WBFT-SM-082: a proposer still in
// AcceptRequest that processes two requests for the current sequence in
// round 0 may send two PRE-PREPAREs with different proposals for the same
// view. One instance per own PRE-PREPARE (SEND cause broadcast) of a round-0
// view whose bytes (payload_sha256) differ from those of the node's
// earlier PRE-PREPAREs of that view in the same run and engine run. The
// public default one_round0_proposal of a wbft node sends one. Receivers
// accept the first that arrives, and one that sees both reports them as
// equivocation evidence (WBFT-SEC-041); WBFT-SM-083 bounds only PREPAREs
// and COMMITs.
type doublePreprepareR0 struct{ check.Base }

func (c doublePreprepareR0) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-082"
	type key struct {
		r      *events.Run
		engine int64
		view   string
	}
	sent := map[key]map[string]*events.Event{} // payload_sha256 -> first send
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		if !e.IsSend(events.CodePreprepare, "broadcast") || e.Str("payload_sha256") == "" {
			return
		}
		v := e.View
		if v == nil {
			v = st.View
		}
		if v == nil || v.RoundBig() == nil || v.RoundBig().Sign() != 0 {
			return
		}
		engine, _ := e.Int("engine_run")
		k := key{r, engine, v.String()}
		if sent[k] == nil {
			sent[k] = map[string]*events.Event{}
		}
		sha := e.Str("payload_sha256")
		if sent[k][sha] != nil {
			return
		}
		var first *events.Event
		for _, x := range sent[k] {
			if first == nil || x.Seq < first.Seq {
				first = x
			}
		}
		sent[k][sha] = e
		if first != nil {
			out.Emit(observed(req, e, fmt.Sprintf("the node sent a second PRE-PREPARE of %s with other bytes (%d proposals in the view)", v, len(sent[k])), first))
		}
	})
	return nil
}

// postDecisionRC observes WBFT-SM-091: an honest node may send ROUND-CHANGE
// (h, r + 1) after it decided (h, r) and before it processes the NewHead of
// h; observers must not count it as a fault. Its frequency measures the
// block import time against round_timeout(r), or other validators' earlier
// timeouts through the F+1 rule.
//
// One instance per decision (FINALIZE_HANDOVER of (h, r)) after which, in
// the same run and engine run, the node sent an own ROUND-CHANGE (SEND
// cause broadcast or retry) of (h, r + 1): the first such one. Every such
// ROUND-CHANGE precedes the processing of the NewHead of h, which moves the
// node to a later sequence. The message gives the time from the hand-over
// to the ROUND-CHANGE, round_timeout(r) when the chain configuration is
// given, and whether the head had already been announced (NEW_HEAD); the
// cause of the ROUND-CHANGE is decided by WBFT-SM-089, and the round timer
// that keeps running after the decision by WBFT-SM-050.
type postDecisionRC struct{ check.Base }

func (c postDecisionRC) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-091"
	type decision struct {
		e    *events.Event
		view *events.View
		head *events.Event // NEW_HEAD of h after the hand-over
		seen bool          // instance emitted
	}
	last := map[*events.Run]*decision{}
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		d := last[r]
		switch {
		case e.Kind == "ENGINE_START":
			delete(last, r)
		case e.Kind == "FINALIZE_HANDOVER":
			v := &events.View{Seq: e.Str("number"), Round: e.Str("round")}
			if v.SeqBig() != nil && v.RoundBig() != nil {
				last[r] = &decision{e: e, view: v}
			}
		case e.Kind == "NEW_HEAD" && d != nil && check.Cmp(e.Str("number"), d.view.Seq) == 0:
			d.head = e
		case d != nil && !d.seen && e.IsSend(events.CodeRoundChange, "broadcast", "retry"):
			v := e.View
			if v == nil {
				v = st.View
			}
			if v == nil || !v.Equal(&events.View{Seq: d.view.Seq, Round: check.Plus(d.view.Round, 1)}) {
				return
			}
			d.seen = true
			msg := fmt.Sprintf("the node sent its ROUND-CHANGE of %s %d ms after it handed over the block of %s and before it processed the NewHead of %s",
				v, elapsedMs(r, d.e, e), d.view, d.view.Seq)
			if ns, _, ok := in.RoundTimeout(d.view); ok {
				msg += fmt.Sprintf("; round_timeout(%s) is %d ms", d.view.Round, check.DurationMs(ns))
			}
			if d.head != nil {
				msg += fmt.Sprintf("; head %s was announced %d ms after the hand-over", d.view.Seq, elapsedMs(r, d.e, d.head))
			}
			out.Emit(observed(req, e, msg, d.e, d.head))
		}
	})
	return nil
}

// elapsedMs is the time from record a to record b of run r in
// milliseconds: on the monotonic clock in an event stream, on the wall
// clock in a log run.
func elapsedMs(r *events.Run, a, b *events.Event) int64 {
	if !r.FromLog {
		return (b.TMono - a.TMono) / 1_000_000
	}
	ta, err1 := time.Parse(time.RFC3339Nano, a.TWall)
	tb, err2 := time.Parse(time.RFC3339Nano, b.TWall)
	if err1 != nil || err2 != nil {
		return 0
	}
	return tb.Sub(ta).Milliseconds()
}

func gen(e *events.Event) int64 { g, _ := e.Int("gen"); return g }
