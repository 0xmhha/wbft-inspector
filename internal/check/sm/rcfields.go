package sm

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(roundChangeFields{check.Base{ID: "msg.roundchange_fields", Reqs: []string{reqRoundChangeFields},
		Kinds: []check.Kind{check.Events, check.Frames}}})
}

const reqRoundChangeFields = "WBFT-SM-053"

// roundChangeFields decides WBFT-SM-053: the ROUND-CHANGE that
// broadcast_round_change sends carries the current sequence, the target
// round, the node's prepared round and the hash of its prepared block (or
// no prepared pair), and the prepared certificate as justification.
//
// One instance per own ROUND-CHANGE a run sends with cause broadcast or
// retry (its SEND record), read from the frame of that payload in the
// node's dump of the same run; a message signed in a chain-bound domain is
// left out. The expected fields come from the run's records:
//
//   - sequence: the sequence of the view the node was in;
//   - round: from the step's cause, as for WBFT-SM-089: the round entered
//     by the F+1 rule, r + 1 after a failed finalize of round r (a COMMIT
//     quorum without a hand-over), r + 1 after the expiry of the round
//     timer of round r, or the target round of the expired retry timer;
//     without one of these the round is undecided (OBSERVER_SCOPE);
//   - the pair: the view of the node's last transition to Prepared in that
//     sequence and engine run, with the digest it accepted for that view
//     (no pair without one);
//   - the justification, when there is a pair: PREPAREs of that view and
//     digest from exactly the sources whose PREPAREs the node stored for it
//     (rows 17/18) up to that transition. PREPAREs are signed
//     deterministically, so the sources and fields identify them.
//
// A different sequence, round, pair or justification fails. A pair the
// node had but the message lacks is undecided (OBSERVER_SCOPE): the
// bad-block rule may have removed it. A view resumed from the write-ahead
// log (a re-armed round timer) without a transition to Prepared in the
// engine run leaves the pair undecided (MISSING_DATA).
type roundChangeFields struct{ check.Base }

type rcFrame struct {
	d *frames.Dump
	r *frames.Record
}

func (c roundChangeFields) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	sent := map[[3]string]rcFrame{} // node, run, payload sha256 -> the frame
	for _, d := range in.Frames {
		for _, r := range d.Records {
			if r.Type == "frame" && r.Dir == "out" && r.Payload != "" && strings.EqualFold(strings.TrimPrefix(r.Code, "0x"), "15") {
				k := [3]string{r.Node, r.Run, r.Payload}
				if _, ok := sent[k]; !ok {
					sent[k] = rcFrame{d, r}
				}
			}
		}
	}
	cache := map[string]*message.Message{}
	done := map[[3]string]bool{}
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		if !e.IsSend(events.CodeRoundChange, "broadcast", "retry") || e.Step == nil {
			return
		}
		k := [3]string{r.Node, r.ID, strings.TrimPrefix(e.Str("payload_sha256"), "0x")}
		f, ok := sent[k]
		if !ok || done[k] {
			return
		}
		m := check.Decode(f.d, f.r, message.CodeRoundChange, cache)
		if m == nil || "0x"+hex.EncodeToString(m.Signer[:]) != r.Node {
			return
		}
		done[k] = true
		c.decide(r, i, st, f, m, out)
	})
	return nil
}

func (c roundChangeFields) decide(r *events.Run, i int, st *events.State, f rcFrame, m *message.Message, out check.Emitter) {
	const req = reqRoundChangeFields
	e := r.Events[i]
	pair := "no pair"
	if m.HasPreparedPair() {
		pair = fmt.Sprintf("pair (%s, 0x%x)", m.PreparedRound, m.Digest)
	}
	what := fmt.Sprintf("ROUND-CHANGE for (%s, %s) with %s, cause %s", m.Sequence, m.Round, pair, e.Str("cause"))
	undecided := func(reason verdict.Reason, msg string, more ...*events.Event) {
		out.Emit(check.Undecided(req, e, reason, what+": "+msg, more...))
	}
	fail := func(msg string, more ...*events.Event) { out.Emit(check.Fail(req, e, what+": "+msg, more...)) }
	if st.View == nil {
		undecided(verdict.MissingData, "the node's view is not in the stream")
		return
	}
	if m.Sequence.String() != st.View.Seq {
		fail("the node was in sequence " + st.View.Seq)
		return
	}
	// The target round from the step's cause.
	s := check.StepOf(r, i)
	want, cause := "", ""
	var because *events.Event
	if e.Str("cause") == "retry" {
		if _, fire := s.FindBefore(i, func(x *events.Event) bool { return x.Kind == "TIMER_FIRE" && x.Str("timer") == events.TimerRetry }); fire != nil {
			gen, _ := fire.Int("gen")
			for j := i - 1; j >= 0 && r.Segment(j) == r.Segment(i); j-- {
				if x := r.Events[j]; retryArm(x) {
					if g, _ := x.Int("gen"); g == gen {
						want, cause, because = x.Str("target_round"), "the target round of the expired retry timer", fire
						break
					}
				}
			}
		}
	} else if _, q := s.FindBefore(i, quorum("F_PLUS_ONE")); q != nil {
		if _, enter := s.Find(s.First(), check.IsKind("ROUND_ENTER")); enter != nil && enter.View != nil {
			want, cause, because = enter.View.Round, "the round entered by the F+1 rule", enter
		}
	} else if _, q := s.FindBefore(i, quorum("COMMIT")); q != nil && q.View != nil && !s.Has(check.IsKind("FINALIZE_HANDOVER")) {
		want, cause, because = check.Plus(q.View.Round, 1), "the round after the failed finalize", q
	} else if _, fire := s.FindBefore(i, func(x *events.Event) bool { return x.Kind == "TIMER_FIRE" && x.Str("timer") == events.TimerRound }); fire != nil && fire.View != nil {
		want, cause, because = check.Plus(fire.View.Round, 1), "the round after the expired round timer", fire
	}
	if want == "" {
		undecided(verdict.ObserverScope, "the step shows no cause that sets the target round")
		return
	}
	if m.Round.String() != want {
		fail(fmt.Sprintf("round %s, %s is %s", m.Round, cause, want), because)
		return
	}
	// The pair: the last transition to Prepared of the sequence in the
	// engine run, and the digest accepted for that view.
	var prepared, accept *events.Event
	pi, restored := -1, false
	for j := i - 1; j >= 0 && r.Segment(j) == r.Segment(i); j-- {
		x := r.Events[j]
		if x.Kind == "TIMER_ARM" && x.Str("timer") == events.TimerRound {
			if re, _ := x.Bool("rearmed"); re {
				restored = true
			}
		}
		if prepared == nil && x.Kind == "STATE" && x.Str("to") == "Prepared" && x.View != nil && x.View.Seq == st.View.Seq {
			prepared, pi = x, j
		}
	}
	if prepared == nil {
		if m.HasPreparedPair() {
			if restored {
				undecided(verdict.MissingData, "the view was resumed from the write-ahead log; its prepared pair is not in the stream")
				return
			}
			fail("the node did not reach Prepared in sequence " + st.View.Seq + " in this engine run")
			return
		}
		out.Emit(check.Pass(req, e, fmt.Sprintf("%s: %s", what, cause), because))
		return
	}
	for j := pi - 1; j >= 0 && r.Segment(j) == r.Segment(i); j-- {
		if x := r.Events[j]; x.Kind == "PREPREPARE_ACCEPT" && x.View.Equal(prepared.View) {
			accept = x
			break
		}
	}
	if accept == nil {
		undecided(verdict.MissingData, "no accepted PRE-PREPARE of the prepared view "+prepared.View.String()+" in the engine run", prepared)
		return
	}
	if !m.HasPreparedPair() {
		undecided(verdict.ObserverScope, fmt.Sprintf("the node was prepared at %s with digest %s; the bad-block rule may have removed the pair", prepared.View, accept.Str("digest")), prepared, accept)
		return
	}
	if m.PreparedRound.String() != prepared.View.Round || "0x"+hex.EncodeToString(m.Digest[:]) != accept.Str("digest") {
		fail(fmt.Sprintf("the node was prepared at %s with digest %s", prepared.View, accept.Str("digest")), prepared, accept)
		return
	}
	// The justification: the PREPAREs the node stored up to Prepared.
	var want2 []string
	last := check.StepOf(r, pi).Last()
	for j := last; j >= 0 && r.Segment(j) == r.Segment(i); j-- {
		x := r.Events[j]
		if x.Kind == "MSG_OUTCOME" && x.Str("check") == "PROCESS" && x.View.Equal(prepared.View) && x.Code() == events.CodePrepare {
			if row, _ := x.Int("row"); (row == 17 || row == 18) && !slices.Contains(want2, x.Str("source")) {
				want2 = append(want2, x.Str("source"))
			}
		}
	}
	slices.Sort(want2)
	payload, err := f.d.Payload(f.r)
	if err != nil {
		undecided(verdict.MissingData, "payload unreadable")
		return
	}
	body, err := message.DecodeRoundChangeBody(payload)
	if err != nil {
		fail("its justification does not decode: " + err.Error())
		return
	}
	var got []string
	for n, raw := range body.Justification {
		p, err := message.Decode(message.CodePrepare, raw)
		if err != nil || p.Round.Cmp(m.PreparedRound) != 0 || p.Digest != m.Digest {
			fail(fmt.Sprintf("justification PREPARE %d is not a PREPARE of the pair", n), prepared)
			return
		}
		got = append(got, "0x"+hex.EncodeToString(p.Signer[:]))
	}
	slices.Sort(got)
	if !slices.Equal(got, want2) {
		fail(fmt.Sprintf("justification from %v; the node stored the PREPAREs of %s from %v", got, prepared.View, want2), prepared)
		return
	}
	out.Emit(check.Pass(req, e, fmt.Sprintf("%s: %s; the pair and the %d PREPAREs of Prepared at %s", what, cause, len(got), prepared.View), because, prepared))
}
