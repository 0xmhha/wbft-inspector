package sec

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(preprepareFields{check.Base{ID: "msg.preprepare_fields", Reqs: []string{reqPreprepareFields}, Kinds: []check.Kind{check.Events, check.Frames}}})
}

const reqPreprepareFields = "WBFT-SM-035"

// preprepareFields decides WBFT-SM-035 from a node's event stream and its
// frame dump of the same run: the PRE-PREPARE send_preprepare broadcasts
// has the sequence and round of the current view, the proposal, the
// signed payloads of the round's ROUND-CHANGEs as justification (an empty
// list for None, in any order) and the prepares given.
//
// One instance per own PRE-PREPARE broadcast (its SEND with cause
// broadcast, read from the frame of its payload_sha256 in the node's dump
// of the run). Whether the proposal is the one to send is WBFT-SM-058 (not
// Observable); its number is WBFT-SM-085.
//
//   - The message's view must be the node's view at the send (its last
//     ROUND_ENTER of the engine run up to the SEND); without one the
//     instance is undecided (MISSING_DATA).
//   - Round 0: both justification lists are empty.
//   - Round > 0: every justification ROUND-CHANGE is for the message's view
//     and their signers differ (a source not known leaves the instance
//     undecided, OBSERVER_SCOPE, as for WBFT-SM-084); and, with the ROUND-CHANGEs the node stored
//     for the view rebuilt as for WBFT-SM-059 up to the end of the send's
//     step (the outcome of the ROUND-CHANGE whose storage met the quorum
//     rule follows the send), the
//     justification holds the signed payload of each stored source's
//     ROUND-CHANGE (byte for byte) and the PREPAREs of the highest
//     prepared certificate (by source, round and digest). A difference
//     fails when the rebuilt set is complete and is undecided otherwise.
//
// A broadcast whose frame the dump does not hold is undecided
// (MISSING_DATA); one whose fields do not decode fails.
type preprepareFields struct{ check.Base }

func (c preprepareFields) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	dumps := map[[2]string]*dumpRun{}
	for _, d := range in.Frames {
		for _, recs := range check.FrameRuns(d) {
			if len(recs) > 0 {
				dumps[[2]string{strings.ToLower(recs[0].Node), recs[0].Run}] = indexDumpRun(d, recs)
			}
		}
	}
	for _, r := range in.Events.Runs {
		dr := dumps[[2]string{strings.ToLower(r.Node), r.ID}]
		seen := map[string]bool{}
		for i, e := range r.Events {
			sum := strings.TrimPrefix(strings.ToLower(e.Str("payload_sha256")), "0x")
			if !e.IsSend(events.CodePreprepare, "broadcast") || sum == "" || seen[sum] {
				continue
			}
			seen[sum] = true
			c.decide(in, r, i, sum, dr, out)
		}
	}
	return nil
}

func (c preprepareFields) decide(in *check.Inputs, r *events.Run, i int, sum string, dr *dumpRun, out check.Emitter) {
	e := r.Events[i]
	engine, _ := e.Int("engine_run")
	var f *frames.Record
	if dr != nil {
		f = dr.byPayload[sum]
	}
	if f == nil {
		out.Emit(check.Undecided(reqPreprepareFields, e, verdict.MissingData, "PRE-PREPARE broadcast: the frame dump of the run does not hold it"))
		return
	}
	payload, err := dr.d.Payload(f)
	m, derr := message.Decode(message.CodePreprepare, payload)
	if err != nil || derr != nil {
		out.Emit(check.Undecided(reqPreprepareFields, e, verdict.MissingData, "PRE-PREPARE broadcast: its payload is unreadable"))
		return
	}
	what := fmt.Sprintf("PRE-PREPARE broadcast for (%s, %s)", m.Sequence, m.Round)
	var view *events.View
	for k := i; k >= 0; k-- {
		x := r.Events[k]
		if run, _ := x.Int("engine_run"); x.Kind == "ROUND_ENTER" && run == engine && x.View != nil {
			view = x.View
			break
		}
	}
	switch {
	case view == nil:
		out.Emit(check.Undecided(reqPreprepareFields, e, verdict.MissingData, what+": the engine run holds no view entry before the send"))
		return
	case view.Seq != m.Sequence.String() || view.Round != m.Round.String():
		out.Emit(check.Fail(reqPreprepareFields, e, what+": the node's view at the send is "+view.String()))
		return
	}
	pj, err := message.DecodePreprepareJustification(payload)
	if err != nil {
		out.Emit(check.Fail(reqPreprepareFields, e, what+": the justification does not decode: "+err.Error()))
		return
	}
	if m.Round.Sign() == 0 {
		if len(pj.RoundChanges) > 0 || len(pj.Prepares) > 0 {
			out.Emit(check.Fail(reqPreprepareFields, e, fmt.Sprintf("%s: a round-0 justification of %d ROUND-CHANGEs and %d PREPAREs", what, len(pj.RoundChanges), len(pj.Prepares))))
			return
		}
		out.Emit(check.Pass(reqPreprepareFields, e, what+": the view at the send, an empty justification"))
		return
	}
	j, bad := readJustification(m, payload)
	if bad != "" {
		out.Emit(check.Fail(reqPreprepareFields, e, what+": "+bad))
		return
	}
	if scope := j.unrecovered(viewProposer(in, m.Sequence, m.Round).validators); scope != "" {
		out.Emit(check.Undecided(reqPreprepareFields, e, verdict.ObserverScope, what+": "+scope))
		return
	}
	signers := map[[20]byte]bool{}
	for k, rc := range j.rcs {
		if rc.View.Sequence.Cmp(m.Sequence) != 0 || rc.View.Round.Cmp(m.Round) != 0 {
			out.Emit(check.Fail(reqPreprepareFields, e, fmt.Sprintf("%s: justification ROUND-CHANGE %d is for (%s, %s)", what, k, rc.View.Sequence, rc.View.Round)))
			return
		}
		if signers[rc.Source] {
			out.Emit(check.Fail(reqPreprepareFields, e, fmt.Sprintf("%s: justification ROUND-CHANGE %d repeats signer 0x%x", what, k, rc.Source)))
			return
		}
		signers[rc.Source] = true
	}
	q, how := quorumOf(in, r.Node, m.Sequence.String())
	// The ROUND-CHANGE whose storage met the quorum rule has its outcome
	// after the send in the same step: rebuild up to the step's end.
	last := i
	for k := i + 1; k < len(r.Events); k++ {
		if run, _ := r.Events[k].Int("engine_run"); e.Step != nil && r.Events[k].StepIs(*e.Step) && run == engine {
			last = k
		}
	}
	set := rebuildRoundChanges(r, last, engine, dr, q, how != "")
	diff := set.differs(j)
	if diff == "" {
		for k, it := range pj.RoundChanges {
			if want, ok := set.signed[j.rcs[k].Source]; !ok || !bytes.Equal(want, it.Raw) {
				diff = fmt.Sprintf("carries a ROUND-CHANGE of 0x%s other than the one the node stored", hex.EncodeToString(j.rcs[k].Source[:]))
				break
			}
		}
	}
	switch {
	case diff == "":
		out.Emit(check.Pass(reqPreprepareFields, e, what+fmt.Sprintf(": the view at the send, the %d stored ROUND-CHANGEs and the %d PREPAREs of the highest prepared certificate", len(j.rcs), len(j.ps))))
	case set.why == "":
		out.Emit(check.Fail(reqPreprepareFields, e, what+": "+diff))
	default:
		out.Emit(check.Undecided(reqPreprepareFields, e, set.reason, what+": "+diff+"; "+set.why))
	}
}

// indexDumpRun indexes the records of one run of a dump.
func indexDumpRun(d *frames.Dump, recs []*frames.Record) *dumpRun {
	dr := &dumpRun{d: d, byDedup: map[string]*frames.Record{}, byPayload: map[string]*frames.Record{}}
	for _, r := range recs {
		switch {
		case r.Type == "dropped":
			dr.dropped = true
		case r.Type == "frame" && r.Payload != "":
			if k := strings.ToLower(r.DedupKey); k != "" && dr.byDedup[k] == nil {
				dr.byDedup[k] = r
			}
			if r.Dir == "out" && dr.byPayload[r.Payload] == nil {
				dr.byPayload[r.Payload] = r
			}
		}
	}
	return dr
}
