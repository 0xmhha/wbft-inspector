package sm

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(sealCountExact{check.Base{ID: "sm.seal_count_exact", Reqs: []string{"WBFT-SM-048"}, Kinds: []check.Kind{check.Events}, ReadsLogs: true}})
}

// sealCountExact decides WBFT-SM-048: the seal lists of a decision hold
// exactly the Q COMMITs that led to the decision and the Q PREPAREs that
// led to Prepared; every other seal of the view is an extra seal.
//
// One instance per FINALIZE_HANDOVER record, whose sealer lists are read
// from the header the node handed to the application. Q is the quorum of
// the QUORUM records of the decided view: the COMMIT quorum in the step of
// the decision and the last PREPARE quorum of that view before it in the
// same engine run. Each list must have exactly that many sealers. The
// stream carries no validator list, so the sealer indices are not matched
// with the senders of the votes; a list with another number of seals
// fails. The instance is undecided when the step holds no COMMIT quorum,
// when the engine run holds no PREPARE quorum of the view (for example a
// node that resumed Prepared from its write-ahead log), and when the record
// has no sealers in either list (its header extra may not have decoded).
type sealCountExact struct{ check.Base }

func (c sealCountExact) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-048"
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "FINALIZE_HANDOVER" {
			return
		}
		if e.Step == nil {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "decision record without a step; its quorums cannot be found"))
			return
		}
		_, cq := check.StepOf(r, i).FindBefore(i, quorum("COMMIT"))
		if cq == nil || cq.View == nil {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "no COMMIT quorum recorded in the step of the decision"))
			return
		}
		v := cq.View
		if e.Str("number") != v.Seq || e.Str("round") != v.Round {
			out.Emit(check.Undecided(req, e, verdict.InconsistentInput,
				fmt.Sprintf("decision of block %s in round %s in the step of the COMMIT quorum of %s", e.Str("number"), e.Str("round"), v), cq))
			return
		}
		committed, okC := sealerList(e, "committed_sealers")
		prepared, okP := sealerList(e, "prepared_sealers")
		if !okC || !okP || (len(committed) == 0 && len(prepared) == 0) {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "decision of "+v.String()+" recorded without sealers (the header extra may not have decoded)", cq))
			return
		}
		qc, _ := cq.Int("quorum")
		if int64(len(committed)) != qc {
			out.Emit(check.Fail(req, e, fmt.Sprintf("decided %s with %d COMMIT seals; the COMMIT quorum is %d", v, len(committed), qc), cq))
			return
		}
		var pq *events.Event
		for j := i - 1; j >= 0 && r.Segment(j) == r.Segment(i); j-- {
			if x := r.Events[j]; quorum("PREPARE")(x) && x.View.Equal(v) {
				pq = x
				break
			}
		}
		if pq == nil {
			out.Emit(check.Undecided(req, e, verdict.MissingData,
				fmt.Sprintf("decided %s with %d COMMIT seals; no PREPARE quorum of the view in this engine run to compare its %d PREPARE seals with", v, len(committed), len(prepared)), cq))
			return
		}
		qp, _ := pq.Int("quorum")
		if int64(len(prepared)) != qp {
			out.Emit(check.Fail(req, e, fmt.Sprintf("decided %s with %d PREPARE seals; the PREPARE quorum is %d", v, len(prepared), qp), pq, cq))
			return
		}
		out.Emit(check.Pass(req, e, fmt.Sprintf("decided %s with %d COMMIT and %d PREPARE seals, the quorums", v, len(committed), len(prepared)), pq, cq))
	})
	return nil
}

// sealerList reads a sealer list (validator indices) of a record.
func sealerList(e *events.Event, field string) ([]uint64, bool) {
	raw, ok := e.F[field]
	if !ok {
		return nil, false
	}
	var out []uint64
	if json.Unmarshal(raw, &out) != nil {
		return nil, false
	}
	return out, true
}
