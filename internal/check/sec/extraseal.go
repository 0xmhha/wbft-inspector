package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(extraSealCheck{check.Base{ID: "sm.extra_seal_check", Reqs: []string{reqExtraSealCheck}, Kinds: []check.Kind{check.Events, check.Frames}}})
}

const reqExtraSealCheck = "WBFT-SM-064"

// Rows of the message-handling outcome table (A-05 §16) of a message
// classified EXTRA_SEAL with a target block: a PREPARE or COMMIT whose
// digest or seal is invalid, one stored, one not newer than the stored one,
// and another code.
const (
	rowExtraSealInvalid   = 9
	rowExtraSealStored    = 10
	rowExtraSealNotNewer  = 11
	rowExtraSealOtherCode = 12
)

// extraSealCheck decides WBFT-SM-064 from a node's event stream and its
// frame dump of the same run: a message classified EXTRA_SEAL with a
// target block is, for a PREPARE (a COMMIT likewise), rejected with ERR
// when its digest is not block_hash(block) or its seal does not verify, and
// otherwise stored (store_extra; a seal not newer than the stored one is
// ignored); a message of any other code is rejected.
//
// One instance per outcome (MSG_OUTCOME check EXTRA_SEAL) of rows 9 to 12.
// The target block is selected as WBFT-SM-063 says, from the node's
// records before the outcome in the engine run: with the state
// AcceptRequest (its last STATE), the proposal the node last accepted in
// an earlier sequence (prior.proposal), else the proposal it accepted for
// its current view (PREPREPARE_ACCEPT). The node's EXTRA_SEAL record of
// the step names the target it used; another one is undecided
// (INCONSISTENT_INPUT; the selection is WBFT-SM-063's). The message's
// code and digest come from its frame in the dump (by dedup key).
//
//   - Another code than PREPARE and COMMIT must be rejected (row 12).
//   - A digest other than the target's hash must be rejected (row 9).
//   - A digest of the target stored or ignored (rows 10, 11) passes the
//     digest check. Whether its seal verifies is not decided (BLS12-381
//     stays outside the inspector): such an outcome gives a second
//     instance, always OBSERVER_SCOPE. A digest of the target rejected
//     (row 9) means the node found the seal invalid, which is undecided
//     (OBSERVER_SCOPE) for the same reason.
//
// An outcome without a known target (no accepted proposal in the engine
// run) or whose frame the dump does not hold is undecided (MISSING_DATA).
type extraSealCheck struct{ check.Base }

func (c extraSealCheck) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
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
		state := map[int64]string{}             // engine run -> last STATE to
		accepted := map[int64][]*events.Event{} // engine run -> PREPREPARE_ACCEPTs
		view := map[int64]*events.View{}        // engine run -> current view
		for i, e := range r.Events {
			engine, _ := e.Int("engine_run")
			switch e.Kind {
			case "STATE":
				state[engine] = e.Str("to")
			case "PREPREPARE_ACCEPT":
				if e.View != nil {
					accepted[engine] = append(accepted[engine], e)
				}
			case "ROUND_ENTER":
				view[engine] = e.View
			case "MSG_OUTCOME":
				row, _ := e.Int("row")
				if e.Str("check") == "EXTRA_SEAL" && row >= rowExtraSealInvalid && row <= rowExtraSealOtherCode {
					c.decide(r, i, row, target(state[engine], view[engine], accepted[engine]), dr, out)
				}
			}
		}
	}
	return nil
}

// target returns the record of the proposal WBFT-SM-063 selects: with
// state AcceptRequest the last accepted proposal of an earlier sequence
// than the current view's, else the last accepted proposal of the current
// view; nil when there is none.
func target(state string, view *events.View, accepted []*events.Event) *events.Event {
	if view == nil {
		return nil
	}
	for k := len(accepted) - 1; k >= 0; k-- {
		a := accepted[k]
		if state == "AcceptRequest" && check.Cmp(a.View.Seq, view.Seq) < 0 {
			return a
		}
		if state != "AcceptRequest" && a.View.Equal(view) {
			return a
		}
	}
	return nil
}

func (c extraSealCheck) decide(r *events.Run, i int, row int64, tgt *events.Event, dr *dumpRun, out check.Emitter) {
	e := r.Events[i]
	code := e.Code()
	what := fmt.Sprintf("extra seal of code 0x%x from %s, outcome row %d", code, e.Str("source"), row)
	var noted *events.Event
	if e.Step != nil {
		for k := i; k >= 0 && (r.Events[k].Step == nil || r.Events[k].StepIs(*e.Step)); k-- {
			if x := r.Events[k]; x.Kind == "EXTRA_SEAL" && x.Step != nil && strings.EqualFold(x.Str("source"), e.Str("source")) && x.Str("target") != "" {
				noted = x
				break
			}
		}
	}
	if code != events.CodePrepare && code != events.CodeCommit {
		if row == rowExtraSealOtherCode {
			out.Emit(check.Pass(reqExtraSealCheck, e, what+": another code than PREPARE and COMMIT, rejected"))
		} else {
			out.Emit(check.Fail(reqExtraSealCheck, e, what+": another code than PREPARE and COMMIT must be rejected"))
		}
		return
	}
	switch {
	case tgt == nil:
		out.Emit(check.Undecided(reqExtraSealCheck, e, verdict.MissingData, what+": the engine run holds no accepted proposal that is the target block", noted))
		return
	case noted != nil && !strings.EqualFold(noted.Str("target"), tgt.Str("digest")):
		out.Emit(check.Undecided(reqExtraSealCheck, e, verdict.InconsistentInput, fmt.Sprintf("%s: the node's target is %s, the selection of WBFT-SM-063 gives %s", what, noted.Str("target"), tgt.Str("digest")), noted, tgt))
		return
	}
	f := dr.frameOf(e.Str("dedup_key"))
	var m *message.Message
	if f != nil {
		if b, err := dr.d.Payload(f); err == nil {
			m, _ = message.Decode(uint64(code), b)
		}
	}
	if m == nil {
		out.Emit(check.Undecided(reqExtraSealCheck, e, verdict.MissingData, what+": the frame dump does not hold the message", tgt))
		return
	}
	digest := "0x" + hex.EncodeToString(m.Digest[:])
	what += fmt.Sprintf(" for (%s, %s), target %s", m.Sequence, m.Round, tgt.Str("digest"))
	switch {
	case row == rowExtraSealOtherCode:
		out.Emit(check.Fail(reqExtraSealCheck, e, what+": a PREPARE or COMMIT recorded as another code", tgt))
	case !strings.EqualFold(digest, tgt.Str("digest")) && row == rowExtraSealInvalid:
		out.Emit(check.Pass(reqExtraSealCheck, e, what+": digest "+digest+" is not the target's, rejected", tgt))
	case !strings.EqualFold(digest, tgt.Str("digest")):
		out.Emit(check.Fail(reqExtraSealCheck, e, what+": digest "+digest+" is not the target's, but it was not rejected", tgt))
	case row == rowExtraSealInvalid:
		out.Emit(check.Undecided(reqExtraSealCheck, e, verdict.ObserverScope, what+": the digest is the target's and the node rejected the seal, whose BLS signature is not verified (BLS12-381 is outside the inspector)", tgt))
	default:
		out.Emit(check.Pass(reqExtraSealCheck, e, what+": the digest is the target's, kept", tgt))
		seal := check.Undecided(reqExtraSealCheck, e, verdict.ObserverScope, what+": the seal's BLS signature is not verified (BLS12-381 is outside the inspector)", tgt)
		seal.Key += ":seal"
		out.Emit(seal)
	}
}
