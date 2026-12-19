package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/rejections"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/justify"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(preprepareChecks{check.Base{ID: "sm.preprepare_checks", Reqs: []string{reqPreprepareChecks}, Kinds: []check.Kind{check.Frames}}})
}

const reqPreprepareChecks = "WBFT-SM-037"

// preprepareChecks decides WBFT-SM-037 from frame dumps: a PRE-PREPARE
// classified PROCESS is rejected with ERR, without any state change, at
// the first failing check of the sequence (1) the source is not the
// proposer of node.validators, (2) uint64(sequence) != uint64(proposal
// number), (3) uint64(round) > 0 and not is_justified, (4)
// app.validate_proposal does not return VALID (FUTURE is WBFT-SM-038).
//
// One instance per received PRE-PREPARE the node processed (outcome check
// PROCESS, rows 13 to 15). The inspector computes checks 1 to 3: check 1
// with the proposer of the view from the headers and the chain
// configuration (as for WBFT-SM-084), check 3 with is_justified and Q as
// for WBFT-SM-062. Check 4 it does not compute: the node's rejection
// records (--rejections, path preprepare) show the proposals the
// application found invalid, and only those (wbft records no rejection for
// checks 1 to 3).
//
//   - A check of 1 to 3 fails: the instance fails when the node accepted
//     the message (row 15) or deferred it (row 14, the result of check 4),
//     and when it rejected it but recorded a rejection of the proposal
//     between the frame's receipt and the outcome (the application was
//     asked although an earlier check fails). Another rejection passes.
//   - Checks 1 to 3 pass: an acceptance or a deferral passes, and so does a
//     rejection with a rejection record of the proposal in the run; a
//     rejection without one is undecided (OBSERVER_SCOPE).
//   - No check fails but one is unknown: undecided, MISSING_DATA or
//     MISSING_ANCESTOR (proposer or Q unknown), or OBSERVER_SCOPE (a
//     justification source not known, as for WBFT-SM-084).
//
// With the event stream of the same run, a rejection received directly
// (via direct, so the step's input is the message) fails when its step
// (engine run and step of the outcome) records a STATE, a ROUND_ENTER, an
// arm of the round timer or a PREPARE the node sent: the rejection changed
// the state.
type preprepareChecks struct{ check.Base }

func (c preprepareChecks) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	byNode := map[string][]*rejections.Record{}
	for _, s := range in.Rejections {
		for _, r := range s.Records {
			if r.Path == "preprepare" {
				byNode[strings.ToLower(r.Node)] = append(byNode[strings.ToLower(r.Node)], r)
			}
		}
	}
	runs := map[[2]string]*events.Run{}
	if in.Events != nil {
		for _, r := range in.Events.Runs {
			if !r.FromLog {
				runs[[2]string{strings.ToLower(r.Node), r.ID}] = r
			}
		}
	}
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			if len(recs) == 0 {
				continue
			}
			node := strings.ToLower(recs[0].Node)
			c.run(in, d, recs, byNode[node], runs[[2]string{node, recs[0].Run}], cache, out)
		}
	}
	return nil
}

func (c preprepareChecks) run(in *check.Inputs, d *frames.Dump, recs []*frames.Record, rejs []*rejections.Record, er *events.Run, cache map[string]*message.Message, out check.Emitter) {
	received := map[uint64]*frames.Record{}
	for _, r := range recs {
		if r.Type == "frame" && r.Dir == "in" && r.Code == "0x12" && r.Payload != "" {
			received[r.Seq] = r
		}
	}
	var inRun []*rejections.Record
	if first, last, ok := check.WallRange(recs); ok {
		for _, x := range rejs {
			if check.InRun(x, first, last) {
				inRun = append(inRun, x)
			}
		}
	}
	for _, o := range recs {
		if o.Type != "outcome" || o.Of == nil || o.Row == nil || o.Check != "PROCESS" ||
			*o.Row < rowPreprepareRejected || *o.Row > rowPreprepareAccepted || received[*o.Of] == nil {
			continue
		}
		f := received[*o.Of]
		if m := check.Decode(d, f, message.CodePreprepare, cache); m != nil {
			c.decide(in, d, f, o, m, inRun, er, out)
		}
	}
}

func (c preprepareChecks) decide(in *check.Inputs, d *frames.Dump, f, o *frames.Record, m *message.Message, rejs []*rejections.Record, er *events.Run, out check.Emitter) {
	signer := "0x" + hex.EncodeToString(m.Signer[:])
	row := *o.Row
	what := fmt.Sprintf("received PRE-PREPARE for (%s, %s) signed by %s, %s (row %d)", m.Sequence, m.Round, signer, rowName(row), row)
	emit := func(v verdict.Verdict, reason verdict.Reason, msg string, more ...*rejections.Record) {
		i := check.FrameInstance(reqPreprepareChecks, o, v, reason, what+": "+msg)
		i.Evidence = append(i.Evidence, check.FramePointer(f))
		for _, x := range more {
			i.Evidence = append(i.Evidence, check.RejectionPointer(x))
		}
		out.Emit(i)
	}
	if row == rowPreprepareRejected {
		if x := stateChange(o, er); x != nil {
			out.Emit(check.Fail(reqPreprepareChecks, x, what+": the step of the rejection records "+describe(x)))
			return
		}
	}
	if m.Header == nil {
		emit(verdict.CannotDecide, verdict.InconsistentInput, "the node processed it, but it has no proposal")
		return
	}
	h, err := header.Decode(m.Header)
	if err != nil {
		emit(verdict.CannotDecide, verdict.InconsistentInput, "the node processed it, but its proposal's header does not decode: "+err.Error())
		return
	}
	failed, unknown, reason := c.firstFailing(in, d, f, o, m, h, signer)
	hash := h.Hash()
	var rejected []*rejections.Record
	for _, x := range rejs {
		if strings.EqualFold(x.Hash, hash) {
			rejected = append(rejected, x)
		}
	}
	switch {
	case failed != "" && row != rowPreprepareRejected:
		emit(verdict.Fail, "", failed)
	case failed != "":
		if x := rejectedBetween(rejected, f, o); x != nil {
			emit(verdict.Fail, "", failed+", and the node asked the application to validate the proposal ("+check.RejectionCause(x)+")", x)
			return
		}
		emit(verdict.Pass, "", failed)
	case unknown != "":
		emit(verdict.CannotDecide, reason, unknown)
	case row != rowPreprepareRejected:
		emit(verdict.Pass, "", "checks 1 to 3 pass")
	case len(rejected) > 0:
		emit(verdict.Pass, "", "checks 1 to 3 pass, and the application rejected the proposal ("+check.RejectionCause(rejected[0])+")", rejected[0])
	default:
		emit(verdict.CannotDecide, verdict.ObserverScope, "checks 1 to 3 pass, and no rejection record shows the application's verdict (check 4 is not observed)")
	}
}

// firstFailing returns the first of checks 1 to 3 that fails, or, when
// none fails, what is unknown about them with its reason.
func (c preprepareChecks) firstFailing(in *check.Inputs, d *frames.Dump, f, o *frames.Record, m *message.Message, h *header.Header, signer string) (failed, unknown string, reason verdict.Reason) {
	vp := viewProposer(in, m.Sequence, m.Round)
	switch {
	case vp.why != "":
		unknown, reason = "the proposer of the view is unknown: "+vp.why, vp.reason
	case !strings.EqualFold(vp.proposer, signer):
		return fmt.Sprintf("check 1 fails: the proposer is %s (%s)", vp.proposer, vp.how), "", ""
	}
	if low64(h.Number) != low64(m.Sequence) {
		return "check 2 fails: the proposal's number is " + h.Number.String(), "", ""
	}
	if low64(m.Round) == 0 {
		return "", unknown, reason
	}
	payload, err := d.Payload(f)
	if err != nil {
		return "", "payload unreadable", verdict.MissingData
	}
	j, bad := readJustification(m, payload)
	if bad != "" {
		return "", "the node processed it, but " + bad, verdict.InconsistentInput
	}
	if scope := j.unrecovered(vp.validators); scope != "" {
		if unknown == "" {
			unknown, reason = scope, verdict.ObserverScope
		}
		return "", unknown, reason
	}
	q, how := quorumOf(in, o.Node, m.Sequence.String())
	if how == "" {
		if unknown == "" {
			unknown, reason = "Q unknown (no headers and no QUORUM record of the sequence)", verdict.MissingData
		}
		return "", unknown, reason
	}
	if !justify.IsJustified(j.proposal, j.view, j.rcs, j.ps, q) {
		return fmt.Sprintf("check 3 fails: is_justified is false: %s, Q = %d (%s)", j, q, how), "", ""
	}
	return "", unknown, reason
}

// rejectedBetween returns a rejection record whose time is from the
// receipt of frame f to the outcome o, or nil.
func rejectedBetween(rejs []*rejections.Record, f, o *frames.Record) *rejections.Record {
	from, err1 := time.Parse(time.RFC3339Nano, f.TWall)
	to, err2 := time.Parse(time.RFC3339Nano, o.TWall)
	if err1 != nil || err2 != nil {
		return nil
	}
	for _, x := range rejs {
		if !x.At.Before(from) && !x.At.After(to) {
			return x
		}
	}
	return nil
}

// stateChange returns a record of the step of outcome o, received
// directly, that changes the node's state, or nil. It needs the event
// run er of the dump's run and the outcome's engine run and step.
func stateChange(o *frames.Record, er *events.Run) *events.Event {
	if er == nil || o.Via != "direct" || o.EngineRun == nil || o.Step == nil {
		return nil
	}
	for _, e := range er.Events {
		if !e.StepIs(*o.Step) {
			continue
		}
		if run, ok := e.Int("engine_run"); !ok || uint64(run) != *o.EngineRun {
			continue
		}
		switch {
		case e.Kind == "STATE", e.Kind == "ROUND_ENTER",
			e.Kind == "TIMER_ARM" && e.Str("timer") == events.TimerRound,
			e.Kind == "SEND" && e.Code() == events.CodePrepare:
			return e
		}
	}
	return nil
}

// describe names a state-changing record.
func describe(e *events.Event) string {
	v := ""
	if e.View != nil {
		v = " " + e.View.String()
	}
	if e.Kind == "SEND" {
		return "a PREPARE the node sent" + v
	}
	return e.Kind + v
}
