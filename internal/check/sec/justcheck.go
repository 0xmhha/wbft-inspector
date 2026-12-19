package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/rejections"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/justify"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(justificationCheck{check.Base{ID: "sm.justification_check", Reqs: []string{reqJustificationCheck}, Kinds: []check.Kind{check.Frames}}})
}

const reqJustificationCheck = "WBFT-SM-062"

// Rows of the message-handling outcome table (A-05 §16) of a processed
// PRE-PREPARE: rejected, deferred as a proposal from the future, accepted.
const (
	rowPreprepareRejected = 13
	rowPreprepareFuture   = 14
	rowPreprepareAccepted = 15
)

// justificationCheck decides WBFT-SM-062 from frame dumps: the receiver of
// a PRE-PREPARE with round > 0 applies is_justified with target_view =
// m.view and Q of its current validator set (WBFT-SM-037), and the sender
// applies it with target_view = current.view before sending (WBFT-SM-059).
//
// is_justified is computed as for WBFT-SM-084 (the inspector's model over
// the proposal's block hash, the message's view and the sources recovered
// from the justification), with Q = quorum_size(|V(h)|) from the headers
// and the chain configuration, else the quorum of the node's QUORUM
// records of the sequence (the node's own value, which the message says).
//
//   - Receiver: one instance per received PRE-PREPARE of round > 0 the
//     node processed (outcome check PROCESS, rows 13 to 15). A message that
//     is not justified fails when the node accepted it (row 15) or deferred
//     it as a proposal from the future (row 14, a check after
//     is_justified), and passes when it rejected it (row 13). A justified
//     message passes when the node accepted or deferred it. A justified
//     message the node rejected passes when the inspector finds an earlier
//     check that fails (with the headers, a sender other than the view's
//     proposer; a proposal number other than the sequence in its low 64
//     bits) or a rejection record of its proposal (--rejections, path
//     preprepare) in the run, and is otherwise undecided: OBSERVER_SCOPE,
//     or MISSING_DATA when the proposer is unknown.
//   - Sender: one instance per own sent PRE-PREPARE of round > 0 of a run,
//     a message sent to several peers being one: it fails when it is not
//     justified for its own view, and passes otherwise.
//
// A justification ROUND-CHANGE whose source is not known (not recovered,
// or, with the headers, outside V(h): a chain-bound signing domain) leaves
// the instance undecided (OBSERVER_SCOPE). An own message whose
// justification does not decode fails; a processed one the inspector does
// not decode is undecided (INCONSISTENT_INPUT).
type justificationCheck struct{ check.Base }

func (c justificationCheck) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	byNode := map[string][]*rejections.Record{}
	for _, s := range in.Rejections {
		for _, r := range s.Records {
			if r.Path == "preprepare" {
				byNode[strings.ToLower(r.Node)] = append(byNode[strings.ToLower(r.Node)], r)
			}
		}
	}
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			if len(recs) > 0 {
				c.run(in, d, recs, byNode[strings.ToLower(recs[0].Node)], cache, out)
			}
		}
	}
	return nil
}

func (c justificationCheck) run(in *check.Inputs, d *frames.Dump, recs []*frames.Record, rejs []*rejections.Record, cache map[string]*message.Message, out check.Emitter) {
	received := map[uint64]*frames.Record{}
	sent := map[string]bool{}
	for _, r := range recs {
		if r.Type != "frame" || r.Code != "0x12" || r.Payload == "" {
			continue
		}
		switch r.Dir {
		case "in":
			received[r.Seq] = r
		case "out":
			m := check.Decode(d, r, message.CodePreprepare, cache)
			if sent[r.Payload] || m == nil || m.Round.Sign() == 0 || !strings.EqualFold("0x"+hex.EncodeToString(m.Signer[:]), r.Node) {
				continue
			}
			sent[r.Payload] = true
			c.sender(in, d, r, m, out)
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
		m := check.Decode(d, f, message.CodePreprepare, cache)
		if m == nil || m.Round.Sign() == 0 {
			continue
		}
		c.receiver(in, d, f, o, m, inRun, out)
	}
}

// sender decides an own PRE-PREPARE: it is justified for its own view.
func (c justificationCheck) sender(in *check.Inputs, d *frames.Dump, r *frames.Record, m *message.Message, out check.Emitter) {
	what := fmt.Sprintf("sent PRE-PREPARE for (%s, %s)", m.Sequence, m.Round)
	emit := func(v verdict.Verdict, reason verdict.Reason, msg string) {
		out.Emit(check.FrameInstance(reqJustificationCheck, r, v, reason, what+": "+msg))
	}
	payload, err := d.Payload(r)
	if err != nil {
		emit(verdict.CannotDecide, verdict.MissingData, "payload unreadable")
		return
	}
	j, bad := readJustification(m, payload)
	if bad != "" {
		emit(verdict.Fail, "", bad)
		return
	}
	if scope := j.unrecovered(viewProposer(in, m.Sequence, m.Round).validators); scope != "" {
		emit(verdict.CannotDecide, verdict.ObserverScope, scope)
		return
	}
	q, how := quorumOf(in, r.Node, m.Sequence.String())
	if how == "" {
		emit(verdict.CannotDecide, verdict.MissingData, j.String()+"; Q unknown (no headers and no QUORUM record of the sequence)")
		return
	}
	if !justify.IsJustified(j.proposal, j.view, j.rcs, j.ps, q) {
		emit(verdict.Fail, "", fmt.Sprintf("not justified for its view: %s, Q = %d (%s)", j, q, how))
		return
	}
	emit(verdict.Pass, "", fmt.Sprintf("justified for its view: %s, Q = %d (%s)", j, q, how))
}

// receiver decides a received PRE-PREPARE f the node processed with
// outcome o.
func (c justificationCheck) receiver(in *check.Inputs, d *frames.Dump, f, o *frames.Record, m *message.Message, rejs []*rejections.Record, out check.Emitter) {
	signer := "0x" + hex.EncodeToString(m.Signer[:])
	row := *o.Row
	what := fmt.Sprintf("received PRE-PREPARE for (%s, %s) signed by %s, %s (row %d)", m.Sequence, m.Round, signer, rowName(row), row)
	emit := func(v verdict.Verdict, reason verdict.Reason, msg string) {
		i := check.FrameInstance(reqJustificationCheck, o, v, reason, what+": "+msg)
		i.Evidence = append(i.Evidence, check.FramePointer(f))
		out.Emit(i)
	}
	payload, err := d.Payload(f)
	if err != nil {
		emit(verdict.CannotDecide, verdict.MissingData, "payload unreadable")
		return
	}
	vp := viewProposer(in, m.Sequence, m.Round)
	if row == rowPreprepareRejected {
		if vp.why == "" && !strings.EqualFold(vp.proposer, signer) {
			emit(verdict.Pass, "", fmt.Sprintf("the sender is not the proposer %s (%s), an earlier check", vp.proposer, vp.how))
			return
		}
		if n := proposalNumber(m); n != nil && low64(n) != low64(m.Sequence) {
			emit(verdict.Pass, "", "the proposal's number "+n.String()+" is not the sequence, an earlier check")
			return
		}
	}
	j, bad := readJustification(m, payload)
	if bad != "" {
		emit(verdict.CannotDecide, verdict.InconsistentInput, "the node processed it, but "+bad)
		return
	}
	if scope := j.unrecovered(vp.validators); scope != "" {
		emit(verdict.CannotDecide, verdict.ObserverScope, scope)
		return
	}
	q, how := quorumOf(in, o.Node, m.Sequence.String())
	if how == "" {
		emit(verdict.CannotDecide, verdict.MissingData, j.String()+"; Q unknown (no headers and no QUORUM record of the sequence)")
		return
	}
	justified := justify.IsJustified(j.proposal, j.view, j.rcs, j.ps, q)
	state := fmt.Sprintf("%s, Q = %d (%s)", j, q, how)
	switch {
	case !justified && row != rowPreprepareRejected:
		emit(verdict.Fail, "", "is_justified is false: "+state)
	case !justified:
		emit(verdict.Pass, "", "is_justified is false: "+state)
	case row != rowPreprepareRejected:
		emit(verdict.Pass, "", "justified: "+state)
	default:
		hash := "0x" + hex.EncodeToString(j.proposal[:])
		for _, x := range rejs {
			if strings.EqualFold(x.Hash, hash) {
				i := check.FrameInstance(reqJustificationCheck, o, verdict.Pass, "", what+": justified, and the node rejected the proposal ("+check.RejectionCause(x)+")")
				i.Evidence = append(i.Evidence, check.FramePointer(f), check.RejectionPointer(x))
				out.Emit(i)
				return
			}
		}
		if vp.why != "" {
			emit(verdict.CannotDecide, vp.reason, "justified ("+state+"), and no record shows why the node rejected it; the proposer of the view is unknown: "+vp.why)
			return
		}
		emit(verdict.CannotDecide, verdict.ObserverScope, "justified ("+state+"), and no record shows why the node rejected it (the proposal's validation is not observed)")
	}
}

// proposalNumber returns the number of a PRE-PREPARE's proposal header,
// or nil when it has none or it does not decode.
func proposalNumber(m *message.Message) *big.Int {
	if m.Header == nil {
		return nil
	}
	h, err := header.Decode(m.Header)
	if err != nil {
		return nil
	}
	return h.Number
}

// low64 is the value modulo 2^64 (uint64 of a big integer).
func low64(n *big.Int) uint64 {
	return new(big.Int).And(n, new(big.Int).SetUint64(^uint64(0))).Uint64()
}

// rowName names a row of a processed PRE-PREPARE.
func rowName(row int64) string {
	switch row {
	case rowPreprepareRejected:
		return "rejected"
	case rowPreprepareFuture:
		return "deferred as a proposal from the future"
	}
	return "accepted"
}
