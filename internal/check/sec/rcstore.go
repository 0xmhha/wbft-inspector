package sec

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(rcStoreRules{check.Base{ID: "sm.rc_store_rules", Reqs: []string{reqRCStoreRules}, Kinds: []check.Kind{check.Frames}}})
}

const reqRCStoreRules = "WBFT-SM-054"

// Rows of the message-handling outcome table (A-05 §16) of a processed
// ROUND-CHANGE: rejected for a prepared block of another sequence, and the
// last of the rows that store it (24 to 28).
const (
	rowRoundChangeRejected = 23
	rowRoundChangeStoredTo = 28
)

// rcStoreRules decides WBFT-SM-054 from frame dumps: a ROUND-CHANGE
// classified PROCESS that carries a prepared round, a prepared block and a
// non-empty justification is rejected with ERR without being stored when
// the block's number is not the current sequence (or its hash is not the
// prepared digest, which the decoder of A-03 already rejects); every other
// one is stored.
//
// One instance per received ROUND-CHANGE the node processed (outcome check
// PROCESS, rows 23 to 28). PROCESS means the message is for the node's
// current sequence, so the message's sequence is current.view.sequence.
// The prepared round, block and justification are read as sent
// (message.Decode, message.DecodeRoundChangeBody); the recovered signer is
// not used, so a message of a chain-bound signing domain is judged too. The instance passes when
// the node rejected (row 23) exactly the messages the rule rejects and
// stored (rows 24 to 28) the others, and fails otherwise. A message the
// node processed but the inspector does not decode is undecided
// (INCONSISTENT_INPUT).
type rcStoreRules struct{ check.Base }

func (c rcStoreRules) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	for _, d := range in.Frames {
		for _, recs := range check.FrameRuns(d) {
			received := map[uint64]*frames.Record{}
			for _, r := range recs {
				if r.Type == "frame" && r.Dir == "in" && r.Code == "0x15" && r.Payload != "" {
					received[r.Seq] = r
				}
			}
			for _, o := range recs {
				if o.Type != "outcome" || o.Of == nil || o.Row == nil || o.Check != "PROCESS" ||
					*o.Row < rowRoundChangeRejected || *o.Row > rowRoundChangeStoredTo || received[*o.Of] == nil {
					continue
				}
				c.decide(d, received[*o.Of], o, out)
			}
		}
	}
	return nil
}

func (c rcStoreRules) decide(d *frames.Dump, f, o *frames.Record, out check.Emitter) {
	row := *o.Row
	emit := func(v verdict.Verdict, reason verdict.Reason, msg string) {
		i := check.FrameInstance(reqRCStoreRules, o, v, reason, msg)
		i.Evidence = append(i.Evidence, check.FramePointer(f))
		out.Emit(i)
	}
	did := "stored"
	if row == rowRoundChangeRejected {
		did = "rejected"
	}
	payload, err := d.Payload(f)
	if err != nil {
		emit(verdict.CannotDecide, verdict.MissingData, "received ROUND-CHANGE: payload unreadable")
		return
	}
	m, err := message.Decode(message.CodeRoundChange, payload)
	if err != nil {
		emit(verdict.CannotDecide, verdict.InconsistentInput, "received ROUND-CHANGE "+did+" by the node, which the inspector does not decode: "+err.Error())
		return
	}
	seq, pr, digest := m.Sequence, m.PreparedRound, m.Digest
	what := fmt.Sprintf("received ROUND-CHANGE for (%s, %s), %s (row %d)", seq, m.Round, did, row)
	body, err := message.DecodeRoundChangeBody(payload)
	if err != nil {
		emit(verdict.CannotDecide, verdict.InconsistentInput, what+", whose prepared block or justification the inspector does not decode: "+err.Error())
		return
	}
	reject, why := false, "it carries no prepared round, block and justification together"
	if pr != nil && body.PreparedHeader != nil && len(body.Justification) > 0 {
		h, err := header.Decode(body.PreparedHeader)
		if err != nil {
			emit(verdict.CannotDecide, verdict.InconsistentInput, what+", whose prepared block's header the inspector does not decode: "+err.Error())
			return
		}
		switch {
		case h.Number.Cmp(seq) != 0:
			reject, why = true, fmt.Sprintf("its prepared block is number %s, not the sequence", h.Number)
		case h.Hash() != "0x"+hex.EncodeToString(digest[:]):
			reject, why = true, "its prepared block's hash "+h.Hash()+" is not the prepared digest"
		default:
			why = fmt.Sprintf("its prepared block %s is number %s with %d justification PREPAREs", h.Hash(), h.Number, len(body.Justification))
		}
	}
	switch {
	case reject == (row == rowRoundChangeRejected):
		emit(verdict.Pass, "", what+": "+why)
	case reject:
		emit(verdict.Fail, "", what+", but "+why+", so it must be rejected without being stored")
	default:
		emit(verdict.Fail, "", what+", but "+why+", so it must be stored")
	}
}
