package sec

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(voteFields{check.Base{ID: "msg.prepare_fields", Reqs: []string{reqPrepareFields}, Kinds: []check.Kind{check.Frames, check.Events}},
		message.CodePrepare, "PREPARE"})
}

const reqPrepareFields = "WBFT-SM-040"

// voteFields decides the fields of the votes a node broadcasts, from its
// frame dump and its event stream of the same run. For PREPARE
// (WBFT-SM-040): broadcast_prepare sends sequence and round of the current
// view, digest = block_hash(current.preprepare.proposal) and prepare_seal =
// bls_sign(seal_data(header, uint32(round), PREPARE_SEAL)), signed with
// ECDSA.
//
// One message of the node's own sent votes of the code in a run (the
// signer recovered as for WBFT-SM-085), a message sent to several peers
// being one, gives two instances:
//
//   - fields: the message's SEND (by payload_sha256) must be in a step with
//     the node's PREPREPARE_ACCEPT (it broadcasts the PREPARE on accepting
//     the PRE-PREPARE), whose view and digest the message must carry. The
//     seal must have the structure of a compressed G2 point (96 bytes, the
//     compression flag set, the infinity flag clear: the point at infinity
//     fails verification, WBFT-CRYPTO-026). A BLS signature is
//     deterministic (WBFT-CRYPTO-025) and seal_data depends only on the
//     header, which the digest names, and uint32(round), so every vote of
//     the code the node signed with one digest and uint32(round) carries
//     one seal, across runs: a different seal fails. A message the run
//     holds only as another re-send (such as replay after a restart) is
//     undecided (OBSERVER_SCOPE, as for WBFT-SM-085), and so is one whose
//     SEND the event run lacks (MISSING_DATA).
//   - seal: whether the seal is bls_sign over seal_data is not verified
//     (BLS12-381 stays outside the inspector, which uses the standard
//     library only), so this instance is always OBSERVER_SCOPE; a node that
//     receives a bad seal records it (rows 16 and 19 of A-05 §16).
//
// The requirement is therefore at best partly decided, as WBFT-HDR-014 is.
type voteFields struct {
	check.Base
	code uint64
	name string
}

// ownVote is one vote the node signed and sent in a run.
type ownVote struct {
	first  *frames.Record
	m      *message.Message
	causes []string
}

func (c voteFields) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	runs := map[[2]string]*events.Run{}
	for _, r := range in.Events.Runs {
		if !r.FromLog {
			runs[[2]string{strings.ToLower(r.Node), r.ID}] = r
		}
	}
	seals := map[string][]byte{} // node/digest/uint32(round) -> the first seal
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			byPayload := map[string]*ownVote{}
			var votes []*ownVote
			for _, r := range recs {
				if r.Type != "frame" || r.Dir != "out" || r.Payload == "" || r.Code != "0x"+strconv.FormatUint(c.code, 16) {
					continue
				}
				m := check.Decode(d, r, c.code, cache)
				if m == nil || !strings.EqualFold("0x"+hex.EncodeToString(m.Signer[:]), r.Node) {
					continue
				}
				v := byPayload[r.Payload]
				if v == nil {
					v = &ownVote{first: r, m: m}
					byPayload[r.Payload] = v
					votes = append(votes, v)
				}
				if !slices.Contains(v.causes, r.Cause) {
					v.causes = append(v.causes, r.Cause)
				}
			}
			for _, v := range votes {
				c.decide(v, runs[[2]string{strings.ToLower(v.first.Node), v.first.Run}], seals, out)
			}
		}
	}
	return nil
}

func (c voteFields) decide(v *ownVote, er *events.Run, seals map[string][]byte, out check.Emitter) {
	m, r := v.m, v.first
	what := fmt.Sprintf("%s for (%s, %s) with digest 0x%x", c.name, m.Sequence, m.Round, m.Digest)
	scope := check.FrameInstance(c.Reqs[0], r, verdict.CannotDecide, verdict.ObserverScope, what+": the seal's BLS signature is not verified (BLS12-381 is outside the inspector)")
	scope.Key += ":seal"
	defer out.Emit(scope)
	emit := func(vd verdict.Verdict, reason verdict.Reason, msg string, more ...*events.Event) {
		i := check.FrameInstance(c.Reqs[0], r, vd, reason, what+": "+msg)
		for _, x := range more {
			i.Evidence = append(i.Evidence, check.Pointer(x))
		}
		out.Emit(i)
	}
	if bad := sealStructure(m.Seal); bad != "" {
		emit(verdict.Fail, "", "the seal "+bad)
		return
	}
	key := fmt.Sprintf("%s/%x/%d", strings.ToLower(r.Node), m.Digest, low64(m.Round)&0xffffffff)
	if first, ok := seals[key]; ok && !bytes.Equal(first, m.Seal) {
		emit(verdict.Fail, "", "another seal than an earlier vote of the node with the same digest and round, while BLS signatures are deterministic")
		return
	} else if !ok {
		seals[key] = m.Seal
	}
	if !slices.Contains(v.causes, "broadcast") {
		emit(verdict.CannotDecide, verdict.ObserverScope, "the run holds it only as a re-send ("+strings.Join(v.causes, ", ")+"), so it may have been signed in an earlier run")
		return
	}
	if er == nil {
		emit(verdict.CannotDecide, verdict.MissingData, "no event stream of the run")
		return
	}
	var send *events.Event
	idx := -1
	for k, x := range er.Events {
		if x.IsSend(int64(c.code), "broadcast") && strings.TrimPrefix(strings.ToLower(x.Str("payload_sha256")), "0x") == r.Payload {
			send, idx = x, k
			break
		}
	}
	if send == nil || send.Step == nil {
		emit(verdict.CannotDecide, verdict.MissingData, "the event run holds no SEND of it")
		return
	}
	engine, _ := send.Int("engine_run")
	step := check.StepOf(er, idx)
	_, accept := step.Find(-1, func(x *events.Event) bool {
		run, _ := x.Int("engine_run")
		return x.Kind == "PREPREPARE_ACCEPT" && run == engine
	})
	if accept == nil {
		emit(verdict.Fail, "", fmt.Sprintf("sent in step %d, which accepted no PRE-PREPARE", *send.Step), send)
		return
	}
	switch {
	case accept.View == nil || accept.View.Seq != m.Sequence.String() || accept.View.Round != m.Round.String():
		emit(verdict.Fail, "", fmt.Sprintf("sent in the step that accepted the PRE-PREPARE of %s", accept.View), send, accept)
	case !strings.EqualFold(accept.Str("digest"), "0x"+hex.EncodeToString(m.Digest[:])):
		emit(verdict.Fail, "", "the accepted PRE-PREPARE has digest "+accept.Str("digest"), send, accept)
	default:
		emit(verdict.Pass, "", "the view and digest of the PRE-PREPARE accepted in the step, a seal of compressed G2 structure", send, accept)
	}
}

// sealStructure says how a seal is not a compressed G2 point other than
// the point at infinity (WBFT-CRYPTO-022, WBFT-CRYPTO-056: 96 bytes, the
// compression flag, bit 7 of byte 0, set, and the infinity flag, bit 6,
// clear), or is empty. It does not check that the point is on the curve.
func sealStructure(seal []byte) string {
	switch {
	case len(seal) != 96:
		return fmt.Sprintf("has %d bytes, not 96", len(seal))
	case seal[0]&0x80 == 0:
		return "has the compression flag clear"
	case seal[0]&0x40 != 0:
		return "is the point at infinity"
	}
	return ""
}
