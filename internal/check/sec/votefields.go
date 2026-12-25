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
	check.Register(voteFields{check.Base{ID: "msg.commit_fields", Reqs: []string{reqCommitFields}, Kinds: []check.Kind{check.Frames, check.Events}},
		message.CodeCommit, "COMMIT"})
}

const (
	reqPrepareFields = "WBFT-SM-040"
	reqCommitFields  = "WBFT-SM-044"
)

// voteFields decides the fields of the votes a node broadcasts, from its
// frame dump and its event stream of the same run. For PREPARE
// (WBFT-SM-040): broadcast_prepare sends sequence and round of the current
// view, digest = block_hash(current.preprepare.proposal) and prepare_seal =
// bls_sign(seal_data(header, uint32(round), PREPARE_SEAL)), signed with
// ECDSA. For COMMIT (WBFT-SM-044): broadcast_commit sends the same fields
// with commit_seal over COMMIT_SEAL.
//
// One message of the node's own sent votes of the code in a run (the
// signer recovered as for WBFT-SM-085), a message sent to several peers
// being one, gives two instances:
//
//   - fields: the message's SEND (by payload_sha256) must be in a step with
//     the node's PREPREPARE_ACCEPT (it broadcasts the PREPARE on accepting
//     the PRE-PREPARE), whose view and digest the message must carry; a
//     COMMIT's SEND must be in a step with the node's STATE to Prepared
//     (it broadcasts the COMMIT on reaching Prepared), and carry that view
//     and the digest of the view's last PREPREPARE_ACCEPT in the engine run
//     (without one, a view resumed from the write-ahead log, MISSING_DATA). The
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
	sends := map[*events.Run]map[string]int{} // per run, the payload hash of a broadcast vote -> its first SEND
	seals := map[string][]byte{}              // node/digest/uint32(round) -> the first seal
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
				er := runs[[2]string{strings.ToLower(v.first.Node), v.first.Run}]
				if er != nil && sends[er] == nil {
					sends[er] = c.broadcasts(er)
				}
				c.decide(v, er, sends[er], seals, out)
			}
		}
	}
	return nil
}

// broadcasts indexes the first SEND of each vote that the run broadcast by
// its payload hash. A run holds many times more events than votes, so the
// search is done once per run and not once per vote.
func (c voteFields) broadcasts(er *events.Run) map[string]int {
	out := map[string]int{}
	for k, x := range er.Events {
		if !x.IsSend(int64(c.code), "broadcast") {
			continue
		}
		sum := strings.TrimPrefix(strings.ToLower(x.Str("payload_sha256")), "0x")
		if _, ok := out[sum]; !ok {
			out[sum] = k
		}
	}
	return out
}

func (c voteFields) decide(v *ownVote, er *events.Run, sends map[string]int, seals map[string][]byte, out check.Emitter) {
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
	idx, ok := sends[r.Payload]
	if !ok || er.Events[idx].Step == nil {
		emit(verdict.CannotDecide, verdict.MissingData, "the event run holds no SEND of it")
		return
	}
	send := er.Events[idx]
	engine, _ := send.Int("engine_run")
	step := check.StepOf(er, idx)
	inRun := func(x *events.Event) bool { run, _ := x.Int("engine_run"); return run == engine }
	var view *events.View
	var accept *events.Event
	if c.code == message.CodePrepare {
		if _, accept = step.Find(-1, func(x *events.Event) bool { return x.Kind == "PREPREPARE_ACCEPT" && inRun(x) }); accept == nil {
			emit(verdict.Fail, "", fmt.Sprintf("sent in step %d, which accepted no PRE-PREPARE", *send.Step), send)
			return
		}
		view = accept.View
	} else {
		_, prepared := step.Find(-1, func(x *events.Event) bool { return x.Kind == "STATE" && x.Str("to") == "Prepared" && inRun(x) })
		if prepared == nil || prepared.View == nil {
			emit(verdict.Fail, "", fmt.Sprintf("sent in step %d, which did not reach Prepared", *send.Step), send)
			return
		}
		view = prepared.View
		for k := idx; k >= 0 && accept == nil; k-- {
			if x := er.Events[k]; x.Kind == "PREPREPARE_ACCEPT" && inRun(x) && x.View != nil && x.View.Equal(view) {
				accept = x
			}
		}
		if accept == nil {
			emit(verdict.CannotDecide, verdict.MissingData, "the engine run accepted no PRE-PREPARE of "+view.String()+", the view it reached Prepared in (a view resumed from the write-ahead log)", send, prepared)
			return
		}
	}
	switch {
	case view == nil || view.Seq != m.Sequence.String() || view.Round != m.Round.String():
		emit(verdict.Fail, "", fmt.Sprintf("sent in a step of the view %s", view), send, accept)
	case !strings.EqualFold(accept.Str("digest"), "0x"+hex.EncodeToString(m.Digest[:])):
		emit(verdict.Fail, "", "the accepted PRE-PREPARE has digest "+accept.Str("digest"), send, accept)
	default:
		emit(verdict.Pass, "", "the view and digest of the step's PRE-PREPARE, a seal of compressed G2 structure", send, accept)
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
