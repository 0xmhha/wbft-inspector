package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(digestConsistency{check.Base{ID: "sm.digest_consistency", Reqs: []string{reqDigestConsistency},
		Kinds: []check.Kind{check.Frames, check.Events}}})
}

const reqDigestConsistency = "WBFT-SM-085"

// digestConsistency decides WBFT-SM-085 from a node's frame dump and its
// event stream of the same run: every PRE-PREPARE an honest node sends has
// proposal.number == sequence, and every PREPARE and COMMIT it sends for a
// view carries the block hash of the proposal of the PRE-PREPARE it
// accepted for that view.
//
// It reads the node's own sent PRE-PREPARE, PREPARE and COMMIT frames,
// recovering the signer as for WBFT-SM-083 (a relay carries another
// validator's message). One instance per message of a run, a message sent
// to several peers being one:
//
//   - a PRE-PREPARE passes when the number of its proposal header is its
//     sequence and fails otherwise. One without a proposal, or whose
//     header does not decode, is left out;
//   - a PREPARE or COMMIT is compared with the digests of the node's
//     PREPREPARE_ACCEPT records of its view in the event run of the same
//     node and run id. The digest of one of them passes. Another digest
//     fails when a frame of the message has the cause broadcast; when the
//     run holds the message only as another re-send (such as replay after
//     a restart), or the dump records no send cause, it may have been
//     signed in an earlier run, whose accepted proposal can differ
//     (WBFT-SM-007), and the instance is undecided (OBSERVER_SCOPE). A
//     vote whose view has no PREPREPARE_ACCEPT in the
//     run (a view restored from the write-ahead log, or records the writer
//     lost), or whose dump run has no event run, is undecided
//     (MISSING_DATA).
//
// The digest of the accepted proposal is the one the node recorded; the
// accepted PRE-PREPARE itself may be the node's own, which it delivers to
// itself without a frame.
type digestConsistency struct{ check.Base }

func (c digestConsistency) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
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
			c.run(d, recs, runs[[2]string{strings.ToLower(recs[0].Node), recs[0].Run}], cache, out)
		}
	}
	return nil
}

// ownSent is one message the node signed and sent in a run.
type ownSent struct {
	first  *frames.Record
	m      *message.Message
	causes []string
}

func (c digestConsistency) run(d *frames.Dump, recs []*frames.Record, er *events.Run, cache map[string]*message.Message, out check.Emitter) {
	byPayload := map[string]*ownSent{}
	var order []*ownSent
	for _, r := range recs {
		if r.Type != "frame" || r.Dir != "out" || r.Payload == "" {
			continue
		}
		code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
		if err != nil || codeNames[code] == "" {
			continue
		}
		m := check.Decode(d, r, code, cache)
		if m == nil || !strings.EqualFold("0x"+hex.EncodeToString(m.Signer[:]), r.Node) {
			continue
		}
		s := byPayload[r.Code+"/"+r.Payload]
		if s == nil {
			s = &ownSent{first: r, m: m}
			byPayload[r.Code+"/"+r.Payload] = s
			order = append(order, s)
		}
		if !slices.Contains(s.causes, r.Cause) {
			s.causes = append(s.causes, r.Cause)
		}
	}
	accepted := map[events.View][]*events.Event{}
	if er != nil {
		for _, e := range er.Events {
			if e.Kind == "PREPREPARE_ACCEPT" && e.View != nil {
				accepted[*e.View] = append(accepted[*e.View], e)
			}
		}
	}
	for _, s := range order {
		if s.m.Code == message.CodePreprepare {
			c.preprepare(s, out)
			continue
		}
		c.vote(s, er, accepted, out)
	}
}

// preprepare decides proposal.number == sequence for an own PRE-PREPARE.
func (c digestConsistency) preprepare(s *ownSent, out check.Emitter) {
	if s.m.Header == nil {
		return
	}
	h, err := header.Decode(s.m.Header)
	if err != nil {
		return
	}
	msg := fmt.Sprintf("PRE-PREPARE for (%s, %s) with a proposal of number %s", s.m.Sequence, s.m.Round, h.Number)
	if h.Number.Cmp(s.m.Sequence) != 0 {
		out.Emit(check.FrameInstance(reqDigestConsistency, s.first, verdict.Fail, "", msg+": the number is not the sequence"))
		return
	}
	out.Emit(check.FrameInstance(reqDigestConsistency, s.first, verdict.Pass, "", msg))
}

// vote decides the digest of an own PREPARE or COMMIT against the
// proposals the node accepted for its view in the run.
func (c digestConsistency) vote(s *ownSent, er *events.Run, accepted map[events.View][]*events.Event, out check.Emitter) {
	view := events.View{Seq: s.m.Sequence.String(), Round: s.m.Round.String()}
	digest := "0x" + hex.EncodeToString(s.m.Digest[:])
	msg := fmt.Sprintf("%s for %s with digest %s", codeNames[s.m.Code], view.String(), digest)
	if er == nil {
		out.Emit(check.FrameInstance(reqDigestConsistency, s.first, verdict.CannotDecide, verdict.MissingData,
			msg+"; no event stream of this run to find the accepted PRE-PREPARE in"))
		return
	}
	acc := accepted[view]
	if len(acc) == 0 {
		out.Emit(check.FrameInstance(reqDigestConsistency, s.first, verdict.CannotDecide, verdict.MissingData,
			msg+"; the event stream of this run records no PRE-PREPARE the node accepted for the view"))
		return
	}
	for _, e := range acc {
		if strings.EqualFold(e.Str("digest"), digest) {
			inst := check.FrameInstance(reqDigestConsistency, s.first, verdict.Pass, "", msg+", the proposal the node accepted")
			inst.Evidence = append(inst.Evidence, check.Pointer(e))
			out.Emit(inst)
			return
		}
	}
	msg += fmt.Sprintf(", while the node accepted the proposal %s", acc[0].Str("digest"))
	v, reason := verdict.Fail, verdict.Reason("")
	switch {
	case slices.Contains(s.causes, "broadcast"):
		msg += ", sent with cause broadcast"
	case slices.Equal(s.causes, []string{""}):
		v, reason, msg = verdict.CannotDecide, verdict.ObserverScope, msg+"; the dump records no send cause, so the message may be a re-send signed in an earlier run"
	default:
		v, reason, msg = verdict.CannotDecide, verdict.ObserverScope, msg+"; the run holds the message only as a re-send (cause "+
			strings.Join(s.causes, ", ")+"), which may have been signed in an earlier run"
	}
	inst := check.FrameInstance(reqDigestConsistency, s.first, v, reason, msg)
	inst.Evidence = append(inst.Evidence, check.Pointer(acc[0]))
	out.Emit(inst)
}
