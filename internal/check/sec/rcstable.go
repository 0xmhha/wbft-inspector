package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(rcPreparedStable{check.Base{ID: "sm.rc_prepared_stable", Reqs: []string{reqPreparedStable}, Kinds: []check.Kind{check.Frames}}})
}

const reqPreparedStable = "WBFT-SM-087"

// rcPreparedStable decides WBFT-SM-087 from frame dumps: all ROUND-CHANGEs
// an honest node sends for one view (h, r) carry the same (prepared_round,
// prepared_digest), except that
//   - a node whose finalize failed in round r may later send (h, r) with
//     prepared_round == r from its retry timer, and the races of
//     WBFT-SM-081 may do the same;
//   - a ROUND-CHANGE of the late-timeout CATCH_UP case, or of a retry
//     queued in the previous sequence (WBFT-SM-081), carries no pair even
//     if a later one for the view has a pair;
//   - the bad-block rule may remove the pair between two ROUND-CHANGEs.
//
// It reads the node's own sent ROUND-CHANGE frames (signer recovered as
// for WBFT-SM-083), one instance per run and view, in the order the
// messages were first sent. A pair with prepared_round == r whose frames
// all have the cause retry is the first exception, and a message without a
// pair before any pair is the second. Two other different pairs fail: two
// pairs below the round, or one of them with prepared_round == r sent with
// the cause broadcast. A pair followed by a message without one is
// undecided (OBSERVER_SCOPE): the bad-block rule may have removed it, and
// the frames do not show whether it did. Runs are judged apart, since a
// restart may lose the lock. A ROUND-CHANGE signed in a chain-bound
// signing domain is left out.
type rcPreparedStable struct{ check.Base }

func (c rcPreparedStable) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			c.run(d, recs, cache, out)
		}
	}
	return nil
}

func (c rcPreparedStable) run(d *frames.Dump, recs []*frames.Record, cache map[string]*message.Message, out check.Emitter) {
	type sent struct {
		first  *frames.Record
		m      *message.Message
		causes []string
	}
	type view struct{ seq, round string }
	byView := map[view][]*sent{}
	byPayload := map[string]*sent{}
	var order []view
	for _, r := range recs {
		if r.Type != "frame" || r.Dir != "out" || r.Payload == "" {
			continue
		}
		code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
		if err != nil || code != message.CodeRoundChange {
			continue
		}
		m := check.Decode(d, r, code, cache)
		if m == nil || "0x"+hex.EncodeToString(m.Signer[:]) != r.Node {
			continue
		}
		s := byPayload[r.Payload]
		if s == nil {
			s = &sent{first: r, m: m}
			byPayload[r.Payload] = s
			v := view{m.Sequence.String(), m.Round.String()}
			if byView[v] == nil {
				order = append(order, v)
			}
			byView[v] = append(byView[v], s)
		}
		if !slices.Contains(s.causes, r.Cause) {
			s.causes = append(s.causes, r.Cause)
		}
	}
	pair := func(m *message.Message) string {
		if m.PreparedRound == nil {
			return "none"
		}
		return fmt.Sprintf("(%s, 0x%s)", m.PreparedRound, hex.EncodeToString(m.Digest[:]))
	}
	for _, v := range order {
		msgs := byView[v]
		first := msgs[0].first
		var kept []*sent // messages whose pair the exceptions do not cover
		var removed *sent
		seenPair := false
		for _, s := range msgs {
			switch m := s.m; {
			case m.PreparedRound == nil:
				if seenPair && removed == nil {
					removed = s
				}
				continue
			case m.PreparedRound.Cmp(m.Round) == 0 && !slices.Contains(s.causes, "broadcast"):
				// From the retry timer: after a failed finalize or a race.
			default:
				kept = append(kept, s)
			}
			seenPair = true
		}
		var other *sent
		for _, s := range kept[min(1, len(kept)):] {
			if pair(s.m) != pair(kept[0].m) {
				other = s
				break
			}
		}
		switch {
		case other != nil:
			inst := check.FrameInstance(reqPreparedStable, first, verdict.Fail, "",
				fmt.Sprintf("the node sent ROUND-CHANGEs for (%s, %s) with the prepared pairs %s and %s", v.seq, v.round, pair(kept[0].m), pair(other.m)))
			inst.Evidence = append(inst.Evidence, check.FramePointer(other.first))
			out.Emit(inst)
		case removed != nil:
			inst := check.FrameInstance(reqPreparedStable, first, verdict.CannotDecide, verdict.ObserverScope,
				fmt.Sprintf("the node sent a ROUND-CHANGE for (%s, %s) without the prepared pair it had sent before; the bad-block rule may have removed it", v.seq, v.round))
			inst.Evidence = append(inst.Evidence, check.FramePointer(removed.first))
			out.Emit(inst)
		default:
			pairs := []string{}
			for _, s := range msgs {
				if p := pair(s.m); !slices.Contains(pairs, p) {
					pairs = append(pairs, p)
				}
			}
			out.Emit(check.FrameInstance(reqPreparedStable, first, verdict.Pass, "",
				fmt.Sprintf("the node sent %d ROUND-CHANGEs for (%s, %s) with the prepared pairs %s", len(msgs), v.seq, v.round, strings.Join(pairs, ", "))))
		}
	}
}
