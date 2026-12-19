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
	check.Register(rcPreparedRound{check.Base{ID: "sm.rc_prepared_round_lt", Reqs: []string{reqPreparedRound}, Kinds: []check.Kind{check.Frames}}})
}

const reqPreparedRound = "WBFT-SM-090"

// rcPreparedRound decides WBFT-SM-090 from frame dumps: a ROUND-CHANGE an
// honest node sends has prepared_round < round, except that one sent from
// the retry timer may have prepared_round == round (after a failed
// finalize, or after a stale retry timeout re-armed the retry timer and the
// node then reached Prepared in that round).
//
// It reads the node's own sent ROUND-CHANGE frames with a prepared pair,
// recovering the signer from the payload as for WBFT-SM-083 (a relay
// carries another validator's message). One instance per message of a run,
// a message sent to several peers being one: prepared_round < round passes
// and prepared_round > round fails. For prepared_round == round the cause of
// the frames tells the path: one sent with cause broadcast was not made by
// the retry timer and fails; one sent only with cause retry passes; one the
// run holds only as another re-send (such as replay after a restart) is
// undecided (OBSERVER_SCOPE). A ROUND-CHANGE without a prepared pair is
// left out, and so is one signed in a chain-bound signing domain, whose
// signer this build does not recover.
type rcPreparedRound struct{ check.Base }

func (c rcPreparedRound) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			c.run(d, recs, cache, out)
		}
	}
	return nil
}

func (c rcPreparedRound) run(d *frames.Dump, recs []*frames.Record, cache map[string]*message.Message, out check.Emitter) {
	type sent struct {
		first  *frames.Record
		m      *message.Message
		causes []string
	}
	byPayload := map[string]*sent{}
	var order []*sent
	for _, r := range recs {
		if r.Type != "frame" || r.Dir != "out" || r.Payload == "" {
			continue
		}
		code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
		if err != nil || code != message.CodeRoundChange {
			continue
		}
		m := check.Decode(d, r, code, cache)
		if m == nil || m.PreparedRound == nil || "0x"+hex.EncodeToString(m.Signer[:]) != r.Node {
			continue
		}
		s := byPayload[r.Payload]
		if s == nil {
			s = &sent{first: r, m: m}
			byPayload[r.Payload] = s
			order = append(order, s)
		}
		if !slices.Contains(s.causes, r.Cause) {
			s.causes = append(s.causes, r.Cause)
		}
	}
	for _, s := range order {
		pr, round := s.m.PreparedRound, s.m.Round
		msg := fmt.Sprintf("ROUND-CHANGE for (%s, %s) with prepared_round %s, sent with cause %s", s.m.Sequence, round, pr, strings.Join(s.causes, ", "))
		v, reason := verdict.Pass, verdict.Reason("")
		switch cmp := pr.Cmp(round); {
		case cmp < 0:
		case cmp > 0:
			v = verdict.Fail
		case slices.Contains(s.causes, "broadcast"):
			v, msg = verdict.Fail, msg+": prepared_round == round outside the retry timer"
		case slices.Contains(s.causes, "retry"):
			msg += ": prepared_round == round from the retry timer"
		default:
			v, reason, msg = verdict.CannotDecide, verdict.ObserverScope, msg+": prepared_round == round, and the run holds no send that shows whether the retry timer made it"
		}
		out.Emit(check.FrameInstance(reqPreparedRound, s.first, v, reason, msg))
	}
}
