package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/spec/validators"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(rcPreparedCert{check.Base{ID: "sm.rc_prepared_cert", Reqs: []string{reqPreparedCert}, Kinds: []check.Kind{check.Frames}}})
}

const reqPreparedCert = "WBFT-SM-088"

// rcPreparedCert decides WBFT-SM-088 from frame dumps: a ROUND-CHANGE an
// honest node sends with a prepared pair carries the prepared block, whose
// hash is the prepared digest and whose number is the message's sequence,
// and a justification of exactly Q PREPAREs from different sources for the
// prepared round and the prepared digest.
//
// It reads the node's own sent ROUND-CHANGE frames with a prepared pair
// (a prepared round and a non-zero prepared digest, WBFT-MSG-030),
// recovering the signer as for WBFT-SM-090; one instance per message of a
// run. Any condition the message breaks fails it, including a block or a
// justification PREPARE that does not decode: the node signed and sent it.
// Q is quorum_size(|V(h)|) with the headers and the chain configuration,
// else the quorum of the node's QUORUM records of the sequence; without
// either the count is undecided (MISSING_DATA). A ROUND-CHANGE of a
// chain-bound signing domain is left out, as its signer is not recovered.
type rcPreparedCert struct{ check.Base }

func (c rcPreparedCert) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			seen := map[string]bool{}
			for _, r := range recs {
				if r.Type != "frame" || r.Dir != "out" || r.Payload == "" || seen[r.Payload] {
					continue
				}
				code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
				if err != nil || code != message.CodeRoundChange {
					continue
				}
				m := check.Decode(d, r, code, cache)
				if m == nil || !m.HasPreparedPair() || "0x"+hex.EncodeToString(m.Signer[:]) != r.Node {
					continue
				}
				seen[r.Payload] = true
				c.decide(in, d, r, m, out)
			}
		}
	}
	return nil
}

func (c rcPreparedCert) decide(in *check.Inputs, d *frames.Dump, r *frames.Record, m *message.Message, out check.Emitter) {
	what := fmt.Sprintf("ROUND-CHANGE for (%s, %s) prepared at round %s with digest 0x%x", m.Sequence, m.Round, m.PreparedRound, m.Digest)
	fail := func(msg string) { out.Emit(check.FrameInstance(reqPreparedCert, r, verdict.Fail, "", what+": "+msg)) }
	payload, err := d.Payload(r)
	if err != nil {
		out.Emit(check.FrameInstance(reqPreparedCert, r, verdict.CannotDecide, verdict.MissingData, what+": payload unreadable"))
		return
	}
	body, err := message.DecodeRoundChangeBody(payload)
	if err != nil {
		fail("its prepared block or justification does not decode: " + err.Error())
		return
	}
	if body.PreparedHeader == nil {
		fail("no prepared block")
		return
	}
	h, err := header.Decode(body.PreparedHeader)
	if err != nil {
		fail("the prepared block's header does not decode: " + err.Error())
		return
	}
	if digest := "0x" + hex.EncodeToString(m.Digest[:]); h.Hash() != digest {
		fail("the prepared block's hash is " + h.Hash())
		return
	}
	if h.Number.Cmp(m.Sequence) != 0 {
		fail("the prepared block's number is " + h.Number.String())
		return
	}
	sources := map[[20]byte]bool{}
	for i, raw := range body.Justification {
		p, err := message.Decode(message.CodePrepare, raw)
		switch {
		case err != nil:
			fail(fmt.Sprintf("justification PREPARE %d does not decode: %v", i, err))
			return
		case p.Round.Cmp(m.PreparedRound) != 0 || p.Digest != m.Digest:
			fail(fmt.Sprintf("justification PREPARE %d is for round %s with digest 0x%x", i, p.Round, p.Digest))
			return
		case sources[p.Signer]:
			fail(fmt.Sprintf("justification PREPARE %d repeats source 0x%x", i, p.Signer))
			return
		}
		sources[p.Signer] = true
	}
	q, how := quorumOf(in, r.Node, m.Sequence.String())
	if how == "" {
		out.Emit(check.FrameInstance(reqPreparedCert, r, verdict.CannotDecide, verdict.MissingData,
			fmt.Sprintf("%s: %d justification PREPAREs; Q unknown (no headers and no QUORUM record of the sequence)", what, len(body.Justification))))
		return
	}
	if uint64(len(body.Justification)) != q {
		fail(fmt.Sprintf("%d justification PREPAREs, Q = %d (%s)", len(body.Justification), q, how))
		return
	}
	out.Emit(check.FrameInstance(reqPreparedCert, r, verdict.Pass, "",
		fmt.Sprintf("%s: the prepared block and Q = %d PREPAREs of the pair (%s)", what, q, how)))
}

// quorumOf returns Q for sequence seq: quorum_size of the validator set
// with the headers and the chain configuration, else the quorum of the
// node's QUORUM records of the sequence; how is empty when neither gives
// it.
func quorumOf(in *check.Inputs, node, seq string) (uint64, string) {
	if in.Headers != nil && in.Config != nil {
		if n, err := strconv.ParseUint(seq, 10, 64); err == nil {
			if vs, err := in.Headers.Validators(n, in.Config); err == nil {
				return validators.QuorumSize(uint64(len(vs))), fmt.Sprintf("%d validators of the headers", len(vs))
			}
		}
	}
	if in.Events != nil {
		for _, run := range in.Events.Runs {
			if run.Node != node {
				continue
			}
			for _, e := range run.Events {
				if e.Kind == "QUORUM" && e.View != nil && e.View.Seq == seq {
					if q, ok := e.Int("quorum"); ok && q > 0 {
						return uint64(q), "the node's QUORUM record"
					}
				}
			}
		}
	}
	return 0, ""
}
