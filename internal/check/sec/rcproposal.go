package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/justify"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/spec/validators"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(rcProposalJustified{check.Base{ID: "sm.rc_proposal_justified", Reqs: []string{reqProposalJustified}, Kinds: []check.Kind{check.Frames}}})
}

const reqProposalJustified = "WBFT-SM-084"

// rcProposalJustified decides WBFT-SM-084 from frame dumps: every
// PRE-PREPARE with round > 0 an honest node sends is signed by the
// proposer of its view and satisfies is_justified(proposal, view,
// justification_round_changes, justification_prepares, Q).
//
// It reads the node's own sent PRE-PREPARE frames of round > 0, recovering
// the signer as for WBFT-SM-085 (a relay carries another validator's
// message); one instance per message of a run, a message sent to several
// peers being one. is_justified is computed with the inspector's model
// (A-05 §11.6) over the proposal's block hash, the message's view and the
// sources recovered from the justification items:
//
//   - it fails when a proposal or justification item does not decode (the
//     node signed and sent it), when is_justified is false, and, with the
//     headers and the chain configuration, when the signer is not
//     calc_proposer(V(h), Coinbase(h - 1), r, policy) (A-04 §5);
//   - Q is quorum_size(|V(h)|) with the headers and the chain
//     configuration, else the quorum of the node's QUORUM records of the
//     sequence; without either it is undecided (MISSING_DATA);
//   - a justification ROUND-CHANGE whose signer is not recovered, or, with
//     the headers, whose recovered signer is not in V(h), is undecided
//     (OBSERVER_SCOPE): a ROUND-CHANGE of a chain-bound signing domain is
//     signed over another payload, which this build does not recover;
//   - a justified message whose view's proposer is unknown is undecided:
//     MISSING_DATA without the headers, the chain configuration or its
//     proposer policy, MISSING_ANCESTOR when V(h) or header h - 1 is
//     outside the headers.
type rcProposalJustified struct{ check.Base }

func (c rcProposalJustified) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			seen := map[string]bool{}
			for _, r := range recs {
				if r.Type != "frame" || r.Dir != "out" || r.Payload == "" || seen[r.Payload] {
					continue
				}
				code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
				if err != nil || code != message.CodePreprepare {
					continue
				}
				m := check.Decode(d, r, code, cache)
				if m == nil || m.Round.Sign() == 0 || !strings.EqualFold("0x"+hex.EncodeToString(m.Signer[:]), r.Node) {
					continue
				}
				seen[r.Payload] = true
				c.decide(in, d, r, m, out)
			}
		}
	}
	return nil
}

func (c rcProposalJustified) decide(in *check.Inputs, d *frames.Dump, r *frames.Record, m *message.Message, out check.Emitter) {
	what := fmt.Sprintf("PRE-PREPARE for (%s, %s)", m.Sequence, m.Round)
	emit := func(v verdict.Verdict, reason verdict.Reason, msg string) {
		out.Emit(check.FrameInstance(reqProposalJustified, r, v, reason, what+": "+msg))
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
	vp := viewProposer(in, m.Sequence, m.Round)
	if vp.why == "" && !strings.EqualFold(vp.proposer, r.Node) {
		emit(verdict.Fail, "", fmt.Sprintf("signed by %s, the proposer of the view is %s (%s)", r.Node, vp.proposer, vp.how))
		return
	}
	if scope := j.unrecovered(vp.validators); scope != "" {
		emit(verdict.CannotDecide, verdict.ObserverScope, scope)
		return
	}
	q, how := quorumOf(in, r.Node, m.Sequence.String())
	if how == "" {
		emit(verdict.CannotDecide, verdict.MissingData, j.String()+"; Q unknown (no headers and no QUORUM record of the sequence)")
		return
	}
	if !justify.IsJustified(j.proposal, j.view, j.rcs, j.ps, q) {
		emit(verdict.Fail, "", fmt.Sprintf("is_justified is false: %s, Q = %d (%s)", j, q, how))
		return
	}
	if vp.why != "" {
		emit(verdict.CannotDecide, vp.reason, fmt.Sprintf("justified (%s, Q = %d); the proposer of the view is unknown: %s", j, q, vp.why))
		return
	}
	emit(verdict.Pass, "", fmt.Sprintf("signed by the proposer %s (%s) and justified (%s, Q = %d, %s)", vp.proposer, vp.how, j, q, how))
}

// proposalJustification is what is_justified reads from a PRE-PREPARE: the
// block hash of its proposal, its view, and its justification
// ROUND-CHANGEs and PREPAREs with their recovered sources.
type proposalJustification struct {
	proposal [32]byte
	view     justify.View
	rcs      []justify.RoundChange
	ps       []justify.Prepare
	// signers says for each ROUND-CHANGE of rcs whether its signer was
	// recovered.
	signers []bool
}

// readJustification reads the proposal and the justification of
// PRE-PREPARE m from its payload. bad says why the message cannot satisfy
// is_justified: a proposal, a justification or one of its items that does
// not decode.
func readJustification(m *message.Message, payload []byte) (*proposalJustification, string) {
	if m.Header == nil {
		return nil, "no proposal"
	}
	h, err := header.Decode(m.Header)
	if err != nil {
		return nil, "the proposal's header does not decode: " + err.Error()
	}
	j := &proposalJustification{view: justify.View{Sequence: m.Sequence, Round: m.Round}}
	b, err := hex.DecodeString(strings.TrimPrefix(h.Hash(), "0x"))
	if err != nil || len(b) != 32 {
		return nil, "the proposal's hash does not compute"
	}
	copy(j.proposal[:], b)
	pj, err := message.DecodePreprepareJustification(payload)
	if err != nil {
		return nil, "the justification does not decode: " + err.Error()
	}
	for i, it := range pj.RoundChanges {
		if it.Message == nil {
			return nil, fmt.Sprintf("justification ROUND-CHANGE %d does not decode: %v", i, it.Err)
		}
		rc := justify.RoundChange{Source: it.Message.Signer, View: justify.View{Sequence: it.Message.Sequence, Round: it.Message.Round}}
		if it.Message.HasDigest {
			rc.PreparedRound, rc.PreparedDigest = it.Message.PreparedRound, it.Message.Digest
		}
		j.rcs = append(j.rcs, rc)
		j.signers = append(j.signers, it.Err == nil)
	}
	for i, raw := range pj.Prepares {
		p, err := message.Decode(message.CodePrepare, raw)
		if err != nil {
			return nil, fmt.Sprintf("justification PREPARE %d does not decode: %v", i, err)
		}
		j.ps = append(j.ps, justify.Prepare{Source: p.Signer, View: justify.View{Sequence: p.Sequence, Round: p.Round}, Digest: p.Digest})
	}
	return j, ""
}

// unrecovered says which justification ROUND-CHANGEs have no known
// source: a signer not recovered, or, when vals (V(h)) is known, a
// recovered signer outside it. It is empty when every source is known.
func (j *proposalJustification) unrecovered(vals []string) string {
	var bad []string
	for i, rc := range j.rcs {
		a := "0x" + hex.EncodeToString(rc.Source[:])
		switch {
		case !j.signers[i]:
			bad = append(bad, fmt.Sprintf("%d (signer not recovered)", i))
		case vals != nil && validators.IndexOf(vals, a) < 0:
			bad = append(bad, fmt.Sprintf("%d (recovered signer %s not in V(h))", i, a))
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return "justification ROUND-CHANGE " + strings.Join(bad, ", ") + ": a ROUND-CHANGE of a chain-bound signing domain is signed over another payload, so its source is not known"
}

func (j *proposalJustification) String() string {
	sources := map[[20]byte]bool{}
	for _, rc := range j.rcs {
		sources[rc.Source] = true
	}
	return fmt.Sprintf("%d ROUND-CHANGEs from %d sources and %d PREPAREs for proposal 0x%x", len(j.rcs), len(sources), len(j.ps), j.proposal)
}

// proposerOfView is the proposer of a view computed from the headers and
// the chain configuration. why is empty when it is known; otherwise reason
// and why say what is missing.
type proposerOfView struct {
	proposer   string
	validators []string // V(h), nil when unknown
	how        string
	reason     verdict.Reason
	why        string
}

// viewProposer returns calc_proposer(V(h), Coinbase(h - 1), r mod 2^64,
// proposer policy of config_at(h)) for view (h, r) (A-04 §5), with the
// last proposer of sequence 1 the zero address (WBFT-PROP-002).
func viewProposer(in *check.Inputs, seq, round *big.Int) proposerOfView {
	if in.Headers == nil || in.Config == nil {
		return proposerOfView{reason: verdict.MissingData, why: "no headers and chain configuration"}
	}
	if !seq.IsUint64() || seq.Uint64() == 0 {
		return proposerOfView{reason: verdict.MissingAncestor, why: "sequence " + seq.String() + " outside the header range"}
	}
	h := seq.Uint64()
	vals, err := in.Headers.Validators(h, in.Config)
	if err != nil {
		return proposerOfView{reason: verdict.MissingAncestor, why: fmt.Sprintf("validator set of block %d unknown: %v", h, err)}
	}
	vp := proposerOfView{validators: vals}
	policy := in.Config.At(seq).ProposerPolicy
	if policy == nil {
		vp.reason, vp.why = verdict.MissingData, fmt.Sprintf("the chain configuration has no proposer policy at block %d", h)
		return vp
	}
	parent, err := in.Headers.Source.Read(h - 1)
	if err != nil {
		vp.reason, vp.why = verdict.MissingAncestor, fmt.Sprintf("header %d not in the headers: %v", h-1, err)
		return vp
	}
	last := parent.Coinbase()
	if h-1 == 0 {
		last = validators.ZeroAddress
	}
	r := new(big.Int).And(round, new(big.Int).SetUint64(^uint64(0))).Uint64()
	k := validators.CalcProposer(vals, last, r, *policy)
	if k < 0 {
		vp.reason, vp.why = verdict.MissingData, fmt.Sprintf("no proposer in the %d validators of block %d", len(vals), h)
		return vp
	}
	vp.proposer = vals[k]
	vp.how = fmt.Sprintf("calc_proposer of the %d validators of block %d after Coinbase %s, policy %d", len(vals), h, last, *policy)
	return vp
}
