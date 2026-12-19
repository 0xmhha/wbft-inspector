package sm

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/keccak"
	"github.com/0xmhha/wbft-inspector/internal/spec/rlp"
	"github.com/0xmhha/wbft-inspector/internal/spec/validators"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(newRoundProposer{check.Base{ID: "sm.new_round_proposer", Reqs: []string{reqNewRoundProposer},
		Kinds: []check.Kind{check.Events, check.Headers, check.ChainConfig}, ReadsLogs: true}})
}

const reqNewRoundProposer = "WBFT-SM-026"

// newRoundProposer decides WBFT-SM-026: after updating its round state the
// node takes the validator set of the new view's sequence and the proposer
// calc_proposer(node.validators, last_proposer, new_view.round, policy),
// where last_proposer is the Coinbase of the head start_new_round read.
//
// One instance per ROUND_ENTER of a view (h, r). Every branch enters a view
// whose head is h - 1, so last_proposer is the Coinbase of header h - 1
// (the zero address for h - 1 = 0, WBFT-PROP-002). The expected values are
// computed from the headers and the chain configuration:
//
//   - proposer: calc_proposer(V(h), last_proposer, r mod 2^64,
//     proposer_policy of config_at(h)) (A-04 §5), V(h) from the governing
//     epoch header;
//   - valset_digest: keccak256(rlp([policy, [[address, bls_public_key],
//     ...]])) over V(h) in set order, the observation digest wbft writes;
//   - is_proposer: whether the node is that proposer.
//
// It fails when one of the three differs. It is undecided when the
// configuration has no proposer policy (MISSING_DATA), when V(h) or header
// h - 1 is not in the headers (MISSING_ANCESTOR), and when the node's last
// announced head h - 1 has another hash than the headers' block h - 1
// (INCONSISTENT_INPUT: the node was on another branch).
type newRoundProposer struct{ check.Base }

func (c newRoundProposer) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = reqNewRoundProposer
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "ROUND_ENTER" || e.View == nil {
			return
		}
		seq := e.View.SeqBig()
		if !seq.IsUint64() || seq.Uint64() == 0 {
			out.Emit(check.Undecided(req, e, verdict.MissingAncestor, "sequence "+e.View.Seq+" outside the header range"))
			return
		}
		h := seq.Uint64()
		policy := in.Config.At(seq).ProposerPolicy
		if policy == nil {
			out.Emit(check.Undecided(req, e, verdict.MissingData, fmt.Sprintf("the chain configuration has no proposer policy at block %d", h)))
			return
		}
		addrs, keys, err := in.Headers.ValidatorSet(h, in.Config)
		if err != nil {
			out.Emit(check.Undecided(req, e, verdict.MissingAncestor, fmt.Sprintf("validator set of block %d unknown: %v", h, err)))
			return
		}
		parent, err := in.Headers.Source.Read(h - 1)
		if err != nil {
			out.Emit(check.Undecided(req, e, verdict.MissingAncestor, fmt.Sprintf("header %d not in the headers: %v", h-1, err)))
			return
		}
		var head *events.Event
		for j := i - 1; j >= 0; j-- {
			if x := r.Events[j]; x.Kind == "NEW_HEAD" && x.Str("number") == fmt.Sprint(h-1) {
				head = x
				break
			}
		}
		if head != nil && head.Str("hash") != parent.Hash() {
			out.Emit(check.Undecided(req, e, verdict.InconsistentInput, fmt.Sprintf("the node's head %d is %s, the headers' block %d is %s", h-1, head.Str("hash"), h-1, parent.Hash()), head))
			return
		}
		last := parent.Coinbase()
		if h-1 == 0 {
			last = validators.ZeroAddress
		}
		round := new(big.Int).And(e.View.RoundBig(), new(big.Int).SetUint64(^uint64(0))).Uint64()
		k := validators.CalcProposer(addrs, last, round, *policy)
		want := ""
		if k >= 0 {
			want = addrs[k]
		}
		digest := valsetDigest(*policy, addrs, keys)
		isProposer, _ := e.Bool("is_proposer")
		var bad []string
		if got := e.Str("proposer"); got != want {
			bad = append(bad, fmt.Sprintf("proposer %s, calc_proposer gives %s", got, want))
		}
		if got := e.Str("valset_digest"); got != digest {
			bad = append(bad, fmt.Sprintf("valset_digest %s, V(%d) with policy %d gives %s", got, h, *policy, digest))
		}
		if isProposer != (r.Node == want) {
			bad = append(bad, fmt.Sprintf("is_proposer %v for the node, proposer %s", isProposer, want))
		}
		ctx := fmt.Sprintf("entered %s after head %d (Coinbase %s)", e.View, h-1, last)
		if len(bad) > 0 {
			out.Emit(check.Fail(req, e, ctx+": "+strings.Join(bad, "; "), head))
			return
		}
		out.Emit(check.Pass(req, e, fmt.Sprintf("%s with proposer %s of the %d validators of block %d", ctx, want, len(addrs), h), head))
	})
	return nil
}

// valsetDigest is the observation digest of a validator set that wbft
// writes in ROUND_ENTER: keccak256(rlp([policy, [[address,
// bls_public_key], ...]])), the members in set order.
func valsetDigest(policy uint64, addrs []string, keys [][]byte) string {
	members := make([][]byte, len(addrs))
	for i, a := range addrs {
		b, _ := hex.DecodeString(strings.TrimPrefix(a, "0x"))
		members[i] = rlp.EncodeList(rlp.EncodeBytes(b), rlp.EncodeBytes(keys[i]))
	}
	d := keccak.Sum256(rlp.EncodeList(rlp.EncodeUint(policy), rlp.EncodeList(members...)))
	return "0x" + hex.EncodeToString(d[:])
}
