package check

import (
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// ChainRules are the chain-level consensus rules this build knows (the
// wbftRules.consensusRules of a wbft chain configuration, which a node
// declares in NODE_START rule_activations), each with the requirements
// whose text it departs from at and above its activation height. A rule
// changes nothing below its activation, and no other requirement this
// build decides: the checkers judge from what the node recorded, and
// recover the signers only of PRE-PREPARE, PREPARE and COMMIT messages,
// whose signing no rule changes. The exception is the BLS randao reveal,
// which the reveal checks follow from the chain configuration given
// (params.Config.BLSRandaoAt).
//
//   - rejectNumberJump: a header whose number is not its parent's plus one
//     is rejected before the validator-set lookup.
//   - minimalSealerBitmap: a sealer bitmap with trailing zero bytes is
//     rejected.
//   - stableCandidateSort, firstProposerDiligenceCap,
//     committedEpochDiligence, replayPerBlockPolicy: the next epoch's
//     validators and diligences are computed otherwise (candidate order,
//     the first proposer's bound, the counted window, the policy per block).
//   - epochInfoInProposal: an epoch block's EpochInfo is computed from the
//     parent state and checked when the block is proposed.
//   - blsRandao: the randao reveal is a BLS signature.
//   - roundChangeDomain: a ROUND-CHANGE is signed over a payload bound to
//     the chain.
var ChainRules = map[string][]string{
	"rejectNumberJump":          {"WBFT-HDR-070", "WBFT-HDR-080"},
	"minimalSealerBitmap":       {"WBFT-HDR-100"},
	"stableCandidateSort":       {"WBFT-EPOCH-016", "WBFT-EPOCH-020", "WBFT-EPOCH-021"},
	"firstProposerDiligenceCap": {"WBFT-EPOCH-013", "WBFT-EPOCH-020", "WBFT-EPOCH-021"},
	"committedEpochDiligence":   {"WBFT-EPOCH-008", "WBFT-EPOCH-013", "WBFT-EPOCH-020", "WBFT-EPOCH-021"},
	"replayPerBlockPolicy":      {"WBFT-EPOCH-013", "WBFT-EPOCH-020", "WBFT-EPOCH-021"},
	"epochInfoInProposal":       {"WBFT-EPOCH-007", "WBFT-EPOCH-020", "WBFT-EPOCH-021"},
	"blsRandao":                 {"WBFT-HDR-014", "WBFT-HDR-060", "WBFT-HDR-089", "WBFT-CRYPTO-050"},
	"roundChangeDomain":         {"WBFT-MSG-002", "WBFT-MSG-003"},
}

// ruleNames returns the chain rules of the node, sorted.
func ruleNames(node *events.NodeInfo) []string {
	names := make([]string, 0, len(node.Rules))
	for name := range node.Rules {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// unknownRules returns the chain rules of the node this build does not
// know, sorted. Every failure on such a node is undecided: this build
// knows neither the heights the rule acts at nor what it changes.
func unknownRules(node *events.NodeInfo) []string {
	var out []string
	for _, name := range ruleNames(node) {
		if _, ok := ChainRules[name]; !ok {
			out = append(out, name)
		}
	}
	return out
}

// ruleWeight orders the reasons a chain rule can give: a contradiction of
// the inputs comes first, then a rule that changes the requirement, then
// an instance whose height is not known.
var ruleWeight = map[verdict.Reason]int{verdict.InconsistentInput: 3, verdict.NotInBuild: 2, verdict.MissingData: 1}

// chainRuleReason returns the reason, and a note, for which a known chain
// rule of the node leaves failed instance x undecided, or "" when none
// does: a rule that changes x's requirement and is active at x's height.
func chainRuleReason(in *Inputs, h *heights, node *events.NodeInfo, x verdict.Instance) (verdict.Reason, string) {
	var reason verdict.Reason
	var note string
	for _, name := range ruleNames(node) {
		reqs, known := ChainRules[name]
		if !known || !slices.Contains(reqs, x.Requirement) {
			continue
		}
		from, _ := new(big.Int).SetString(node.Rules[name], 10)
		at, ok := h.of(x)
		var r verdict.Reason
		var n string
		switch {
		case name == "blsRandao" && x.Requirement == "WBFT-HDR-060" && OrderRevealChainID(in.Config) == nil:
			// The order check applied no reveal (H18), and the steps it
			// applied do not read it.
			continue
		case !ok:
			r, n = verdict.MissingData, fmt.Sprintf("chain rule %s, active from height %s, changes %s, and the instance has no height", name, from, x.Requirement)
		case at.Cmp(from) < 0 && !configRevealBelow(in, name, x.Requirement, at):
			continue
		case name == "blsRandao" && in.Config != nil && in.Config.BLSRandaoAt != nil && in.Config.BLSRandaoAt.Cmp(from) == 0:
			// The reveal checks already follow the activation of the
			// chain configuration given.
			continue
		case name == "blsRandao" && in.Config != nil:
			given := "no blsRandao activation"
			if in.Config.BLSRandaoAt != nil {
				given = "blsRandao from height " + in.Config.BLSRandaoAt.String()
			}
			r, n = verdict.InconsistentInput, fmt.Sprintf("the node declares chain rule blsRandao from height %s, the chain configuration given %s", from, given)
		default:
			r, n = verdict.NotInBuild, fmt.Sprintf("chain rule %s, active from height %s, changes %s at height %s; this build cannot tell whether it explains the difference", name, from, x.Requirement, at)
		}
		if ruleWeight[r] > ruleWeight[reason] {
			reason, note = r, n
		}
	}
	return reason, note
}

// configRevealBelow reports whether the reveal content check
// (WBFT-HDR-014) applied the BLS reveal at height at, below the node's
// blsRandao activation: it follows the activation of the chain
// configuration given, so a lower one contradicts the node from there on.
func configRevealBelow(in *Inputs, name, req string, at *big.Int) bool {
	return name == "blsRandao" && req == "WBFT-HDR-014" && in.Config != nil && in.Config.BLSRandaoAt != nil && at.Cmp(in.Config.BLSRandaoAt) >= 0
}

// OrderRevealChainID is the chain id with which the proposal order check
// (WBFT-HDR-060) applies the ECDSA randao reveal (step H18), or nil when it
// applies no reveal: without a chain configuration or its chain id, and
// with a blsRandao activation, for which frame-only evidence has neither a
// checked parent nor a BLS verifier.
func OrderRevealChainID(cfg *params.Config) *big.Int {
	if cfg == nil || cfg.BLSRandaoAt != nil {
		return nil
	}
	return cfg.ChainID
}

// heights finds the block height an instance concerns, from its key:
//   - "header:<n>:<req>": n;
//   - "event:<run>:<seq>": the view sequence of that event of the node, or
//     its "number" when it has no view (NEW_HEAD, IMPORT_FAIL, ...);
//   - "frame:<run>:<seq>": the sequence of the consensus message of that
//     frame record of the node, read without recovering its signer.
//
// Any other key, a record the inputs do not hold, an event with neither a
// view nor a number and a frame that is not a consensus message have none.
type heights struct {
	in     *Inputs
	events map[[3]string]*events.Event // node, run, seq
	frames map[[3]string]*big.Int
}

func (h *heights) of(x verdict.Instance) (*big.Int, bool) {
	switch {
	case strings.HasPrefix(x.Key, "header:"):
		n, _, _ := strings.Cut(strings.TrimPrefix(x.Key, "header:"), ":")
		v, ok := new(big.Int).SetString(n, 10)
		return v, ok
	case strings.HasPrefix(x.Key, "event:"):
		run, seq, ok := runSeq(strings.TrimPrefix(x.Key, "event:"))
		if !ok || h.in.Events == nil {
			return nil, false
		}
		if h.events == nil {
			h.events = map[[3]string]*events.Event{}
			for _, r := range h.in.Events.Runs {
				for _, e := range r.Events {
					h.events[[3]string{e.Node, e.Run, strconv.FormatUint(e.Seq, 10)}] = e
				}
			}
		}
		e := h.events[[3]string{x.Node, run, seq}]
		switch {
		case e == nil:
			return nil, false
		case e.View != nil:
			v := e.View.SeqBig()
			return v, v != nil
		case e.Has("number"):
			v := e.Big("number")
			return v, v != nil
		}
		return nil, false
	case strings.HasPrefix(x.Key, "frame:"):
		run, seq, ok := runSeq(strings.TrimPrefix(x.Key, "frame:"))
		if !ok {
			return nil, false
		}
		if h.frames == nil {
			h.frames = h.frameHeights()
		}
		v, ok := h.frames[[3]string{x.Node, run, seq}]
		return v, ok
	}
	return nil, false
}

// frameHeights reads the message sequence of every consensus frame record
// of the frame dumps, by node, run and seq.
func (h *heights) frameHeights() map[[3]string]*big.Int {
	out := map[[3]string]*big.Int{}
	for _, d := range h.in.Frames {
		for _, r := range d.Records {
			if r.Type != "frame" || r.Payload == "" {
				continue
			}
			code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
			if err != nil || code < message.CodePreprepare || code > message.CodeRoundChange {
				continue
			}
			b, err := d.Payload(r)
			if err != nil {
				continue
			}
			k := [3]string{r.Node, r.Run, strconv.FormatUint(r.Seq, 10)}
			if seq, _, err := message.View(code, b); err == nil {
				if _, seen := out[k]; !seen {
					out[k] = seq
				}
			}
		}
	}
	return out
}

// runSeq splits "<run>:<seq>"; the run may hold a colon.
func runSeq(s string) (run, seq string, ok bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}
