package sm

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/validators"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(extraSealMerge{check.Base{ID: "sm.extra_seal_merge", Reqs: []string{reqExtraSealMerge},
		Kinds: []check.Kind{check.Events, check.Headers, check.ChainConfig}, ReadsLogs: true}})
}

const reqExtraSealMerge = "WBFT-SM-067"

// extraSealMerge decides WBFT-SM-067: when the application builds the
// header of the node's next proposal, the node supplies the extra seals of
// process_extra_seals, those of the view (head.number, prior.round) with
// the head's hash from validators of prior.validators, and they are merged
// into the head's seals (A-08: sealers already present are skipped; a
// failed aggregation drops all of them).
//
// One instance per block h + 1 of the headers that the node proposed (its
// Coinbase is the node and the node accepted its own PRE-PREPARE of that
// hash). Its PrevPreparedSeal and PrevCommittedSeal sealers S are compared
// with base, the sealers of the node's head h (its last NEW_HEAD of the
// parent hash), and P(k), the extra seals the node held at a record k: the
// valid extra seals it stored or kept (EXTRA_SEAL store or ignore) for the
// target view and hash, and, when it left sequence h, the votes it had
// stored for that view (rows 17/18 and 20 - 22), the effective seals of
// WBFT-SM-066, each kept as store_extra does (one per source, the higher
// view wins). prior.round is the round of the node's last view of sequence
// h. The streams do not say at which step the application read the extra
// seals, so k ranges from the node's entry into sequence h + 1 to its own
// PRE-PREPARE of the block.
//
//   - It fails when S lacks a sealer of base (the merge removes none), or
//     holds a sealer that is neither in base nor in P at the PRE-PREPARE.
//   - It passes when S is base merged with P(k) for some k of the range.
//   - Otherwise it is undecided (OBSERVER_SCOPE): for example S equal to
//     base while the node held extra seals, which a failed aggregation
//     also gives.
//
// It is undecided (MISSING_DATA) without the node's head h or without its
// view of sequence h in the engine run of the proposal (the extra seals of
// an earlier engine run are not in the stream), and MISSING_ANCESTOR when
// V(h) is unknown.
type extraSealMerge struct{ check.Base }

// heldSeal is an extra seal as store_extra keeps it: the view of the seal
// a source's map entry holds, and whether it is one of the target.
type heldSeal struct {
	view   *events.View
	target bool
}

// viewCmp compares two views by sequence, then round.
func viewCmp(a, b *events.View) int {
	if c := check.Cmp(a.Seq, b.Seq); c != 0 {
		return c
	}
	return check.Cmp(a.Round, b.Round)
}

func (c extraSealMerge) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = reqExtraSealMerge
	if in.Events == nil {
		return nil
	}
	for _, r := range in.Events.Runs {
		for i, e := range r.Events {
			if e.Kind != "PREPREPARE_ACCEPT" || e.Str("proposer") != r.Node || e.View == nil {
				continue
			}
			c.decide(in, r, i, out, req)
		}
	}
	return nil
}

func (c extraSealMerge) decide(in *check.Inputs, r *events.Run, ai int, out check.Emitter, req string) {
	accept := r.Events[ai]
	n1 := accept.View.SeqBig()
	if !n1.IsUint64() || n1.Uint64() < 2 {
		return
	}
	next := n1.Uint64()
	if next < in.Headers.From || next > in.Headers.To {
		return
	}
	hdr, err := in.Headers.Source.Read(next)
	if err != nil || hdr.Hash() != accept.Str("digest") || hdr.Coinbase() != r.Node {
		return // not the block the headers hold, or built by another node
	}
	x, err := hdr.Extra()
	if err != nil {
		out.Emit(check.Undecided(req, accept, verdict.MissingData, fmt.Sprintf("the header extra of block %d does not decode", next)))
		return
	}
	h := next - 1
	seq := strconv.FormatUint(h, 10)
	seg := r.Segment(ai)
	// lo: the node's entry into sequence h + 1; prior: its last view of h.
	lo, priorRound := -1, ""
	for j := 0; j < ai; j++ {
		x := r.Events[j]
		if r.Segment(j) != seg || x.Kind != "ROUND_ENTER" || x.View == nil {
			continue
		}
		if x.View.Seq == seq && lo < 0 {
			priorRound = x.View.Round
		}
		if x.View.Seq == accept.View.Seq && lo < 0 {
			lo = j
		}
	}
	if lo < 0 || priorRound == "" {
		out.Emit(check.Undecided(req, accept, verdict.MissingData, fmt.Sprintf("the engine run of the proposal of block %d does not show the node's view of sequence %d (its extra seals are not in the stream)", next, h)))
		return
	}
	// hi: the node's own PRE-PREPARE of the block (its broadcast, or the
	// acceptance of its self-delivery).
	hi := ai
	for j := lo; j < ai; j++ {
		if x := r.Events[j]; x.Kind == "SEND" && x.Str("cause") == "broadcast" && x.View.Equal(accept.View) {
			if code, _ := x.Int("code"); code == events.CodePreprepare {
				hi = j
				break
			}
		}
	}
	parent := hdr.ParentHash()
	var head *events.Event
	for j := hi - 1; j >= 0; j-- {
		if x := r.Events[j]; x.Kind == "NEW_HEAD" && x.Str("number") == seq && x.Str("hash") == parent {
			head = x
			break
		}
	}
	if head == nil {
		out.Emit(check.Undecided(req, accept, verdict.MissingData, fmt.Sprintf("no head %d of the parent hash announced before the proposal of block %d", h, next)))
		return
	}
	baseP, okP := sealerIndices(head, "prepared_sealers")
	baseC, okC := sealerIndices(head, "committed_sealers")
	if !okP || !okC {
		out.Emit(check.Undecided(req, accept, verdict.MissingData, fmt.Sprintf("head %d announced without its sealer lists", h), head))
		return
	}
	vs, err := in.Headers.Validators(h, in.Config)
	if err != nil {
		out.Emit(check.Undecided(req, accept, verdict.MissingAncestor, fmt.Sprintf("validator set of block %d unknown: %v", h, err), head))
		return
	}
	target := &events.View{Seq: seq, Round: priorRound}
	gotP, gotC := bitmapIndices(x.PrevPrepared), bitmapIndices(x.PrevCommitted)

	// The effective seals are the votes of the target view the node stored
	// while it held the head's proposal.
	decidedHash := false
	for j := 0; j < lo; j++ {
		if y := r.Events[j]; r.Segment(j) == seg && y.Kind == "PREPREPARE_ACCEPT" && y.View.Equal(target) && y.Str("digest") == parent {
			decidedHash = true
		}
	}
	held := map[[2]string]heldSeal{} // (seal type, source) -> kept seal
	keep := func(kind, source string, v *events.View, isTarget bool) {
		k := [2]string{kind, source}
		if old, ok := held[k]; ok && viewCmp(old.view, v) >= 0 {
			return // store_extra keeps a seal of a view not below
		}
		held[k] = heldSeal{view: v, target: isTarget}
	}
	sets := func() ([]int, []int) {
		var p, cm []int
		for k, s := range held {
			if !s.target {
				continue
			}
			idx := validators.IndexOf(vs, k[1])
			if idx < 0 {
				continue
			}
			if k[0] == "PREPARE" {
				p = append(p, idx)
			} else {
				cm = append(cm, idx)
			}
		}
		return merge(baseP, p), merge(baseC, cm)
	}
	var effective [][2]string
	matched := false
	var last [2][]int
	for j := 0; j <= hi; j++ {
		y := r.Events[j]
		if r.Segment(j) == seg && j < lo && y.Kind == "MSG_OUTCOME" && y.Str("check") == "PROCESS" && y.View.Equal(target) && decidedHash {
			code, _ := y.Int("code")
			row, _ := y.Int("row")
			if code == events.CodePrepare && (row == 17 || row == 18) {
				effective = append(effective, [2]string{"PREPARE", y.Str("source")})
			} else if code == events.CodeCommit && row >= 20 && row <= 22 {
				effective = append(effective, [2]string{"COMMIT", y.Str("source")})
			}
		}
		if j == lo {
			// Leaving sequence h adds the stored votes of its last view.
			for _, ef := range effective {
				keep(ef[0], ef[1], target, true)
			}
		}
		if r.Segment(j) == seg && y.Kind == "EXTRA_SEAL" && (y.Str("op") == "store" || y.Str("op") == "ignore") && y.View != nil {
			if t := y.Str("seal_type"); t == "PREPARE" || t == "COMMIT" {
				keep(t, y.Str("source"), y.View, y.View.Equal(target) && y.Str("target") == parent)
			}
		}
		if j >= lo {
			p, cm := sets()
			last = [2][]int{p, cm}
			if slices.Equal(p, gotP) && slices.Equal(cm, gotC) {
				matched = true
			}
		}
	}
	what := fmt.Sprintf("block %d proposed by the node: previous PREPARE sealers %v, COMMIT sealers %v; head %d sealers %v and %v",
		next, gotP, gotC, h, baseP, baseC)
	if !subset(baseP, gotP) || !subset(baseC, gotC) {
		out.Emit(check.Fail(req, accept, what+": a sealer of the head is missing", head))
		return
	}
	if !subset(gotP, last[0]) || !subset(gotC, last[1]) {
		out.Emit(check.Fail(req, accept, fmt.Sprintf("%s: a sealer is neither in the head nor among the extra seals of %s the node held (at most %v and %v)", what, target, last[0], last[1]), head))
		return
	}
	if matched {
		out.Emit(check.Pass(req, accept, what+": the head's seals merged with the extra seals of "+target.String()+" the node held", head))
		return
	}
	out.Emit(check.Undecided(req, accept, verdict.ObserverScope, fmt.Sprintf("%s: equals the head merged with no set of extra seals of %s the node held between entering %s and its PRE-PREPARE (the read step is not recorded; a failed aggregation drops all)",
		what, target, accept.View.Seq), head))
}

// merge returns the ascending union of two index lists.
func merge(a, b []int) []int {
	out := append([]int(nil), a...)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

// subset reports whether every index of a is in b.
func subset(a, b []int) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}
