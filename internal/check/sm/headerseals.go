package sm

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/evidence"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/spec/validators"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(headerSealQuorum{check.Base{ID: "sm.header_seal_quorum", Reqs: []string{reqHeaderSealQuorum},
		Kinds: []check.Kind{check.Headers, check.ChainConfig}, ReadsLogs: true}})
}

const reqHeaderSealQuorum = "WBFT-SM-086"

// headerSealQuorum decides WBFT-SM-086: in a header whose seals an honest
// node's decision wrote, CommittedSeal and PreparedSeal each have exactly
// Q(V(h)) sealers, and each sealer is a validator that sent a COMMIT
// (resp. PREPARE) for (h, Round(h)) with digest block_hash(h).
//
// A header variant is the header of a block given with --rpc, --blocks or
// --header-cache, or the head a node announced (NEW_HEAD: its round and
// sealer lists; nodes can hold different variants of one block). Each
// variant gives two instances, as the variants of block 0 have no seals
// they are left out:
//
//   - count: both lists have quorum_size(|V(h)|) sealers, V(h) from the
//     epoch header that governs h. Another number fails.
//   - members: every sealer index is in V(h) (one outside fails), and for
//     every sealer some record shows its vote: a PREPARE or COMMIT frame of
//     any dump signed by the sealer for (h, Round(h)) with digest equal to
//     the variant's hash; a node's processed vote from the sealer
//     (MSG_OUTCOME check PROCESS, rows 17/18 for a PREPARE and 20 - 22 for a
//     COMMIT) in an engine run in which that node decided the same hash in
//     the same view (FINALIZE_HANDOVER); or a valid extra seal of the
//     sealer for the view and that hash (EXTRA_SEAL store or ignore, rows
//     10 and 11, whose target is the hash). A sealer without such a record is
//     undecided (OBSERVER_SCOPE): the inputs do not show that vote, and the
//     aggregated seal is not verified (BLS12-381 is outside the inspector).
//
// V(h) unknown (the epoch header is outside the given headers) is
// MISSING_ANCESTOR; a header whose extra does not decode, or a NEW_HEAD
// without the round or a sealer list, is MISSING_DATA.
type headerSealQuorum struct{ check.Base }

// sealVote is a vote of a validator for a view and a digest.
type sealVote struct {
	signer, seq, round, digest string
	code                       uint64
}

// sealVariant is a header variant: the round and sealer lists of a block.
type sealVariant struct {
	number              uint64
	hash, round         string
	prepared, committed []int
}

func (c headerSealQuorum) Run(ctx context.Context, in *check.Inputs, out check.Emitter) error {
	votes := c.votes(in)
	vset := map[uint64][]string{}
	verr := map[uint64]error{}
	validatorsAt := func(n uint64) ([]string, error) {
		if _, ok := vset[n]; !ok && verr[n] == nil {
			vset[n], verr[n] = in.Headers.Validators(n, in.Config)
		}
		return vset[n], verr[n]
	}
	r := in.Headers
	for from := r.From; from <= r.To; from += 100 {
		if err := r.Source.Prefetch(from, min(from+99, r.To)); err != nil {
			return err
		}
		if from+100 < from {
			break
		}
	}
	for n := max(r.From, 1); n <= r.To && n >= r.From; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := r.Source.Read(n)
		if err != nil {
			return err
		}
		ptr := evidence.Pointer{Kind: "block", Input: r.Input, Node: r.Node, Number: h.Number.String(), Hash: h.Hash(), Field: "extra"}
		anchor := func(part string, v verdict.Verdict, reason verdict.Reason, msg string) verdict.Instance {
			if v != verdict.CannotDecide {
				reason = ""
			}
			return verdict.Instance{Requirement: reqHeaderSealQuorum, Node: r.Node, Key: fmt.Sprintf("header:%020d:%s", n, part),
				Source: r.Input, Verdict: v, Reason: reason, Message: msg, Evidence: []evidence.Pointer{ptr}}
		}
		x, err := h.Extra()
		if err != nil {
			out.Emit(anchor("count", verdict.CannotDecide, verdict.MissingData, "the header extra of block "+h.Number.String()+" does not decode: "+err.Error()))
			continue
		}
		v := sealVariant{number: n, hash: h.Hash(), round: strconv.FormatUint(uint64(x.Round), 10),
			prepared: bitmapIndices(x.Prepared), committed: bitmapIndices(x.Committed)}
		vs, err := validatorsAt(n)
		c.decide(v, vs, err, votes, fmt.Sprintf("the header of block %d", n), anchor, out)
		if n == r.To {
			break
		}
	}
	type seen struct {
		node, hash, round, prepared, committed string
	}
	done := map[seen]bool{}
	check.Walk(in, func(run *events.Run, i int, _ *events.State) {
		e := run.Events[i]
		if e.Kind != "NEW_HEAD" {
			return
		}
		n, err := strconv.ParseUint(e.Str("number"), 10, 64)
		if err != nil || n == 0 {
			return
		}
		anchor := func(part string, v verdict.Verdict, reason verdict.Reason, msg string) verdict.Instance {
			inst := check.New(reqHeaderSealQuorum, e, v, reason, msg)
			inst.Key += ":" + part
			return inst
		}
		prepared, okP := sealerIndices(e, "prepared_sealers")
		committed, okC := sealerIndices(e, "committed_sealers")
		if !okP || !okC || e.Str("round") == "" {
			out.Emit(anchor("count", verdict.CannotDecide, verdict.MissingData, "head of block "+e.Str("number")+" announced without its round or sealer lists"))
			return
		}
		k := seen{e.Node, e.Str("hash"), e.Str("round"), fmt.Sprint(prepared), fmt.Sprint(committed)}
		if done[k] {
			return
		}
		done[k] = true
		v := sealVariant{number: n, hash: e.Str("hash"), round: e.Str("round"), prepared: prepared, committed: committed}
		vs, verr := validatorsAt(n)
		c.decide(v, vs, verr, votes, "the head of block "+e.Str("number")+" of the node", anchor, out)
	})
	return nil
}

// decide emits the count and members instances of a variant.
func (c headerSealQuorum) decide(v sealVariant, vs []string, verr error, votes map[sealVote]bool, what string,
	anchor func(part string, v verdict.Verdict, reason verdict.Reason, msg string) verdict.Instance, out check.Emitter) {
	if verr != nil {
		msg := fmt.Sprintf("validator set of block %d unknown: %v", v.number, verr)
		out.Emit(anchor("count", verdict.CannotDecide, verdict.MissingAncestor, msg))
		out.Emit(anchor("members", verdict.CannotDecide, verdict.MissingAncestor, msg))
		return
	}
	q := validators.QuorumSize(uint64(len(vs)))
	if uint64(len(v.prepared)) != q || uint64(len(v.committed)) != q {
		out.Emit(anchor("count", verdict.Fail, "", fmt.Sprintf("%s (round %s) has %d PREPARE and %d COMMIT sealers; Q(V(%d)) = %d of %d validators",
			what, v.round, len(v.prepared), len(v.committed), v.number, q, len(vs))))
	} else {
		out.Emit(anchor("count", verdict.Pass, "", fmt.Sprintf("%s (round %s) has Q = %d PREPARE and COMMIT sealers", what, v.round, q)))
	}
	var unseen []string
	for _, l := range []struct {
		name    string
		code    uint64
		sealers []int
	}{{"PREPARE", message.CodePrepare, v.prepared}, {"COMMIT", message.CodeCommit, v.committed}} {
		for _, i := range l.sealers {
			if i >= len(vs) {
				out.Emit(anchor("members", verdict.Fail, "", fmt.Sprintf("%s (round %s) has %s sealer index %d; V(%d) has %d validators",
					what, v.round, l.name, i, v.number, len(vs))))
				return
			}
			if !votes[sealVote{signer: vs[i], code: l.code, seq: strconv.FormatUint(v.number, 10), round: v.round, digest: v.hash}] {
				unseen = append(unseen, l.name+" of "+vs[i])
			}
		}
	}
	if len(unseen) > 0 {
		out.Emit(anchor("members", verdict.CannotDecide, verdict.ObserverScope, fmt.Sprintf("%s (round %s): no frame or processed vote shows the %s for (%d, %s) and its hash",
			what, v.round, strings.Join(unseen, ", "), v.number, v.round)))
		return
	}
	out.Emit(anchor("members", verdict.Pass, "", fmt.Sprintf("%s (round %s): every sealer sent its PREPARE and COMMIT for the view and hash", what, v.round)))
}

// votes collects the votes the inputs show: every PREPARE and COMMIT frame
// of the dumps with its signer, and the votes a node processed in an
// engine run in which it decided the voted view with the voted hash.
func (c headerSealQuorum) votes(in *check.Inputs) map[sealVote]bool {
	out := map[sealVote]bool{}
	cache := map[string]*message.Message{}
	for _, d := range in.Frames {
		for _, r := range d.Records {
			if r.Type != "frame" {
				continue
			}
			code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
			if err != nil || (code != message.CodePrepare && code != message.CodeCommit) {
				continue
			}
			if m := check.Decode(d, r, code, cache); m != nil {
				out[sealVote{signer: "0x" + hex.EncodeToString(m.Signer[:]), code: code, seq: m.Sequence.String(), round: m.Round.String(),
					digest: "0x" + hex.EncodeToString(m.Digest[:])}] = true
			}
		}
	}
	if in.Events == nil {
		return out
	}
	type engineView struct {
		segment    int
		seq, round string
	}
	for _, run := range in.Events.Runs {
		processed := map[engineView][]sealVote{} // the votes of an engine run and view, without digest
		for j, x := range run.Events {
			if x.Kind == "EXTRA_SEAL" && (x.Str("op") == "store" || x.Str("op") == "ignore") && x.View != nil && x.Str("target") != "" {
				code := map[string]uint64{"PREPARE": message.CodePrepare, "COMMIT": message.CodeCommit}[x.Str("seal_type")]
				if code != 0 {
					out[sealVote{signer: x.Str("source"), code: code, seq: x.View.Seq, round: x.View.Round, digest: x.Str("target")}] = true
				}
				continue
			}
			if x.Kind != "MSG_OUTCOME" || x.Str("check") != "PROCESS" || x.View == nil {
				continue
			}
			code, _ := x.Int("code")
			row, _ := x.Int("row")
			if (code == events.CodePrepare && (row == 17 || row == 18)) || (code == events.CodeCommit && row >= 20 && row <= 22) {
				k := engineView{run.Segment(j), x.View.Seq, x.View.Round}
				processed[k] = append(processed[k], sealVote{signer: x.Str("source"), code: uint64(code), seq: x.View.Seq, round: x.View.Round})
			}
		}
		for i, e := range run.Events {
			if e.Kind != "FINALIZE_HANDOVER" {
				continue
			}
			for _, v := range processed[engineView{run.Segment(i), e.Str("number"), e.Str("round")}] {
				v.digest = e.Str("hash")
				out[v] = true
			}
		}
	}
	return out
}

// bitmapIndices returns the validator indices a sealer bitmap includes.
func bitmapIndices(bitmap []byte) []int {
	var out []int
	for i := 0; i < 8*len(bitmap); i++ {
		if header.Included(bitmap, i) {
			out = append(out, i)
		}
	}
	return out
}

// sealerIndices reads a sealer list of a record as indices.
func sealerIndices(e *events.Event, field string) ([]int, bool) {
	l, ok := sealerList(e, field)
	if !ok {
		return nil, false
	}
	out := make([]int, len(l))
	for i, x := range l {
		out[i] = int(x)
	}
	return out, true
}
