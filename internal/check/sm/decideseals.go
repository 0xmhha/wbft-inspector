package sm

import (
	"context"
	"fmt"
	"slices"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/validators"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(decideSeals{check.Base{ID: "sm.decide_seals", Reqs: []string{reqDecideSeals},
		Kinds: []check.Kind{check.Events, check.Headers, check.ChainConfig}, ReadsLogs: true}})
}

const reqDecideSeals = "WBFT-SM-047"

// decideSeals decides WBFT-SM-047: decide first sets the state to
// Committed and then builds the two seal lists from the node's message
// sets as they are at that moment, each seal's sealer being
// index_of(node.validators, source), and hands them with the view's round
// to the application.
//
// One instance per FINALIZE_HANDOVER record (the header the node handed to
// the application). The decided view is the one of the STATE record to
// Committed in the same step, which must come before the handover. The
// message sets are rebuilt from the node's processed votes of that view in
// the same engine run: the PREPAREs stored by rows 17/18 up to the step of
// the last STATE to Prepared of the view, and the COMMITs stored by rows
// 20 - 22 up to the decision step (MSG_OUTCOME check PROCESS, any via).
// Later votes of the view are extra seals (WBFT-SM-048). The expected
// sealer lists are the ascending indices of their sources in V(h), the
// validator set of the epoch header that governs h.
//
// It fails when a list holds another sealer set, when the handover's
// number or round is not the decided view's, or when the STATE record
// follows the handover or is missing from the step. It is undecided
// without a step, without a PREPARE quorum transition of the view in the
// engine run (a node that resumed Prepared from its write-ahead log), with
// an empty sealer list, with a vote from a source outside V(h), and when
// V(h) is unknown (MISSING_ANCESTOR).
type decideSeals struct{ check.Base }

func (c decideSeals) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = reqDecideSeals
	vset := map[uint64][]string{}
	verr := map[uint64]error{}
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "FINALIZE_HANDOVER" {
			return
		}
		if e.Step == nil {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "decision record without a step"))
			return
		}
		step := check.StepOf(r, i)
		si, committed := step.Find(step.First(), func(x *events.Event) bool {
			return x.Kind == "STATE" && x.Str("to") == "Committed" && x.View != nil
		})
		if committed == nil {
			out.Emit(check.Fail(req, e, "handover of block "+e.Str("number")+" without a STATE to Committed in its step"))
			return
		}
		v := committed.View
		if si > i {
			out.Emit(check.Fail(req, e, fmt.Sprintf("handover of %s before the STATE to Committed of its step", v), committed))
			return
		}
		if e.Str("number") != v.Seq || e.Str("round") != v.Round {
			out.Emit(check.Fail(req, e, fmt.Sprintf("handover of block %s in round %s after deciding %s", e.Str("number"), e.Str("round"), v), committed))
			return
		}
		prepSealers, okP := sealerIndices(e, "prepared_sealers")
		comSealers, okC := sealerIndices(e, "committed_sealers")
		if !okP || !okC || len(prepSealers) == 0 || len(comSealers) == 0 {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "decision of "+v.String()+" handed over without sealers in a list (the header extra may not have decoded)", committed))
			return
		}
		// The last transition to Prepared of the view in this engine run.
		prepared := -1
		for j := i - 1; j >= 0 && r.Segment(j) == r.Segment(i); j-- {
			if x := r.Events[j]; x.Kind == "STATE" && x.Str("to") == "Prepared" && x.View.Equal(v) {
				prepared = j
				break
			}
		}
		if prepared < 0 {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "no transition to Prepared of "+v.String()+" in this engine run (a view resumed from the write-ahead log); its PREPARE set is not in the stream", committed))
			return
		}
		lastPrepared := check.StepOf(r, prepared).Last()
		lastDecision := step.Last()
		var prepares, commits []string
		for j := lastDecision; j >= 0 && r.Segment(j) == r.Segment(i); j-- {
			x := r.Events[j]
			if x.Kind != "MSG_OUTCOME" || x.Str("check") != "PROCESS" || !x.View.Equal(v) {
				continue
			}
			code, _ := x.Int("code")
			row, _ := x.Int("row")
			switch {
			case code == events.CodeCommit && row >= 20 && row <= 22:
				commits = append(commits, x.Str("source"))
			case code == events.CodePrepare && (row == 17 || row == 18) && j <= lastPrepared:
				prepares = append(prepares, x.Str("source"))
			}
		}
		n := v.SeqBig()
		if !n.IsUint64() {
			out.Emit(check.Undecided(req, e, verdict.MissingAncestor, "sequence "+v.Seq+" outside the header range", committed))
			return
		}
		h := n.Uint64()
		if _, ok := vset[h]; !ok && verr[h] == nil {
			vset[h], verr[h] = in.Headers.Validators(h, in.Config)
		}
		if verr[h] != nil {
			out.Emit(check.Undecided(req, e, verdict.MissingAncestor, fmt.Sprintf("validator set of block %d unknown: %v", h, verr[h]), committed))
			return
		}
		vs := vset[h]
		for _, l := range []struct {
			name    string
			sources []string
			got     []int
		}{{"PREPARE", prepares, prepSealers}, {"COMMIT", commits, comSealers}} {
			want, outside := indicesOf(vs, l.sources)
			if outside != "" {
				out.Emit(check.Undecided(req, e, verdict.InconsistentInput, fmt.Sprintf("the node processed a %s of %s for %s from %s, outside V(%d)", l.name, v, v, outside, h), committed))
				return
			}
			if !slices.Equal(want, l.got) {
				out.Emit(check.Fail(req, e, fmt.Sprintf("decided %s with %s sealers %v; the %ss the node stored for the view come from validators %v", v, l.name, l.got, l.name, want), committed))
				return
			}
		}
		out.Emit(check.Pass(req, e, fmt.Sprintf("decided %s after the STATE to Committed with the PREPARE sealers %v and COMMIT sealers %v of the votes the node stored", v, prepSealers, comSealers), committed))
	})
	return nil
}

// indicesOf returns the ascending distinct indices of the sources in the
// validator set, or the first source that is not a member.
func indicesOf(vs []string, sources []string) ([]int, string) {
	var out []int
	for _, s := range sources {
		k := validators.IndexOf(vs, s)
		if k < 0 {
			return nil, s
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out, ""
}
