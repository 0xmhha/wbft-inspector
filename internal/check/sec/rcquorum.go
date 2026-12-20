package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/justify"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/spec/rlp"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(rcQuorumPropose{check.Base{ID: "sm.rc_quorum_propose", Reqs: []string{reqRCQuorumPropose}, Kinds: []check.Kind{check.Events, check.Frames}}})
}

const reqRCQuorumPropose = "WBFT-SM-059"

// Rows of the message-handling outcome table (A-05 §16) of a ROUND-CHANGE
// that met the quorum rule: justified and proposed, and the proposer's
// self-check failed.
const (
	rowRoundChangeProposed  = 26
	rowRoundChangeSelfCheck = 27
)

// rcQuorumPropose decides WBFT-SM-059 from a node's event stream and its
// frame dump of the same run: with rcs the ROUND-CHANGEs the node stored
// for (h, r0) and ps = highest_prepared_justification[r0], the proposer
// runs is_justified(proposal, current.view, rcs, ps, Q); when it fails it
// sends nothing (row 27), and when it holds it sends a PRE-PREPARE with
// rcs and ps as justification (row 26).
//
// One instance per ROUND-CHANGE outcome of row 26 or 27 (MSG_OUTCOME check
// PROCESS) of the stream. The ROUND-CHANGEs the node stored for the view
// up to that outcome are rebuilt from its stream (rowsStored, any via; the
// source is the node's) with their payloads from the dump (by dedup key),
// keeping one per source, the later replacing the earlier, and
// highest_prepared_* as round_changes.add sets it (WBFT-SM-055, with
// has_matching_round_change_and_prepares and the storage rule of
// WBFT-SM-054). The rebuilt set is complete when the event run lost no
// records, the dump run dropped none, and the engine run entered sequence
// h (branch INITIAL or CATCH_UP), which empties the set, before the
// outcome.
//
//   - Row 26: the step must hold the node's PRE-PREPARE broadcast (SEND),
//     whose frame must be justified for its view as for WBFT-SM-084, with
//     the sources of its ROUND-CHANGEs those of the rebuilt set and its
//     PREPAREs (by source, round and digest) the rebuilt
//     highest_prepared_justification. A missing broadcast and a message
//     that is not justified fail; a different justification fails when
//     the rebuilt set is complete and is undecided (OBSERVER_SCOPE)
//     otherwise.
//   - Row 27: a PRE-PREPARE broadcast in the step fails. Without a
//     prepared block in the rebuilt set the proposal is the node's pending
//     request, which no record shows (OBSERVER_SCOPE). With one and a
//     complete set, is_justified over the rebuilt set must be false: true
//     fails.
//
// Q is that of WBFT-SM-084. A run whose frame dump is not given is
// undecided (MISSING_DATA) where the payloads are needed.
type rcQuorumPropose struct{ check.Base }

// dumpRun is the frame records of one run of a dump, indexed.
type dumpRun struct {
	d         *frames.Dump
	byDedup   map[string]*frames.Record // dedup key -> a frame of the message
	byPayload map[string]*frames.Record // payload sha256 -> an outgoing frame
	dropped   bool
}

func (c rcQuorumPropose) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	dumps := map[[2]string]*dumpRun{}
	for _, d := range in.Frames {
		for _, recs := range check.FrameRuns(d) {
			if len(recs) > 0 {
				dumps[[2]string{strings.ToLower(recs[0].Node), recs[0].Run}] = indexDumpRun(d, recs)
			}
		}
	}
	for _, r := range in.Events.Runs {
		dr := dumps[[2]string{strings.ToLower(r.Node), r.ID}]
		for i, e := range r.Events {
			row, _ := e.Int("row")
			if e.Kind != "MSG_OUTCOME" || e.Code() != events.CodeRoundChange || e.Str("check") != "PROCESS" || e.View == nil || e.Step == nil ||
				(row != rowRoundChangeProposed && row != rowRoundChangeSelfCheck) {
				continue
			}
			c.decide(in, r, i, row, dr, out)
		}
	}
	return nil
}

func (c rcQuorumPropose) decide(in *check.Inputs, r *events.Run, i int, row int64, dr *dumpRun, out check.Emitter) {
	e := r.Events[i]
	engine, _ := e.Int("engine_run")
	what := fmt.Sprintf("quorum rule for %s, outcome row %d", e.View, row)
	var send *events.Event
	for _, x := range r.Events {
		if x.Kind == "SEND" && x.Code() == events.CodePreprepare && x.Str("cause") == "broadcast" && x.StepIs(*e.Step) {
			if run, _ := x.Int("engine_run"); run == engine {
				send = x
				break
			}
		}
	}
	q, how := quorumOf(in, r.Node, e.View.Seq)
	set := rebuildRoundChanges(r, i, engine, dr, q, how != "")
	if row == rowRoundChangeSelfCheck {
		switch {
		case send != nil:
			out.Emit(check.Fail(reqRCQuorumPropose, e, what+": the node sent a PRE-PREPARE in the step", send))
		case set.why != "":
			out.Emit(check.Undecided(reqRCQuorumPropose, e, set.reason, what+": "+set.why))
		case set.highestBlock == nil:
			out.Emit(check.Undecided(reqRCQuorumPropose, e, verdict.ObserverScope, what+fmt.Sprintf(": no prepared block among the %d stored ROUND-CHANGEs, so the proposal is the pending request, which no record shows", len(set.rcs))))
		case justify.IsJustified(*set.highestBlock, viewOf(e.View), set.rcs, set.prepares, q):
			out.Emit(check.Fail(reqRCQuorumPropose, e, what+fmt.Sprintf(": is_justified holds for the highest prepared block 0x%x with the %d stored ROUND-CHANGEs, Q = %d (%s)", *set.highestBlock, len(set.rcs), q, how)))
		default:
			out.Emit(check.Pass(reqRCQuorumPropose, e, what+fmt.Sprintf(": is_justified is false for the highest prepared block 0x%x, Q = %d (%s)", *set.highestBlock, q, how)))
		}
		return
	}
	if send == nil {
		out.Emit(check.Fail(reqRCQuorumPropose, e, what+": no PRE-PREPARE broadcast in the step"))
		return
	}
	var f *frames.Record
	if dr != nil {
		f = dr.byPayload[strings.TrimPrefix(strings.ToLower(send.Str("payload_sha256")), "0x")]
	}
	if f == nil {
		out.Emit(check.Undecided(reqRCQuorumPropose, e, verdict.MissingData, what+": the frame dump of the run does not hold the PRE-PREPARE sent", send))
		return
	}
	payload, err := dr.d.Payload(f)
	m, derr := message.Decode(message.CodePreprepare, payload)
	if err != nil || derr != nil {
		out.Emit(check.Undecided(reqRCQuorumPropose, e, verdict.MissingData, what+": the PRE-PREPARE sent is unreadable", send))
		return
	}
	j, bad := readJustification(m, payload)
	if bad != "" {
		out.Emit(check.Fail(reqRCQuorumPropose, e, what+": the PRE-PREPARE sent: "+bad, send))
		return
	}
	if scope := j.unrecovered(viewProposer(in, m.Sequence, m.Round).validators); scope != "" {
		out.Emit(check.Undecided(reqRCQuorumPropose, e, verdict.ObserverScope, what+": the PRE-PREPARE sent: "+scope, send))
		return
	}
	if how == "" {
		out.Emit(check.Undecided(reqRCQuorumPropose, e, verdict.MissingData, what+": Q unknown (no headers and no QUORUM record of the sequence)", send))
		return
	}
	if !justify.IsJustified(j.proposal, j.view, j.rcs, j.ps, q) {
		out.Emit(check.Fail(reqRCQuorumPropose, e, what+fmt.Sprintf(": the PRE-PREPARE sent is not justified: %s, Q = %d (%s)", j, q, how), send))
		return
	}
	diff := set.differs(j)
	switch {
	case diff == "":
		out.Emit(check.Pass(reqRCQuorumPropose, e, what+fmt.Sprintf(": sent a justified PRE-PREPARE (%s, Q = %d) with the stored ROUND-CHANGEs and highest prepared certificate", j, q), send))
	case set.why == "":
		out.Emit(check.Fail(reqRCQuorumPropose, e, what+": the PRE-PREPARE sent "+diff, send))
	default:
		out.Emit(check.Undecided(reqRCQuorumPropose, e, set.reason, what+": the PRE-PREPARE sent "+diff+"; "+set.why, send))
	}
}

// viewOf converts an event view.
func viewOf(v *events.View) justify.View {
	return justify.View{Sequence: v.SeqBig(), Round: v.RoundBig()}
}

// roundChangeSet is the round-change set of one view rebuilt from a run:
// one ROUND-CHANGE per source in storage order, and highest_prepared_*.
// why is empty when the set is complete; otherwise reason and why say
// what may be missing.
type roundChangeSet struct {
	rcs          []justify.RoundChange
	highestRound *big.Int
	highestBlock *[32]byte
	prepares     []justify.Prepare
	// signed is the signed payload [rc_payload, signature] of each
	// source's stored ROUND-CHANGE whose payload the dump holds.
	signed map[[20]byte][]byte
	reason verdict.Reason
	why    string
}

// rebuildRoundChanges rebuilds the ROUND-CHANGEs the node stored for the
// view of outcome i of run r (engine run engine) up to and including that
// outcome. withQ says whether Q is known; without it highest_prepared_* is
// unknown.
func rebuildRoundChanges(r *events.Run, i int, engine int64, dr *dumpRun, q uint64, withQ bool) *roundChangeSet {
	at := r.Events[i]
	if at.View == nil {
		return &roundChangeSet{reason: verdict.MissingData, why: "the record has no view"}
	}
	set := &roundChangeSet{signed: map[[20]byte][]byte{}}
	entered := false
	bySource := map[string]int{}
	incomplete := func(reason verdict.Reason, why string) {
		if set.why == "" {
			set.reason, set.why = reason, why
		}
	}
	for k := 0; k <= i; k++ {
		x := r.Events[k]
		if run, _ := x.Int("engine_run"); run != engine || x.View == nil || x.View.Seq != at.View.Seq {
			continue
		}
		if x.Kind == "ROUND_ENTER" && (x.Str("branch") == "INITIAL" || x.Str("branch") == "CATCH_UP") {
			entered = true
			continue
		}
		row, _ := x.Int("row")
		if x.Kind != "MSG_OUTCOME" || x.Code() != events.CodeRoundChange || x.Str("check") != "PROCESS" || x.View.Round != at.View.Round ||
			row < rowRoundChangeRejected+1 || row > rowRoundChangeStoredTo {
			continue
		}
		src := strings.ToLower(x.Str("source"))
		b, err := hex.DecodeString(strings.TrimPrefix(src, "0x"))
		if err != nil || len(b) != 20 {
			incomplete(verdict.MissingData, "a stored ROUND-CHANGE has no source")
			continue
		}
		rc := justify.RoundChange{View: viewOf(x.View)}
		copy(rc.Source[:], b)
		var pr *big.Int
		var pb *[32]byte
		var ps []justify.Prepare
		if f := dr.frameOf(x.Str("dedup_key")); f != nil {
			var signed []byte
			pr, pb, ps, signed = storedPair(dr.d, f, &rc)
			set.signed[rc.Source] = signed
		} else {
			incomplete(verdict.MissingData, "the frame dump does not hold a stored ROUND-CHANGE of "+src)
		}
		if n, ok := bySource[src]; ok {
			set.rcs[n] = rc
		} else {
			bySource[src] = len(set.rcs)
			set.rcs = append(set.rcs, rc)
		}
		if pr != nil && (set.highestRound == nil || pr.Cmp(set.highestRound) > 0) {
			if !withQ {
				incomplete(verdict.MissingData, "Q unknown (no headers and no QUORUM record of the sequence)")
			} else if matching(pr, rc.PreparedDigest, ps, q) {
				set.highestRound, set.highestBlock, set.prepares = pr, pb, ps
			}
		}
	}
	switch {
	case len(r.Lost) > 0:
		incomplete(verdict.MissingData, "the event run lost records")
	case dr == nil:
		incomplete(verdict.MissingData, "no frame dump of the run")
	case dr.dropped:
		incomplete(verdict.MissingData, "the frame dump of the run dropped records")
	case !entered:
		incomplete(verdict.ObserverScope, "the engine run did not enter sequence "+at.View.Seq+" before the outcome, so earlier stored ROUND-CHANGEs are not observed")
	}
	return set
}

// frameOf returns a frame of the message of dedup key k, or nil.
func (dr *dumpRun) frameOf(k string) *frames.Record {
	if dr == nil || k == "" {
		return nil
	}
	return dr.byDedup[strings.ToLower(k)]
}

// storedPair reads the payload of a stored ROUND-CHANGE: it sets the
// prepared pair of rc and returns (pr, block hash, prepares) as
// round_changes.add receives them (WBFT-SM-054: all three only with a
// prepared round, a prepared block of the sequence and a non-empty
// justification), and the message's signed payload [rc_payload,
// signature].
func storedPair(d *frames.Dump, f *frames.Record, rc *justify.RoundChange) (pr *big.Int, pb *[32]byte, ps []justify.Prepare, signed []byte) {
	payload, err := d.Payload(f)
	if err != nil {
		return nil, nil, nil, nil
	}
	if outer, err := rlp.Items(payload); err == nil && len(outer) > 0 {
		signed = outer[0].Raw
	}
	m, err := message.Decode(message.CodeRoundChange, payload)
	if err != nil {
		return nil, nil, nil, signed
	}
	if m.HasDigest {
		rc.PreparedRound, rc.PreparedDigest = m.PreparedRound, m.Digest
	}
	body, err := message.DecodeRoundChangeBody(payload)
	if err != nil || m.PreparedRound == nil || body.PreparedHeader == nil || len(body.Justification) == 0 {
		return nil, nil, nil, signed
	}
	h, err := header.Decode(body.PreparedHeader)
	if err != nil || h.Number.Cmp(m.Sequence) != 0 {
		return nil, nil, nil, signed
	}
	var hash [32]byte
	if b, err := hex.DecodeString(strings.TrimPrefix(h.Hash(), "0x")); err == nil {
		copy(hash[:], b)
	}
	for _, raw := range body.Justification {
		p, err := message.Decode(message.CodePrepare, raw)
		if err != nil {
			return nil, nil, nil, signed
		}
		ps = append(ps, justify.Prepare{Source: p.Signer, View: justify.View{Sequence: p.Sequence, Round: p.Round}, Digest: p.Digest})
	}
	return m.PreparedRound, &hash, ps, signed
}

// matching is has_matching_round_change_and_prepares (A-05 §11.3): at
// least Q PREPAREs of distinct sources (the first of each), all for the
// prepared round and digest.
func matching(pr *big.Int, pd [32]byte, ps []justify.Prepare, q uint64) bool {
	seen := map[[20]byte]bool{}
	n := uint64(0)
	for _, p := range ps {
		if seen[p.Source] {
			continue
		}
		seen[p.Source] = true
		n++
		if p.Digest != pd || p.View.Round.Cmp(pr) != 0 {
			return false
		}
	}
	return n >= q
}

// differs says how the justification of a sent PRE-PREPARE differs from
// the rebuilt set, or is empty when its ROUND-CHANGE sources and its
// PREPAREs (source, round, digest) are those of the set.
func (set *roundChangeSet) differs(j *proposalJustification) string {
	key := func(s [20]byte) string { return "0x" + hex.EncodeToString(s[:]) }
	var want, got []string
	for _, rc := range set.rcs {
		want = append(want, key(rc.Source))
	}
	for _, rc := range j.rcs {
		got = append(got, key(rc.Source))
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		return fmt.Sprintf("carries ROUND-CHANGEs of %v, the node stored those of %v", got, want)
	}
	pkey := func(p justify.Prepare) string { return fmt.Sprintf("%s/%s/%x", key(p.Source), p.View.Round, p.Digest) }
	var wp, gp []string
	for _, p := range set.prepares {
		wp = append(wp, pkey(p))
	}
	for _, p := range j.ps {
		gp = append(gp, pkey(p))
	}
	slices.Sort(wp)
	slices.Sort(gp)
	if !slices.Equal(wp, gp) {
		return fmt.Sprintf("carries %d PREPAREs, the highest prepared certificate the node stored has %d (or other ones)", len(gp), len(wp))
	}
	return ""
}
