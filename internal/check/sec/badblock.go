package sec

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(noReprepareBadBlock{check.Base{ID: "sec.no_reprepare_bad_block", Reqs: []string{reqNoReprepare},
		Kinds: []check.Kind{check.Events, check.Frames}}})
}

const reqNoReprepare = "WBFT-SEC-081"

// noReprepareBadBlock decides WBFT-SEC-081: after a node recorded a block
// at height h as bad, it sends no PREPARE or COMMIT for that block at h.
// The bad-block records are the node's IMPORT_FAIL events with
// recorded_bad; the votes are the PREPARE and COMMIT frames the node signed
// and sent (its frame dump), whose sequence is h and digest the block hash.
//
// A node checks a proposal against its bad-block records when it accepts
// it, and it votes for the accepted proposal of its view. So a vote after the
// record breaks the rule when the node accepted the proposal of the vote's
// view (PREPREPARE_ACCEPT) after the record too. An import slower than the
// round timer can fail between the two.
//
// One instance per bad block of a node (its first IMPORT_FAIL record of
// the hash):
//
//   - a vote sent after the record for a proposal accepted after it fails
//     it;
//   - such a vote leaves it undecided when the node had recorded ten bad
//     blocks above h by then (OBSERVER_SCOPE; the record may have been
//     dropped, so the protection may have ended), when the node had accepted
//     the proposal before the record (OBSERVER_SCOPE), or when the events do
//     not show the acceptance (MISSING_DATA);
//   - no such vote passes it when the node's frame dump has records after
//     the bad-block record and lost none; otherwise it is undecided
//     (MISSING_DATA).
//
// The time of a vote is that of the node's SEND record of its payload, since
// a slow peer can get the frame later; without the record it is the time of
// the frame. The record persists across restarts, so votes of later runs
// count. Times are the node's wall clock in both inputs.
type noReprepareBadBlock struct{ check.Base }

type sentVote struct {
	r     *frames.Record
	at    time.Time
	seq   string
	round string
	hash  string
	name  string
}

// ownRecords are the records of the nodes' votes and acceptances.
type ownRecords struct {
	sends   map[[2]string]*events.Event   // node, payload hash: the first broadcast
	accepts map[[4]string][]*events.Event // node, sequence, round, digest
}

func readOwnRecords(in *check.Inputs) ownRecords {
	o := ownRecords{map[[2]string]*events.Event{}, map[[4]string][]*events.Event{}}
	for _, r := range in.Events.Runs {
		for _, e := range r.Events {
			switch {
			case e.Kind == "SEND" && e.Str("cause") == "broadcast":
				k := [2]string{e.Node, strings.TrimPrefix(strings.ToLower(e.Str("payload_sha256")), "0x")}
				if o.sends[k] == nil {
					o.sends[k] = e
				}
			case e.Kind == "PREPREPARE_ACCEPT" && e.View != nil:
				k := [4]string{e.Node, e.View.Seq, e.View.Round, strings.ToLower(e.Str("digest"))}
				o.accepts[k] = append(o.accepts[k], e)
			}
		}
	}
	return o
}

func (c noReprepareBadBlock) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	bad, nodes := check.BadBlocks(in)
	own := readOwnRecords(in)
	votes := map[string][]sentVote{}
	last := map[string]time.Time{} // the node's latest frame record
	lost := map[string]bool{}
	for _, d := range in.Frames {
		cache := map[string]*message.Message{}
		for _, recs := range check.FrameRuns(d) {
			for _, r := range recs {
				if t, err := time.Parse(time.RFC3339Nano, r.TWall); err == nil && t.After(last[r.Node]) {
					last[r.Node] = t
				}
				if r.Type == "dropped" {
					lost[r.Node] = true
				}
				if r.Type != "frame" || r.Dir != "out" {
					continue
				}
				code, err := strconv.ParseUint(strings.TrimPrefix(r.Code, "0x"), 16, 64)
				if err != nil || (code != message.CodePrepare && code != message.CodeCommit) {
					continue
				}
				m := check.Decode(d, r, code, cache)
				if m == nil || "0x"+hex.EncodeToString(m.Signer[:]) != r.Node {
					continue
				}
				at, err := time.Parse(time.RFC3339Nano, r.TWall)
				if err != nil {
					continue
				}
				name := map[uint64]string{message.CodePrepare: "PREPARE", message.CodeCommit: "COMMIT"}[code]
				votes[r.Node] = append(votes[r.Node], sentVote{r: r, at: at, seq: m.Sequence.String(), round: m.Round.String(), hash: "0x" + hex.EncodeToString(m.Digest[:]), name: name})
			}
		}
	}
	for _, node := range nodes {
		bs := bad[node]
		for _, b := range bs {
			what := fmt.Sprintf("bad block %s at height %s", b.Hash, b.Number)
			var fail, unseen, lapsed, early *sentVote
			for i := range votes[node] {
				v := &votes[node][i]
				if v.seq != b.Number || v.hash != b.Hash {
					continue
				}
				if s := own.sends[[2]string{node, v.r.Payload}]; s != nil && b.Before(s) || s == nil && !v.at.After(b.At) {
					continue
				}
				accepted := own.accepts[[4]string{node, v.seq, v.round, v.hash}]
				first := &fail
				switch {
				case b.Lapsed(bs, v.at):
					first = &lapsed
				case len(accepted) == 0:
					first = &unseen
				case !slices.ContainsFunc(accepted, func(e *events.Event) bool { return !b.Before(e) }):
					first = &early
				}
				if *first == nil || v.at.Before((*first).at) {
					*first = v
				}
			}
			undecided := func(v *sentVote, reason verdict.Reason, why string) {
				inst := check.Undecided(reqNoReprepare, b.Event, reason, fmt.Sprintf("the node sent %s for the %s after it recorded the block as bad%s", v.name, what, why))
				inst.Evidence = append(inst.Evidence, check.FramePointer(v.r))
				out.Emit(inst)
			}
			switch {
			case fail != nil:
				inst := check.Fail(reqNoReprepare, b.Event, fmt.Sprintf("the node sent %s for the %s after it recorded the block as bad", fail.name, what))
				inst.Evidence = append(inst.Evidence, check.FramePointer(fail.r))
				out.Emit(inst)
			case unseen != nil:
				undecided(unseen, verdict.MissingData, "; the events do not show when it accepted the proposal of the vote's view")
			case lapsed != nil:
				undecided(lapsed, verdict.ObserverScope, fmt.Sprintf(" and %d blocks above it; the record may have been dropped", check.BadRetention))
			case early != nil:
				undecided(early, verdict.ObserverScope, ", but had accepted its proposal before")
			case !last[node].After(b.At) || lost[node]:
				out.Emit(check.Undecided(reqNoReprepare, b.Event, verdict.MissingData,
					fmt.Sprintf("no complete frame dump of the node after it recorded the %s", what)))
			default:
				out.Emit(check.Pass(reqNoReprepare, b.Event, fmt.Sprintf("the node sent no PREPARE or COMMIT for the %s after recording it", what)))
			}
		}
	}
	return nil
}
