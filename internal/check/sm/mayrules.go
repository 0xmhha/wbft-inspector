package sm

import (
	"context"
	"fmt"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// The MAY rules of A-05 that allow a behaviour rather than require one
// (WBFT-SM-078, -080, -081, -082, -091) have no failure of their own: what
// the allowed behaviour leads to is decided by the checkers of the rules it
// touches. Their checkers observe the behaviour: one PASS instance per
// occurrence, whose message says that the behaviour is allowed and not a
// defect, and NOT_EXERCISED without one. They never fail.

func init() {
	ev := []check.Kind{check.Events}
	check.Register(ownVoteExtra{check.Base{ID: "sm.own_vote_extra", Reqs: []string{"WBFT-SM-078"}, Kinds: ev, ReadsLogs: true}})
}

// observed returns the PASS instance of an allowed behaviour seen at e.
func observed(req string, e *events.Event, msg string, more ...*events.Event) verdict.Instance {
	return check.Pass(req, e, "MAY, observed (not a defect): "+msg, more...)
}

// ownVoteExtra observes WBFT-SM-078: a node's own PREPARE (COMMIT) may be
// processed after the node reached Prepared (Committed) on other
// validators' messages; it is then handled as an extra seal and is absent
// from the PreparedSeal (CommittedSeal) the node builds. One instance per
// outcome of an own PREPARE or COMMIT (MSG_OUTCOME via self) of check
// EXTRA_SEAL. The seal lists of the decision are decided by WBFT-SM-047 and
// WBFT-SM-048, the self-delivery by WBFT-SM-014 and the handling of the
// extra seal by WBFT-SM-064.
type ownVoteExtra struct{ check.Base }

func (c ownVoteExtra) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-078"
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "MSG_OUTCOME" || e.Str("via") != "self" || e.Str("check") != "EXTRA_SEAL" {
			return
		}
		what := map[int64]string{events.CodePrepare: "PREPARE", events.CodeCommit: "COMMIT"}[e.Code()]
		if what == "" {
			return
		}
		row, _ := e.Int("row")
		out.Emit(observed(req, e, fmt.Sprintf("the node's own %s of %s was processed as an extra seal (row %d), after the node had reached the state of that vote's quorum on other validators' votes", what, e.View, row)))
	})
	return nil
}
