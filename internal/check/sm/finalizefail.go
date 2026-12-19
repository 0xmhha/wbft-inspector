package sm

import (
	"context"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(rcOnFinalizeFail{check.Base{ID: "sm.rc_on_finalize_fail", Reqs: []string{"WBFT-SM-049"}, Kinds: []check.Kind{check.Events}, ReadsLogs: true}})
}

// rowCommitFinalizeFailed is the row of the outcome table (A-05 section 16)
// of a COMMIT that reaches the quorum and whose finalize fails.
const rowCommitFinalizeFailed = 22

// rcOnFinalizeFail decides WBFT-SM-049: if app.finalize fails, the node
// broadcasts a ROUND-CHANGE for current.view.round + 1 without changing its
// view or state.
//
// One instance per COMMIT outcome of row 22 (the quorum was reached and
// finalize failed). In the step of that COMMIT the node must broadcast a
// ROUND-CHANGE for (h, r + 1), where (h, r) is the view of the COMMIT, and
// must neither enter another view nor leave Committed. A missing
// ROUND-CHANGE is undecided when the signer refused it or the node was not
// seen to be a validator in the sequence (check.MissingSend), and a
// ROUND-CHANGE record without a view is undecided.
type rcOnFinalizeFail struct{ check.Base }

func (c rcOnFinalizeFail) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-049"
	member := check.Members(in)
	check.Walk(in, func(r *events.Run, i int, _ *events.State) {
		e := r.Events[i]
		if e.Kind != "MSG_OUTCOME" || e.Code() != events.CodeCommit || e.Step == nil {
			return
		}
		if row, ok := e.Int("row"); !ok || row != rowCommitFinalizeFailed {
			return
		}
		s := check.StepOf(r, i)
		v := e.View
		if v == nil {
			if _, q := s.FindBefore(i, quorum("COMMIT")); q != nil {
				v = q.View
			}
		}
		if v == nil {
			out.Emit(check.Undecided(req, e, verdict.MissingData, "failed finalize without the view of its COMMIT"))
			return
		}
		want := &events.View{Seq: v.Seq, Round: check.Plus(v.Round, 1)}
		if _, x := s.Find(-1, check.IsKind("ROUND_ENTER")); x != nil {
			out.Emit(check.Fail(req, e, "the node entered "+x.View.String()+" after the failed finalize of "+v.String(), x))
			return
		}
		ci, committed := s.Find(-1, stateTo("Committed"))
		if _, x := s.Find(ci, check.IsKind("STATE")); committed != nil && x != nil {
			out.Emit(check.Fail(req, e, "the node left Committed for "+x.Str("to")+" after the failed finalize of "+v.String(), committed, x))
			return
		}
		_, send := s.Find(-1, func(x *events.Event) bool { return x.IsSend(events.CodeRoundChange, "broadcast") })
		switch {
		case send == nil:
			out.Emit(check.MissingSend(req, e, s, member, v.Seq, "ROUND-CHANGE after the failed finalize of "+v.String()))
		case send.View == nil:
			out.Emit(check.Undecided(req, e, verdict.MissingData, "the ROUND-CHANGE after the failed finalize of "+v.String()+" was recorded without its view", send))
		case !send.View.Equal(want):
			out.Emit(check.Fail(req, e, "ROUND-CHANGE for "+send.View.String()+" after the failed finalize of "+v.String()+", want "+want.String(), send))
		default:
			out.Emit(check.Pass(req, e, "ROUND-CHANGE for "+want.String()+" after the failed finalize, in view "+v.String(), send))
		}
	})
	return nil
}
