package sm

import (
	"context"
	"fmt"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(noSendOutsideValidatorSet{check.Base{ID: "sm.no_send_non_validator", Reqs: []string{"WBFT-SM-003"},
		Kinds: []check.Kind{check.Events, check.Headers, check.ChainConfig}, ReadsLogs: true}})
}

// noSendOutsideValidatorSet decides WBFT-SM-003: a node does not send a
// consensus message of its own while its address is not a member of its
// validator set.
//
// The validator set of sequence h is the one of the epoch header that
// governs h (headers.Range.Validators with the chain configuration's epoch
// length), read from the headers given (--rpc, --blocks). The node's own
// messages are its SEND records of a consensus code with the cause
// broadcast, retry or replay (a relay carries another node's message), in
// the view of the record or, without one, the view the node entered last.
// One instance per node, run and sequence it sent in, anchored at its first
// own send there: it passes when the node's address is in the set and fails
// otherwise. A sequence whose governing epoch header the headers do not
// give is undecided (MISSING_ANCESTOR).
type noSendOutsideValidatorSet struct{ check.Base }

func (c noSendOutsideValidatorSet) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = "WBFT-SM-003"
	if in.Headers == nil || in.Headers.Source == nil {
		return nil
	}
	type set struct {
		members map[string]bool
		err     error
	}
	sets := map[string]*set{} // sequence -> its validator set
	seen := map[[3]string]bool{}
	check.Walk(in, func(r *events.Run, i int, st *events.State) {
		e := r.Events[i]
		if e.Kind != "SEND" || e.Code() < events.CodePreprepare || e.Code() > events.CodeRoundChange {
			return
		}
		switch e.Str("cause") {
		case "broadcast", "retry", "replay":
		default:
			return
		}
		v := e.View
		if v == nil {
			v = st.View
		}
		if v == nil || v.SeqBig() == nil || !v.SeqBig().IsUint64() {
			return
		}
		k := [3]string{r.Node, r.ID, v.Seq}
		if seen[k] {
			return
		}
		seen[k] = true
		s := sets[v.Seq]
		if s == nil {
			s = &set{members: map[string]bool{}}
			addrs, err := in.Headers.Validators(v.SeqBig().Uint64(), in.Config)
			s.err = err
			for _, a := range addrs {
				s.members[strings.ToLower(a)] = true
			}
			sets[v.Seq] = s
		}
		switch {
		case s.err != nil:
			out.Emit(check.Undecided(req, e, verdict.MissingAncestor, "the validator set of sequence "+v.Seq+" is unknown: "+s.err.Error()))
		case s.members[strings.ToLower(r.Node)]:
			out.Emit(check.Pass(req, e, fmt.Sprintf("the node sent its own messages in sequence %s as one of its %d validators", v.Seq, len(s.members))))
		default:
			out.Emit(check.Fail(req, e, fmt.Sprintf("the node sent its own %s in sequence %s, whose %d validators do not include it", codeName(e.Code()), v.Seq, len(s.members))))
		}
	})
	return nil
}

// codeName names a consensus message code.
func codeName(code int64) string {
	switch code {
	case events.CodePreprepare:
		return "PRE-PREPARE"
	case events.CodePrepare:
		return "PREPARE"
	case events.CodeCommit:
		return "COMMIT"
	}
	return "ROUND-CHANGE"
}
