package check

import (
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/catalog"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestPublicOnly: a failure stays a verdict only on a node whose every
// declaration is a named public behaviour, and only for a requirement
// none of them changes.
func TestPublicOnly(t *testing.T) {
	defaults := []string{"one_round0_proposal", "bad_block_release_mark", "parent_epoch_lookup", "integer_quorum", "checked_proposer_policy"}
	mitigations := []string{"commit_watchdog", "bind_prior_head", "verify_merged_prev_seals"}
	cases := []struct {
		node          events.NodeInfo
		req           string
		only, changes bool
	}{
		{events.NodeInfo{Behaviours: defaults}, "WBFT-SM-083", true, false},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-HDR-071", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-APP-003", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-SM-032", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-SM-082", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-VAL-002", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-VAL-003", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-PARAM-032", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-PARAM-034", true, true},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-PARAM-020", true, false},
		{events.NodeInfo{Behaviours: defaults}, "WBFT-VAL-001", true, false},
		{events.NodeInfo{Behaviours: defaults[1:]}, "WBFT-SM-082", true, false},
		{events.NodeInfo{Behaviours: append(defaults, "other")}, "WBFT-SM-083", false, false},
		{events.NodeInfo{Behaviours: defaults, Unnamed: true}, "WBFT-SM-083", false, false},
		{events.NodeInfo{Behaviours: append(defaults, mitigations...)}, "WBFT-SM-050", true, true},
		{events.NodeInfo{Behaviours: append(defaults, mitigations...)}, "WBFT-TIMER-016", true, true},
		{events.NodeInfo{Behaviours: append(defaults, mitigations...)}, "WBFT-TIMER-015", true, true},
		{events.NodeInfo{Behaviours: append(defaults, mitigations...)}, "WBFT-TIMER-017", true, true},
		{events.NodeInfo{Behaviours: append(defaults, mitigations...)}, "WBFT-SM-030", true, false},
		{events.NodeInfo{Behaviours: append(defaults, mitigations[1:]...)}, "WBFT-SM-050", true, false},
		{events.NodeInfo{Behaviours: append(defaults, mitigations[1:]...)}, "WBFT-TIMER-015", true, false},
		{events.NodeInfo{Behaviours: append(defaults, mitigations[1:]...)}, "WBFT-TIMER-017", true, false},
		// advance_on_commit_header_failure leaves the decided view after a
		// failed finalize (WBFT-SM-049, -050, -051); the retry it arms is
		// still armed for the new round, so WBFT-SM-052 holds.
		{events.NodeInfo{Behaviours: append(defaults, "advance_on_commit_header_failure")}, "WBFT-SM-049", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "advance_on_commit_header_failure")}, "WBFT-SM-050", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "advance_on_commit_header_failure")}, "WBFT-SM-051", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "advance_on_commit_header_failure")}, "WBFT-SM-052", true, false},
		{events.NodeInfo{Behaviours: append(defaults, "advance_on_commit_header_failure")}, "WBFT-TIMER-016", true, false},
		// disconnect_invalid_signers disconnects a peer that sent too many
		// frames with an unrecoverable signature (WBFT-NET-044 keeps it).
		{events.NodeInfo{Behaviours: append(defaults, "disconnect_invalid_signers")}, "WBFT-NET-044", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "disconnect_invalid_signers")}, "WBFT-NET-043", true, false},
		// pause_on_resync stops the core during a synchronisation after the
		// first one, which SNET-SYNC-030 forbids.
		{events.NodeInfo{Behaviours: append(defaults, "pause_on_resync")}, "SNET-SYNC-030", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "pause_on_resync")}, "SNET-SYNC-031", true, false},
		// limit_first_sync_stop starts the core during a synchronisation
		// before the first successful one, which SNET-SYNC-030 forbids.
		{events.NodeInfo{Behaviours: append(defaults, "limit_first_sync_stop")}, "SNET-SYNC-030", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "limit_first_sync_stop")}, "SNET-SYNC-031", true, false},
		// require_low_s_messages ignores a received message whose outer
		// signature has a high S, which WBFT-CRYPTO-014 accepts.
		{events.NodeInfo{Behaviours: append(defaults, "require_low_s_messages")}, "WBFT-CRYPTO-014", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "require_low_s_messages")}, "WBFT-MSG-003", true, true},
		// The equivocation check recovers the received frames itself and
		// accepts a high S, so a pair may hold a message the node ignored.
		{events.NodeInfo{Behaviours: append(defaults, "require_low_s_messages")}, "WBFT-SEC-041", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "require_low_s_messages")}, "WBFT-NET-043", true, false},
		// require_canonical_round_changes ignores a received ROUND-CHANGE
		// whose re-encoding differs from its bytes, which WBFT-MSG-032 and
		// WBFT-ENC-090 accept.
		{events.NodeInfo{Behaviours: append(defaults, "require_canonical_round_changes")}, "WBFT-MSG-032", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "require_canonical_round_changes")}, "WBFT-ENC-090", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "require_canonical_round_changes")}, "WBFT-MSG-033", true, false},
		// ignore_local_bad_blocks skips the bad-block records of local
		// causes in the proposal check (WBFT-HDR-061), the release of a
		// prepared block (WBFT-SM-024) and the votes and decision on a bad
		// block (WBFT-SEC-081, WBFT-APP-100); the record itself is kept
		// (WBFT-APP-004).
		{events.NodeInfo{Behaviours: append(defaults, "ignore_local_bad_blocks")}, "WBFT-HDR-061", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "ignore_local_bad_blocks")}, "WBFT-SM-024", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "ignore_local_bad_blocks")}, "WBFT-SEC-081", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "ignore_local_bad_blocks")}, "WBFT-APP-100", true, true},
		{events.NodeInfo{Behaviours: append(defaults, "ignore_local_bad_blocks")}, "WBFT-APP-004", true, false},
		{events.NodeInfo{Behaviours: append(defaults, "ignore_local_bad_blocks")}, "WBFT-HDR-060", true, false},
	}
	for _, c := range cases {
		only, changes := publicOnly(&c.node, c.req)
		if only != c.only || changes != c.changes {
			t.Errorf("%v %s: only %v changes %v, want %v %v", c.node.Behaviours, c.req, only, changes, c.only, c.changes)
		}
	}
	// The requirements named are requirements of the catalog.
	for b, reqs := range PublicBehaviours {
		for _, id := range reqs {
			if _, ok := catalog.Lookup(id); !ok {
				t.Errorf("%s: %s is not a requirement of the catalog", b, id)
			}
		}
	}
}

// TestDisconnectInvalidSignersUndecidesNoKickRule: a failure of WBFT-NET-044
// (a node does not disconnect a peer for an ignored message) on a node that
// declares disconnect_invalid_signers is undecided (NOT_IN_BUILD), and a
// failure of a neighbouring frame rule stays a failure. Without the option
// the WBFT-NET-044 failure is kept.
func TestDisconnectInvalidSignersUndecidesNoKickRule(t *testing.T) {
	defaults := []string{"one_round0_proposal", "bad_block_release_mark"}
	for _, c := range []struct {
		behaviours []string
		req        string
		want       verdict.Verdict
	}{
		{append(defaults, "disconnect_invalid_signers"), "WBFT-NET-044", verdict.CannotDecide},
		{append(defaults, "disconnect_invalid_signers"), "WBFT-NET-043", verdict.Fail},
		{defaults, "WBFT-NET-044", verdict.Fail},
	} {
		r := &frames.Record{Input: "frames", Node: "0xaa", Run: "r", Seq: 1}
		in := &Inputs{Events: &events.Set{Nodes: map[string]*events.NodeInfo{"0xaa": {Address: "0xaa", Optional: true, Behaviours: c.behaviours}}}}
		out := &Outcome{Instances: map[string][]verdict.Instance{c.req: {FrameInstance(c.req, r, verdict.Fail, "", "the node closed the stream")}}}
		applyOptional(in, out)
		got := out.Instances[c.req][0]
		if got.Verdict != c.want || c.want == verdict.CannotDecide && got.Reason != verdict.NotInBuild {
			t.Errorf("%v %s: %s (%s), want %s", c.behaviours, c.req, got.Verdict, got.Reason, c.want)
		}
	}
}
