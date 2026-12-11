package check

import (
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/catalog"
	"github.com/0xmhha/wbft-inspector/internal/events"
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
