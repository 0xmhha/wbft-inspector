package check_test

import (
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestNewRoundProposer decides WBFT-SM-026 on the honest simulator run:
// for each view the node enters, the proposer, the validator-set digest
// and is_proposer agree with calc_proposer over the epoch's validators and
// the Coinbase of the parent header. The tests change the node's own
// records; the blocks are not changed.
func TestNewRoundProposer(t *testing.T) {
	const req = "WBFT-SM-026"
	blocks := simBlocks(t, 0, 8)
	enters := func(r []rec) []string {
		var out []string
		for _, x := range r {
			if x["kind"] == "ROUND_ENTER" {
				out = append(out, seqOf(x))
			}
		}
		return out
	}
	other := func(r []rec, seq string) string { // a validator that is not the record's proposer
		p := r[index(t, r, seq)]["proposer"]
		for _, a := range []string{"0x24667eecdc879d40c9396d604ef787f341fff494", "0x6ec929eceadbb91ee11394270ea90d60d11c70fe"} {
			if a != p {
				return a
			}
		}
		return ""
	}
	fails := func(t *testing.T, r []rec, want string) {
		t.Helper()
		res := decideSim(t, r, blocks, 1, 8)[req]
		if res.Fail != 1 || !strings.Contains(res.Violations[0].Message, want) {
			t.Errorf("%d failures %v, want one with %q", res.Fail, res.Violations, want)
		}
	}
	t.Run("the honest run", func(t *testing.T) {
		r := simRecs(t)
		res := decideSim(t, r, blocks, 1, 8)[req]
		if res.Verdict != verdict.Pass || res.Pass != len(enters(r)) {
			t.Errorf("verdict %s with %d passed, want PASS with the fixture's %d views", res.Verdict, res.Pass, len(enters(r)))
		}
	})
	t.Run("another proposer", func(t *testing.T) {
		r := simRecs(t)
		e := enters(r)[3]
		fails(t, set(t, r, e, "proposer", other(r, e)), "calc_proposer gives")
	})
	t.Run("another validator-set digest", func(t *testing.T) {
		r := simRecs(t)
		fails(t, set(t, r, enters(r)[3], "valset_digest", "0x"+strings.Repeat("11", 32)), "valset_digest 0x1111")
	})
	t.Run("is_proposer wrong", func(t *testing.T) {
		r := simRecs(t)
		e := enters(r)[3]
		was, _ := r[index(t, r, e)]["is_proposer"].(bool)
		fails(t, set(t, r, e, "is_proposer", !was), "is_proposer")
	})
	t.Run("the node on another branch", func(t *testing.T) {
		r := simRecs(t)
		var head string
		for _, x := range r {
			if x["kind"] == "NEW_HEAD" && x["number"] == "3" {
				head = seqOf(x)
			}
		}
		res := decideSim(t, set(t, r, head, "hash", "0x"+strings.Repeat("22", 32)), blocks, 1, 8)[req]
		if res.Fail != 0 || res.Reasons[verdict.InconsistentInput] == 0 {
			t.Errorf("%d failures, reasons %v; want INCONSISTENT_INPUT", res.Fail, res.Reasons)
		}
	})
	t.Run("headers without the epoch header", func(t *testing.T) {
		res := decideSim(t, simRecs(t), simBlocks(t, 1, 8), 1, 8)[req]
		if res.Pass != 0 || res.Reasons[verdict.MissingAncestor] == 0 {
			t.Errorf("%d passed, reasons %v; want only MISSING_ANCESTOR", res.Pass, res.Reasons)
		}
	})
}
