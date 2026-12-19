package check_test

import (
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestHeaderSealQuorum decides WBFT-SM-086 on the honest simulator run:
// the headers of blocks 1 to 8 and the node's announced heads have Q = 3
// sealers of 4 validators each. The fixture has one node's stream and no
// frame dump, so a sealer's vote is shown only when that node processed
// it: in the view it decided, or as an extra seal (the headers of blocks 2
// and 7 carry a COMMIT the node stored as one). The node imported block 8
// without deciding it (no FINALIZE_HANDOVER), so the members of that
// block's header and announced head are undecided. Copies of the node's
// NEW_HEAD records change the announced variant; the blocks are not
// changed.
func TestHeaderSealQuorum(t *testing.T) {
	const req = "WBFT-SM-086"
	blocks := simBlocks(t, 0, 8)
	heads := func(r []rec) []string {
		var out []string
		for _, x := range r {
			if x["kind"] == "NEW_HEAD" {
				out = append(out, seqOf(x))
			}
		}
		return out
	}
	t.Run("the honest run", func(t *testing.T) {
		r := simRecs(t)
		res := decideSim(t, r, blocks, 1, 8)
		// Two instances per block header and per announced head; the
		// members of two variants are undecided.
		if want := 2*(8+len(heads(r))) - 2; res[req].Pass != want || res[req].Fail != 0 || res[req].Reasons[verdict.ObserverScope] != 2 {
			t.Errorf("%d passed, %d failed, reasons %v; want %d passed and 2 OBSERVER_SCOPE", res[req].Pass, res[req].Fail, res[req].Reasons, want)
		}
		for _, u := range res[req].Undecided {
			if !strings.Contains(u.Message, "block 8 ") {
				t.Errorf("undecided: %s", u.Message)
			}
		}
	})
	t.Run("an announced head with a fourth COMMIT sealer", func(t *testing.T) {
		r := simRecs(t)
		r = set(t, r, heads(r)[2], "committed_sealers", sealers(0, 1, 2, 3))
		res := decideSim(t, r, blocks, 1, 8)
		wantVerdict(t, res, verdict.Fail, req)
		if res[req].Fail != 1 || !strings.Contains(res[req].Violations[0].Message, "4 COMMIT sealers; Q(V(3)) = 3 of 4 validators") {
			t.Errorf("%d failures: %v", res[req].Fail, res[req].Violations)
		}
	})
	t.Run("an announced head with a sealer outside the validator set", func(t *testing.T) {
		r := simRecs(t)
		r = set(t, r, heads(r)[0], "prepared_sealers", sealers(0, 2, 7))
		res := decideSim(t, r, blocks, 1, 8)
		wantVerdict(t, res, verdict.Fail, req)
		if res[req].Fail != 1 || !strings.Contains(res[req].Violations[0].Message, "PREPARE sealer index 7; V(1) has 4 validators") {
			t.Errorf("%d failures: %v", res[req].Fail, res[req].Violations)
		}
	})
	t.Run("an announced head of a round without recorded votes", func(t *testing.T) {
		r := simRecs(t)
		r = set(t, r, heads(r)[1], "round", "5")
		res := decideSim(t, r, blocks, 1, 8)
		wantVerdict(t, res, verdict.CannotDecide, req)
		if res[req].Fail != 0 || res[req].Reasons[verdict.ObserverScope] != 3 {
			t.Errorf("reasons %v, want one OBSERVER_SCOPE instance more than the honest run's 2", res[req].Reasons)
		}
	})
	t.Run("headers without the epoch header", func(t *testing.T) {
		res := decideSim(t, simRecs(t), simBlocks(t, 1, 8), 1, 8)
		wantVerdict(t, res, verdict.CannotDecide, req)
		if res[req].Pass != 0 || res[req].Reasons[verdict.MissingAncestor] == 0 {
			t.Errorf("%d passed, reasons %v; want only MISSING_ANCESTOR", res[req].Pass, res[req].Reasons)
		}
	})
}
