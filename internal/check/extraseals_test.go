package check_test

import (
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestExtraSealMerge decides WBFT-SM-067 on the honest simulator run. The
// node proposes blocks 4 and 8. Block 4 carries the sealers of its head 3
// ([1 2 3] in both lists; the node held no extra seal of (3, 0)). Block 8
// carries its head 7's sealers [1 2 3] and validator 0's PREPARE and
// COMMIT for (7, 0), which the node stored as extra seals, the COMMIT
// after it entered sequence 8 and before its PRE-PREPARE. The tests change
// the node's own records; the blocks are not changed.
func TestExtraSealMerge(t *testing.T) {
	const req = "WBFT-SM-067"
	blocks := simBlocks(t, 0, 8)
	find := func(r []rec, match func(rec) bool) string {
		for _, x := range r {
			if match(x) {
				return seqOf(x)
			}
		}
		t.Fatal("no such record")
		return ""
	}
	viewIs := func(x rec, seq string) bool {
		v, _ := x["view"].(map[string]any)
		return v != nil && v["seq"] == seq
	}
	head := func(r []rec, n string) string {
		return find(r, func(x rec) bool { return x["kind"] == "NEW_HEAD" && x["number"] == n })
	}
	extra := func(r []rec, seq, typ string) string {
		return find(r, func(x rec) bool { return x["kind"] == "EXTRA_SEAL" && viewIs(x, seq) && x["seal_type"] == typ })
	}
	run := func(t *testing.T, r []rec) verdict.Result {
		t.Helper()
		return decideSim(t, r, blocks, 1, 8)[req]
	}
	t.Run("the honest run", func(t *testing.T) {
		res := run(t, simRecs(t))
		if res.Verdict != verdict.Pass || res.Pass != 2 {
			t.Errorf("verdict %s with %d passed, want PASS with 2", res.Verdict, res.Pass)
		}
	})
	t.Run("a merged COMMIT the node did not hold", func(t *testing.T) {
		r := simRecs(t)
		res := run(t, remove(t, r, extra(r, "7", "COMMIT")))
		if res.Fail != 1 || !strings.Contains(res.Violations[0].Message, "neither in the head nor among the extra seals of (7, 0)") {
			t.Errorf("%d failures %v", res.Fail, res.Violations)
		}
	})
	t.Run("a sealer of the head missing from the proposal", func(t *testing.T) {
		r := simRecs(t)
		res := run(t, set(t, r, head(r, "3"), "prepared_sealers", sealers(0, 1, 2, 3)))
		if res.Fail != 1 || !strings.Contains(res.Violations[0].Message, "block 4 proposed by the node") || !strings.Contains(res.Violations[0].Message, "a sealer of the head is missing") {
			t.Errorf("%d failures %v", res.Fail, res.Violations)
		}
	})
	t.Run("an extra seal held before the build and not merged", func(t *testing.T) {
		r := simRecs(t)
		h3 := r[index(t, r, head(r, "3"))]
		r = insertAfter(t, r, head(r, "3"), extra(r, "7", "PREPARE"), rec{"view": map[string]any{"seq": "3", "round": "0"}, "target": h3["hash"]})
		res := run(t, r)
		if res.Verdict != verdict.CannotDecide || res.Pass != 1 || res.Reasons[verdict.ObserverScope] != 1 {
			t.Errorf("verdict %s, %d passed, reasons %v; want one OBSERVER_SCOPE", res.Verdict, res.Pass, res.Reasons)
		}
	})
	t.Run("no announced head", func(t *testing.T) {
		r := simRecs(t)
		res := run(t, remove(t, r, head(r, "7")))
		if res.Pass != 1 || res.Reasons[verdict.MissingData] != 1 {
			t.Errorf("%d passed, reasons %v; want one MISSING_DATA", res.Pass, res.Reasons)
		}
	})
	t.Run("headers without the epoch header", func(t *testing.T) {
		res := decideSim(t, simRecs(t), simBlocks(t, 1, 8), 1, 8)[req]
		if res.Pass != 0 || res.Reasons[verdict.MissingAncestor] != 2 {
			t.Errorf("%d passed, reasons %v; want 2 MISSING_ANCESTOR", res.Pass, res.Reasons)
		}
	})
}
