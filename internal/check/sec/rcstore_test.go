package sec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
)

// TestRoundChangeStoreRules decides WBFT-SM-054 on ROUND-CHANGEs of
// testdata/rc-prepared-cert.txt (signed with wbft by the test key
// 0x11..11) received and processed by a node: one with block 3 for (3, 1)
// and its PREPAREs, one with two PREPAREs, and one without a block are
// stored (rows 24 to 28); one for (4, 1) with block 3 and its PREPAREs is
// rejected (row 23). Each outcome of the other kind fails.
func TestRoundChangeStoreRules(t *testing.T) {
	pl := rcCertPayloads(t)
	dir := t.TempDir()
	node := "0x24667eecdc879d40c9396d604ef787f341fff494"
	var recs []*frames.Record
	add := func(name string, row int64) {
		b, err := hex.DecodeString(pl[name])
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		sum := hex.EncodeToString(s[:])
		p := filepath.Join(dir, "payloads", sum[:2])
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, sum), b, 0o644); err != nil {
			t.Fatal(err)
		}
		f := &frames.Record{Type: "frame", Node: node, Run: "r1", File: "frames-r1.jsonl", Dir: "in", Code: "0x15", Payload: sum, Seq: uint64(len(recs) + 1)}
		of := f.Seq
		recs = append(recs, f, &frames.Record{Type: "outcome", Node: node, Run: "r1", File: "frames-r1.jsonl", Of: &of, Check: "PROCESS", Row: &row, Seq: f.Seq + 1})
	}
	add("rcCert", 24)
	add("rcShort", 25)
	add("rcNoBlock", 24)
	add("rcOtherNumber", 23)
	add("rcCert", 23)
	add("rcNoBlock", 23)
	add("rcOtherNumber", 24)
	var got sink
	if err := (rcStoreRules{check.Base{ID: "sm.rc_store_rules"}}).Run(context.Background(), &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}}, &got); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range got {
		lines = append(lines, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	wantInstances(t, lines, []string{
		"frame:r1:2 PASS  received ROUND-CHANGE for (3, 1), stored (row 24): its prepared block 0x",
		"frame:r1:4 PASS  stored (row 25): its prepared block 0x",
		"frame:r1:6 PASS  stored (row 24): it carries no prepared round, block and justification together",
		"frame:r1:8 PASS  received ROUND-CHANGE for (4, 1), rejected (row 23): its prepared block is number 3, not the sequence",
		"frame:r1:10 FAIL  rejected (row 23), but its prepared block 0x",
		"frame:r1:12 FAIL  rejected (row 23), but it carries no prepared round, block and justification together, so it must be stored",
		"frame:r1:14 FAIL  stored (row 24), but its prepared block is number 3, not the sequence, so it must be rejected without being stored",
	})
}
