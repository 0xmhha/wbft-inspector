package sec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
)

// More round changes of key 0x11..11 for view (5, 2), signed as the ones
// of roundchange_test.go: the prepared pair (0, 0x0d00..00), and (1,
// 0x0e00..00).
const (
	rcA5r2pr0  = "f86df869e50502e280a00d00000000000000000000000000000000000000000000000000000000000000b841a506aade175b58a7f925cf8d9cb2e02980cfc69ac8ec94b2b171bf935573b96d2da458a120659e0a651aa6a289c951d909d630055ef17d9ff5d10f30b2b6f2e400c0c0"
	rcA5r2pr1e = "f86df869e50502e201a00e00000000000000000000000000000000000000000000000000000000000000b84134bedf563a22376421e7e381aef726cc8b19a9e64d9dbd21c5c4742304fed52e363db642effd61ce4a9f6694340463c98dd6d3097450f0b628aa3862f57a54e901c0c0"
)

// TestRoundChangePreparedPairStable decides WBFT-SM-087 per run and view:
// one prepared pair passes, and so do the exceptions of the requirement (a
// ROUND-CHANGE without a pair followed by one with a pair, and a later pair
// with prepared_round == round from the retry timer); two pairs below the
// round fail, and so does a broadcast with prepared_round == round after
// another pair; a pair followed by none is undecided (the bad-block rule
// may have removed it).
func TestRoundChangePreparedPairStable(t *testing.T) {
	dir := t.TempDir()
	node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	var recs []*frames.Record
	add := func(run, payload, cause string) {
		r := &frames.Record{Type: "frame", Node: node, Run: run, File: "frames-" + run + ".jsonl", Dir: "out", Code: "0x15", Cause: cause}
		b, err := hex.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		r.Payload = hex.EncodeToString(s[:])
		p := filepath.Join(dir, "payloads", r.Payload[:2])
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, r.Payload), b, 0o644); err != nil {
			t.Fatal(err)
		}
		n := uint64(1)
		for _, x := range recs {
			if x.Run == run {
				n++
			}
		}
		r.Seq = n
		recs = append(recs, r)
	}
	add("r1", rcA5r2None, "broadcast") // PASS: none, then a pair (late-timeout CATCH_UP)
	add("r1", rcA5r2pr1, "broadcast")
	add("r1", rcA5r2pr1, "retry")
	add("r2", rcA5r2pr1, "broadcast") // FAIL: two pairs below the round
	add("r2", rcA5r2pr0, "broadcast")
	add("r3", rcA5r2pr1, "broadcast") // PASS: then prepared_round == round from the retry timer
	add("r3", rcA5r2pr2, "retry")
	add("r4", rcA5r2pr1, "broadcast") // FAIL: then prepared_round == round from a broadcast
	add("r4", rcA5r2pr2, "broadcast")
	add("r5", rcA5r2pr1, "broadcast") // CANNOT_DECIDE: a pair, then none
	add("r5", rcA5r2None, "retry")
	add("r6", rcA5r2pr1e, "broadcast") // PASS: one pair, sent twice
	add("r6", rcA5r2pr1e, "retry")
	var got sink
	c := rcPreparedStable{check.Base{ID: "sm.rc_prepared_stable"}}
	if err := c.Run(context.Background(), &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}}, &got); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range got {
		lines = append(lines, i.Key+" "+string(i.Verdict)+" "+string(i.Reason))
	}
	want := []string{"frame:r1:1 PASS ", "frame:r2:1 FAIL ", "frame:r3:1 PASS ", "frame:r4:1 FAIL ",
		"frame:r5:1 CANNOT_DECIDE OBSERVER_SCOPE", "frame:r6:1 PASS "}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("instances\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
