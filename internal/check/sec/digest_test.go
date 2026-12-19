package sec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
)

// PRE-PREPAREs of the block of the wbft-spec vector
// encoding/message_codec/preprepare_round0 (number 2, block hash
// 0x6284d1a2..0a1e), encoded and signed with wbft d53aa88
// (codec.SigningPayload, ecdsa.SignData) by the key 0x11..11 (address
// 0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a) for the views (2, 0) and
// (3, 0). No signature or payload was altered after signing.
const (
	ppA2r0 = "f902c7f902c1f9027b0280f90276f90271a01111111111111111111111111111111111111111111111111111111111111111a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794376ab524a47492d1c8222c67c0cff8d5fec34112a02222222222222222222222222222222222222222222222222222222222222222a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001028406422c4080846553f102b874f872a00000000000000000000000000000000000000000000000000000000000000000b8416243139f0e6b881248e468a6566eb5ed9c278bb1b54d8bd46ebe50055bcb92a5435af24253453da96c927a47f9d23f4c19eb2f5b53ead248e93d0182be94c4480080c0c080c0c086191a20322000c0a000000000000000000000000000000000000000000000000000000000000000008800000000000000008612309ce54000c0c0b84148086239f90af10228fb2a74c59844660b8e5e2e9ed80cefdc7aece51754a3e075748f948483b69f46d19812b802fc0eab6f0d1135179fb2ccd225e50a16eea701c2c0c0"
	ppA3r0 = "f902c7f902c1f9027b0380f90276f90271a01111111111111111111111111111111111111111111111111111111111111111a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794376ab524a47492d1c8222c67c0cff8d5fec34112a02222222222222222222222222222222222222222222222222222222222222222a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001028406422c4080846553f102b874f872a00000000000000000000000000000000000000000000000000000000000000000b8416243139f0e6b881248e468a6566eb5ed9c278bb1b54d8bd46ebe50055bcb92a5435af24253453da96c927a47f9d23f4c19eb2f5b53ead248e93d0182be94c4480080c0c080c0c086191a20322000c0a000000000000000000000000000000000000000000000000000000000000000008800000000000000008612309ce54000c0c0b841b06eb5d351bf6997608a42fa54cd4ffd957f3f82fb9a581015364ef3dab171a93fc25f867e5e7509d86220bd609c2cad106b32d9115530b1dd9e8c3d4289a0e800c2c0c0"
)

// TestDigestConsistency reads node A's sent frames in three runs, with the
// votes of doublevote_test.go (view (5, r), digests 0x01..00 and
// 0x02..00):
//   - r1, whose events accept 0x01..00 for (5, 0): its PRE-PREPARE of
//     block 2 for (2, 0) passes (sent twice, one instance), the same block
//     for (3, 0) fails; its PREPARE and COMMIT with 0x01..00 pass, its
//     PREPARE with 0x02..00 fails, and its PREPARE for (5, 1), a view the
//     run accepted nothing for, is undecided (MISSING_DATA); B's PREPARE
//     relayed and a received PREPARE are left out;
//   - r2, with the same acceptance: the PREPARE with 0x02..00 held only as
//     a replay is undecided (OBSERVER_SCOPE);
//   - r3, without an event run: its PREPARE is undecided (MISSING_DATA)
//     and its PRE-PREPARE passes;
//   - r4, with the same acceptance: the PREPARE with 0x02..00 in a dump
//     that records no send cause is undecided (OBSERVER_SCOPE).
func TestDigestConsistency(t *testing.T) {
	dir := t.TempDir()
	node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	var recs []*frames.Record
	seq := map[string]uint64{}
	add := func(run, dir_, code, payload, cause string) {
		b, err := hex.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		r := &frames.Record{Type: "frame", Node: node, Run: run, File: "frames-" + run + ".jsonl", Dir: dir_, Code: code, Cause: cause, Payload: hex.EncodeToString(s[:])}
		p := filepath.Join(dir, "payloads", r.Payload[:2])
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, r.Payload), b, 0o644); err != nil {
			t.Fatal(err)
		}
		seq[run]++
		r.Seq = seq[run]
		recs = append(recs, r)
	}
	add("r1", "out", "0x12", ppA2r0, "broadcast")     // 1 PASS: number 2 for sequence 2
	add("r1", "out", "0x12", ppA2r0, "broadcast")     // 2 the same message to another peer
	add("r1", "out", "0x12", ppA3r0, "broadcast")     // 3 FAIL: number 2 for sequence 3
	add("r1", "out", "0x13", prepA5r0d1, "broadcast") // 4 PASS: the accepted digest
	add("r1", "out", "0x14", commA5r0d1, "broadcast") // 5 PASS: the accepted digest
	add("r1", "out", "0x13", prepA5r0d2, "broadcast") // 6 FAIL: another digest
	add("r1", "out", "0x13", prepA5r1d1, "broadcast") // 7 CANNOT_DECIDE: nothing accepted for (5, 1)
	add("r1", "out", "0x13", prepB5r0d1, "relay")     // 8 B's message relayed: left out
	add("r1", "in", "0x13", prepA5r0d2, "")           // 9 received: left out
	add("r2", "out", "0x13", prepA5r0d2, "replay")    // 1 CANNOT_DECIDE: only a re-send
	add("r3", "out", "0x13", prepA5r0d1, "broadcast") // 1 CANNOT_DECIDE: no event run
	add("r3", "out", "0x12", ppA2r0, "broadcast")     // 2 PASS
	add("r4", "out", "0x13", prepA5r0d2, "")          // 1 CANNOT_DECIDE: no send cause

	accept := func(run string, line int, digest string) *events.Event {
		b, _ := json.Marshal(digest)
		return &events.Event{Input: "ev", Line: line, Node: node, Run: run, Kind: "PREPREPARE_ACCEPT",
			View: &events.View{Seq: "5", Round: "0"}, F: map[string]json.RawMessage{"digest": b}}
	}
	d1 := "0x01" + strings.Repeat("00", 31)
	r1 := &events.Run{Node: node, ID: "r1", Events: []*events.Event{accept("r1", 1, d1)}}
	r2 := &events.Run{Node: node, ID: "r2", Events: []*events.Event{accept("r2", 1, d1)}}
	r4 := &events.Run{Node: node, ID: "r4", Events: []*events.Event{accept("r4", 1, d1)}}
	var got sink
	c := digestConsistency{check.Base{ID: "sm.digest_consistency"}}
	in := &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}, Events: &events.Set{Runs: []*events.Run{r1, r2, r4}}}
	if err := c.Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range got {
		lines = append(lines, i.Key+" "+string(i.Verdict)+" "+string(i.Reason))
	}
	want := []string{"frame:r1:1 PASS ", "frame:r1:3 FAIL ", "frame:r1:4 PASS ", "frame:r1:5 PASS ", "frame:r1:6 FAIL ",
		"frame:r1:7 CANNOT_DECIDE MISSING_DATA", "frame:r2:1 CANNOT_DECIDE OBSERVER_SCOPE",
		"frame:r3:1 CANNOT_DECIDE MISSING_DATA", "frame:r3:2 PASS ", "frame:r4:1 CANNOT_DECIDE OBSERVER_SCOPE"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("instances\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	// The failing vote points at the acceptance it differs from.
	if ev := got[4].Evidence; len(ev) < 2 || ev[1].Line != 1 {
		t.Fatalf("evidence of the failing vote: %+v", ev)
	}
}

// TestDigestConsistencyKvstoreDump reads the repository's wbft frame dump of
// a four-node network (node 0, heights 1 to 3) without an event stream:
// the node's own PRE-PREPAREs carry proposals whose number is their
// sequence, and its votes are undecided (MISSING_DATA), since the run's
// accepted proposals are not in the input.
func TestDigestConsistencyKvstoreDump(t *testing.T) {
	d, err := frames.Load("../../../testdata/frames/wbft-kvstore")
	if err != nil {
		t.Fatal(err)
	}
	var got sink
	c := digestConsistency{check.Base{ID: "sm.digest_consistency"}}
	if err := c.Run(context.Background(), &check.Inputs{Frames: []*frames.Dump{d}}, &got); err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, i := range got {
		k := string(i.Verdict)
		if i.Reason != "" {
			k += " " + string(i.Reason)
		}
		n[k]++
	}
	if n["FAIL"] != 0 || n["PASS"] == 0 || n["CANNOT_DECIDE MISSING_DATA"] == 0 || len(n) != 2 {
		t.Fatalf("instances by verdict %v; want PASS for the own PRE-PREPAREs and MISSING_DATA for the votes", n)
	}
	t.Logf("instances by verdict %v", n)
}
