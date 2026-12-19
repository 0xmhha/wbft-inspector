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

// Round changes signed with wbft (codec.SigningPayload, ecdsa.SignData) by
// the key 0x11..11 (address 0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a) for
// view (5, 2), with the prepared digest 0x0d00..00 and the prepared round
// in the name, or without a prepared pair.
const (
	rcA5r2None = "f84bf847c30502c0b841e867df2cd8ee2efee9d8e159d26bd25e837dab81fa33aaff53e15d9e4f67734b334ee8432075b3575aeb1e0122e4088f1e54d261a239f649b37dd457949b4e1b00c0c0"
	rcA5r2pr1  = "f86df869e50502e201a00d00000000000000000000000000000000000000000000000000000000000000b841b0e7bd584a4b1b9f7f28dcb499afe26407327040bbe35b3a80c974ab896b907b390770fc885325ba34226b48dce4254d3aa599d176e2795b2beed59a4e9833ff01c0c0"
	rcA5r2pr2  = "f86df869e50502e202a00d00000000000000000000000000000000000000000000000000000000000000b8413b2fc3547f9b6bedd07caac210328a21c1edfd07810cb03e0415307d9a0435833ebab80ec0edc373a7ae7d8bec31d2f01e2495b32d744466486c17e2d1d9e72d00c0c0"
	rcA5r2pr3  = "f86df869e50502e203a00d00000000000000000000000000000000000000000000000000000000000000b841d6df6cd89de7ef07e0c5df8a72d10d065c53b6e5337b2bf1509749989fdbb13173bf4627afa71b7643c1fda022eae098e91ee43e5798e9dedd90f171ce1b6fea00c0c0"
)

// TestRoundChangePreparedRound passes a ROUND-CHANGE with prepared_round <
// round, and one with prepared_round == round from the retry timer; fails
// prepared_round > round and a broadcast with prepared_round == round;
// leaves undecided one that the dump holds only as a re-send after a
// restart; and leaves out a ROUND-CHANGE without a prepared pair, received
// frames and other nodes' messages. A message sent to several peers is one
// instance.
func TestRoundChangePreparedRound(t *testing.T) {
	dir := t.TempDir()
	node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	var recs []*frames.Record
	add := func(run, dir_, payload, cause string, as string) {
		r := &frames.Record{Type: "frame", Node: as, Run: run, File: "frames-" + run + ".jsonl", Dir: dir_, Code: "0x15", Cause: cause}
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
	other := "0x1111f6010b9b757b30e00a7d519cd98094b7a610"
	add("r1", "out", rcA5r2None, "broadcast", node) // 1 no prepared pair: left out
	add("r1", "out", rcA5r2pr1, "broadcast", node)  // 2 PASS: 1 < 2
	add("r1", "out", rcA5r2pr1, "broadcast", node)  // 3 the same message to another peer
	add("r1", "out", rcA5r2pr2, "retry", node)      // 4 PASS: 2 == 2 from the retry timer
	add("r1", "out", rcA5r2pr3, "retry", node)      // 5 FAIL: 3 > 2
	add("r1", "in", rcA5r2pr3, "", node)            // 6 received: left out
	add("r2", "out", rcA5r2pr2, "retry", node)      // 1 the retry of the message below
	add("r2", "out", rcA5r2pr2, "broadcast", node)  // 2 FAIL: 2 == 2 not from the retry timer
	add("r3", "out", rcA5r2pr2, "replay", node)     // 1 CANNOT_DECIDE: only a re-send
	add("r4", "out", rcA5r2pr3, "relay", other)     // 1 A's message relayed by another node: left out
	var got sink
	c := rcPreparedRound{check.Base{ID: "sm.rc_prepared_round_lt"}}
	if err := c.Run(context.Background(), &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}}, &got); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range got {
		lines = append(lines, i.Key+" "+string(i.Verdict)+" "+string(i.Reason))
	}
	want := []string{"frame:r1:2 PASS ", "frame:r1:4 PASS ", "frame:r1:5 FAIL ", "frame:r2:1 FAIL ", "frame:r3:1 CANNOT_DECIDE OBSERVER_SCOPE"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("instances\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
