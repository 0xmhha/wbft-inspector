package sec

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/headers"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// rcCertPayloads reads testdata/rc-prepared-cert.txt: name -> payload.
func rcCertPayloads(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "rc-prepared-cert.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		if w := strings.Fields(sc.Text()); len(w) == 2 && !strings.HasPrefix(w[0], "#") {
			out[w[0]] = w[1]
		}
	}
	return out
}

// TestRoundChangePreparedCertificate decides WBFT-SM-088 on ROUND-CHANGEs
// signed with wbft by the test key 0x11..11, with Q = 3 from the four
// validators of the simulator fixture's headers: the certificate of block
// 3 passes; a short justification, a PREPARE of another digest or round, a
// repeated source, a missing block and a block of another number fail; a
// ROUND-CHANGE without a prepared pair and other nodes' messages are left
// out; without headers or QUORUM records the count is undecided.
func TestRoundChangePreparedCertificate(t *testing.T) {
	pl := rcCertPayloads(t)
	dir := t.TempDir()
	node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	var recs []*frames.Record
	add := func(payload, as string) {
		b, err := hex.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		r := &frames.Record{Type: "frame", Node: as, Run: "r1", File: "frames-r1.jsonl", Dir: "out", Code: "0x15", Cause: "broadcast",
			Payload: hex.EncodeToString(s[:]), Seq: uint64(len(recs) + 1)}
		p := filepath.Join(dir, "payloads", r.Payload[:2])
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, r.Payload), b, 0o644); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	for _, name := range []string{"rcCert", "rcShort", "rcOtherDigest", "rcOtherRound", "rcRepeated", "rcNoBlock", "rcOtherNumber"} {
		add(pl[name], node)
	}
	add(pl["rcCert"], node)                                          // the same message to another peer
	add(rcA5r2None, node)                                            // no prepared pair: left out
	add(pl["rcShort"], "0x1111f6010b9b757b30e00a7d519cd98094b7a610") // relayed by another node: left out
	sim := filepath.Join("..", "..", "..", "testdata", "simulator", "normal")
	raw, err := os.ReadFile(filepath.Join(sim, "chain-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := params.ParseGenesis(raw)
	if err != nil {
		t.Fatal(err)
	}
	run := func(in *check.Inputs) []string {
		var got sink
		if err := (rcPreparedCert{check.Base{ID: "sm.rc_prepared_cert"}}).Run(context.Background(), in, &got); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, i := range got {
			out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
		}
		return out
	}
	dump := []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}
	got := run(&check.Inputs{Frames: dump, Config: cfg,
		Headers: &headers.Range{Source: &headers.Source{Blocks: filepath.Join(sim, "blocks"), Context: context.Background()}, From: 0, To: 8, Node: "chain", Input: "in-2"}})
	want := []string{
		"frame:r1:1 PASS  ", "frame:r1:2 FAIL  2 justification PREPAREs, Q = 3",
		"frame:r1:3 FAIL  justification PREPARE 2 is for round 0 with digest 0x67f8", "frame:r1:4 FAIL  justification PREPARE 2 is for round 1",
		"frame:r1:5 FAIL  justification PREPARE 1 repeats source", "frame:r1:6 FAIL  no prepared block",
		"frame:r1:7 FAIL  the prepared block's number is 3",
	}
	if len(got) != len(want) {
		t.Fatalf("%d instances, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		k, msg, _ := strings.Cut(want[i], "  ")
		if !strings.HasPrefix(got[i], k+" ") || !strings.Contains(got[i], msg) {
			t.Errorf("instance %d: %s\nwant %s ... %s", i, got[i], k, msg)
		}
	}
	// Without headers and QUORUM records only the count is undecided.
	for _, g := range run(&check.Inputs{Frames: dump}) {
		if strings.HasPrefix(g, "frame:r1:1 ") && !strings.Contains(g, string(verdict.CannotDecide)+" "+string(verdict.MissingData)) {
			t.Errorf("without Q: %s", g)
		}
		if strings.HasPrefix(g, "frame:r1:6 ") && !strings.Contains(g, "FAIL") {
			t.Errorf("without Q, a missing block still fails: %s", g)
		}
	}
}
