package sec

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/headers"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
)

// proposerStop is the honest simulator run of
// testdata/simulator/proposer_stop: blocks 0 to 5, the chain configuration
// and the frame dump of height 5 of node 0x6ec929ec, which proposed block 5
// in round 1 after the round-0 proposer stopped.
var proposerStop = filepath.Join("..", "..", "..", "testdata", "simulator", "proposer_stop")

// testPayloads reads a testdata file of "name payload" lines.
func testPayloads(t *testing.T, file string) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", file))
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

// runProposalJustified runs the checker and returns "key verdict reason
// message" per instance.
func runProposalJustified(t *testing.T, in *check.Inputs) []string {
	t.Helper()
	var got sink
	if err := (rcProposalJustified{check.Base{ID: "sm.rc_proposal_justified"}}).Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	return out
}

// wantInstances compares instances with "key verdict  message part".
func wantInstances(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d instances, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		k, msg, _ := strings.Cut(want[i], "  ")
		if !strings.HasPrefix(got[i], k+" ") || !strings.Contains(got[i], msg) {
			t.Errorf("instance %d: %s\nwant %s ... %s", i, got[i], k, msg)
		}
	}
}

func proposerStopInputs(t *testing.T) (*params.Config, *headers.Range) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(proposerStop, "chain-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := params.ParseGenesis(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, &headers.Range{Source: &headers.Source{Blocks: filepath.Join(proposerStop, "blocks"), Context: context.Background()}, From: 0, To: 5, Node: "chain", Input: "in-2"}
}

// TestRoundChangeProposalJustified decides WBFT-SM-084.
//
// The honest run: node 0x6ec929ec's PRE-PREPARE for (5, 1), carrying three
// ROUND-CHANGEs of round 1 without a prepared pair, passes with the run's
// headers (the node is the proposer of (5, 1), Q = 3 of 4 validators); its
// round-0 messages and the relays of others' messages give no instance.
//
// PRE-PREPAREs signed with wbft by the test key 0x11..11 for (5, 1)
// (testdata/rc-proposal-justified.txt), with Q = 3 from a QUORUM record of
// the node and no headers: a justification with fewer than Q sources, of
// another view or with PREPAREs of another digest fails; a justified one is
// undecided, its proposer unknown; one whose ROUND-CHANGE signer does not
// recover is OBSERVER_SCOPE. With the headers, every one fails: 0x11..11 is
// not the proposer of (5, 1).
func TestRoundChangeProposalJustified(t *testing.T) {
	cfg, hdr := proposerStopInputs(t)
	dump, err := frames.Load(filepath.Join(proposerStop, "frames"))
	if err != nil {
		t.Fatal(err)
	}
	dump.SetInput("in-1")
	honest := []*frames.Dump{dump}
	t.Run("the honest proposal of round 1", func(t *testing.T) {
		wantInstances(t, runProposalJustified(t, &check.Inputs{Frames: honest, Config: cfg, Headers: hdr}), []string{
			"frame:sim-1-6ec929ec-1:" + firstOwnPreprepare(t, dump) + " PASS  signed by the proposer 0x6ec929eceadbb91ee11394270ea90d60d11c70fe",
		})
		wantInstances(t, runProposalJustified(t, &check.Inputs{Frames: honest}), []string{
			"frame:sim-1-6ec929ec-1:" + firstOwnPreprepare(t, dump) + " CANNOT_DECIDE MISSING_DATA  Q unknown",
		})
	})

	pl := testPayloads(t, "rc-proposal-justified.txt")
	node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	dir := t.TempDir()
	var recs []*frames.Record
	add := func(payload string) {
		b, err := hex.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		r := &frames.Record{Type: "frame", Node: node, Run: "r1", File: "frames-r1.jsonl", Dir: "out", Code: "0x12", Cause: "broadcast",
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
	for _, name := range []string{"ppJustified", "ppOneRC", "ppRepeated", "ppOtherView", "ppUnrecovered", "ppPrepared", "ppPreparedOther"} {
		add(pl[name])
	}
	add(pl["ppJustified"]) // the same message to another peer
	signed := []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}
	quorum := &events.Set{Runs: []*events.Run{{Node: node, ID: "r1", Events: []*events.Event{
		{Node: node, Run: "r1", Kind: "QUORUM", View: &events.View{Seq: "5", Round: "1"}, F: map[string]json.RawMessage{"quorum": json.RawMessage("3")}}}}}}
	t.Run("signed justifications with Q from the node", func(t *testing.T) {
		wantInstances(t, runProposalJustified(t, &check.Inputs{Frames: signed, Events: quorum}), []string{
			"frame:r1:1 CANNOT_DECIDE MISSING_DATA  justified (3 ROUND-CHANGEs from 3 sources and 0 PREPAREs",
			"frame:r1:2 FAIL  is_justified is false: 1 ROUND-CHANGEs from 1 sources",
			"frame:r1:3 FAIL  is_justified is false: 3 ROUND-CHANGEs from 2 sources",
			"frame:r1:4 FAIL  is_justified is false: 3 ROUND-CHANGEs from 3 sources and 0 PREPAREs",
			"frame:r1:5 CANNOT_DECIDE OBSERVER_SCOPE  justification ROUND-CHANGE 2 (signer not recovered)",
			"frame:r1:6 CANNOT_DECIDE MISSING_DATA  justified (3 ROUND-CHANGEs from 3 sources and 3 PREPAREs",
			"frame:r1:7 FAIL  is_justified is false: 3 ROUND-CHANGEs from 3 sources and 3 PREPAREs",
		})
	})
	t.Run("a justified proposal of a node that is not the proposer", func(t *testing.T) {
		got := runProposalJustified(t, &check.Inputs{Frames: signed, Config: cfg, Headers: hdr})
		if len(got) != 7 {
			t.Fatalf("%d instances, want 7", len(got))
		}
		for _, g := range got {
			if !strings.Contains(g, " FAIL ") || !strings.Contains(g, "signed by "+node+", the proposer of the view is 0x6ec929eceadbb91ee11394270ea90d60d11c70fe") {
				t.Errorf("with the headers: %s", g)
			}
		}
	})
	t.Run("a recovered signer outside the validator set", func(t *testing.T) {
		b, _ := hex.DecodeString(pl["ppJustified"])
		m, err := message.Decode(message.CodePreprepare, b)
		if err != nil {
			t.Fatal(err)
		}
		j, bad := readJustification(m, b)
		if bad != "" {
			t.Fatal(bad)
		}
		if s := j.unrecovered(nil); s != "" {
			t.Errorf("without V(h): %s", s)
		}
		if s := j.unrecovered([]string{"0x6ec929eceadbb91ee11394270ea90d60d11c70fe"}); !strings.Contains(s, "0 (recovered signer 0x") ||
			!strings.Contains(s, "2 (recovered signer 0x") || !strings.Contains(s, "chain-bound signing domain") {
			t.Errorf("outside V(h): %s", s)
		}
	})
}

// firstOwnPreprepare returns the seq of the first PRE-PREPARE of round > 0
// that the dump's node sent itself.
func firstOwnPreprepare(t *testing.T, d *frames.Dump) string {
	t.Helper()
	for _, r := range d.Records {
		if r.Type == "frame" && r.Dir == "out" && r.Code == "0x12" && r.Payload == "a466aae2304245600c7b89a0687fa38fa501b0eecb1e1c8a0fe1ab624307be13" {
			return strconv.FormatUint(r.Seq, 10)
		}
	}
	t.Fatal("no own PRE-PREPARE of round 1 in the dump")
	return ""
}
