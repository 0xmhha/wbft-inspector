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
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/rejections"
)

// honestRound1 is the payload of node 0x6ec929ec's PRE-PREPARE for (5, 1)
// in testdata/simulator/proposer_stop.
const honestRound1 = "a466aae2304245600c7b89a0687fa38fa501b0eecb1e1c8a0fe1ab624307be13"

// receivedDump builds a dump of node with one received PRE-PREPARE frame
// per payload, each followed by its outcome record (check PROCESS, the
// row given), at 22:13:25.
type receivedDump struct {
	t    *testing.T
	dir  string
	node string
	recs []*frames.Record
}

func (b *receivedDump) add(payload []byte, dir string, row int64) {
	b.t.Helper()
	s := sha256.Sum256(payload)
	sum := hex.EncodeToString(s[:])
	p := filepath.Join(b.dir, "payloads", sum[:2])
	if err := os.MkdirAll(p, 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, sum), payload, 0o644); err != nil {
		b.t.Fatal(err)
	}
	const wall = "2023-11-14T22:13:25Z"
	f := &frames.Record{Type: "frame", Node: b.node, Run: "r1", File: "frames-r1.jsonl", Dir: dir, Code: "0x12", Payload: sum, Seq: uint64(len(b.recs) + 1), TWall: wall}
	b.recs = append(b.recs, f)
	if dir == "in" {
		of, r := f.Seq, row
		b.recs = append(b.recs, &frames.Record{Type: "outcome", Node: b.node, Run: "r1", File: "frames-r1.jsonl", Of: &of, Check: "PROCESS", Row: &r,
			Seq: uint64(len(b.recs) + 1), TWall: wall})
	}
}

func (b *receivedDump) dumps() []*frames.Dump {
	return []*frames.Dump{{Input: "in-1", Dir: b.dir, Records: b.recs}}
}

func runJustificationCheck(t *testing.T, in *check.Inputs) []string {
	t.Helper()
	var got sink
	if err := (justificationCheck{check.Base{ID: "sm.justification_check"}}).Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	return out
}

// TestJustificationCheck decides WBFT-SM-062 for the sender and the
// receivers of PRE-PREPAREs of round > 0.
//
// Sender: the honest proposal of (5, 1) of testdata/simulator/proposer_stop
// is justified for its view (Q = 3 from the run's headers); a PRE-PREPARE
// of the test key 0x11..11 with one ROUND-CHANGE (Q = 3 from a QUORUM
// record) is not.
//
// Receiver (node 0x24667eec): the honest proposal accepted (row 15) or
// deferred (row 14) passes; rejected (row 13), it is undecided unless the
// node recorded a rejection of the proposal. The PRE-PREPARE with one
// ROUND-CHANGE fails when accepted or deferred and passes when rejected; a
// justified PRE-PREPARE of 0x11..11 rejected passes with the headers, its
// sender not being the proposer, and is undecided without them.
func TestJustificationCheck(t *testing.T) {
	cfg, hdr := proposerStopInputs(t)
	dump, err := frames.Load(filepath.Join(proposerStop, "frames"))
	if err != nil {
		t.Fatal(err)
	}
	dump.SetInput("in-1")
	honest, err := os.ReadFile(filepath.Join(proposerStop, "frames", "payloads", honestRound1[:2], honestRound1))
	if err != nil {
		t.Fatal(err)
	}
	pl := testPayloads(t, "rc-proposal-justified.txt")
	signed := func(name string) []byte {
		b, err := hex.DecodeString(pl[name])
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	quorumOfNode := func(node string) *events.Set {
		return &events.Set{Runs: []*events.Run{{Node: node, ID: "r1", Events: []*events.Event{
			{Node: node, Run: "r1", Kind: "QUORUM", View: &events.View{Seq: "5", Round: "1"}, F: map[string]json.RawMessage{"quorum": json.RawMessage("3")}}}}}}
	}

	t.Run("sender", func(t *testing.T) {
		wantInstances(t, runJustificationCheck(t, &check.Inputs{Frames: []*frames.Dump{dump}, Config: cfg, Headers: hdr}), []string{
			"frame:sim-1-6ec929ec-1:" + firstOwnPreprepare(t, dump) + " PASS  justified for its view: 3 ROUND-CHANGEs from 3 sources",
		})
		own := &receivedDump{t: t, dir: t.TempDir(), node: "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"}
		own.add(signed("ppOneRC"), "out", 0)
		own.add(signed("ppOneRC"), "out", 0) // to another peer
		wantInstances(t, runJustificationCheck(t, &check.Inputs{Frames: own.dumps(), Events: quorumOfNode(own.node)}), []string{
			"frame:r1:1 FAIL  not justified for its view: 1 ROUND-CHANGEs from 1 sources",
		})
	})

	node := "0x24667eecdc879d40c9396d604ef787f341fff494"
	t.Run("receiver of the honest proposal", func(t *testing.T) {
		b := &receivedDump{t: t, dir: t.TempDir(), node: node}
		b.add(honest, "in", rowPreprepareAccepted)
		b.add(honest, "in", rowPreprepareFuture)
		b.add(honest, "in", rowPreprepareRejected)
		in := &check.Inputs{Frames: b.dumps(), Config: cfg, Headers: hdr}
		wantInstances(t, runJustificationCheck(t, in), []string{
			"frame:r1:2 PASS  accepted (row 15): justified: 3 ROUND-CHANGEs from 3 sources",
			"frame:r1:4 PASS  deferred as a proposal from the future (row 14): justified",
			"frame:r1:6 CANNOT_DECIDE OBSERVER_SCOPE  rejected (row 13): justified (3 ROUND-CHANGEs",
		})
		at, _ := time.Parse(time.RFC3339, "2023-11-14T22:13:25Z")
		in.Rejections = []*rejections.Set{{Node: node, Records: []*rejections.Record{{Node: node, Number: "5", Path: "preprepare", Step: "P3",
			Hash: "0x68c1d7418d08a9bf2f4eabfcc6ab9ac5e793193a00a64431a3cc5ea037b8dfaa", At: at}}}}
		if got := runJustificationCheck(t, in); len(got) != 3 || !strings.HasPrefix(got[2], "frame:r1:6 PASS ") || !strings.Contains(got[2], "the node rejected the proposal (step P3)") {
			t.Errorf("with the rejection record:\n%s", strings.Join(got, "\n"))
		}
	})
	t.Run("receiver of signed PRE-PREPAREs", func(t *testing.T) {
		b := &receivedDump{t: t, dir: t.TempDir(), node: node}
		b.add(signed("ppOneRC"), "in", rowPreprepareAccepted)
		b.add(signed("ppOneRC"), "in", rowPreprepareFuture)
		b.add(signed("ppOneRC"), "in", rowPreprepareRejected)
		b.add(signed("ppJustified"), "in", rowPreprepareRejected)
		wantInstances(t, runJustificationCheck(t, &check.Inputs{Frames: b.dumps(), Events: quorumOfNode(node)}), []string{
			"frame:r1:2 FAIL  accepted (row 15): is_justified is false: 1 ROUND-CHANGEs from 1 sources",
			"frame:r1:4 FAIL  deferred as a proposal from the future (row 14): is_justified is false",
			"frame:r1:6 PASS  rejected (row 13): is_justified is false",
			"frame:r1:8 CANNOT_DECIDE MISSING_DATA  the proposer of the view is unknown",
		})
		got := runJustificationCheck(t, &check.Inputs{Frames: b.dumps(), Config: cfg, Headers: hdr})
		if len(got) != 4 || !strings.HasPrefix(got[3], "frame:r1:8 PASS ") || !strings.Contains(got[3], "the sender is not the proposer 0x6ec929ec") {
			t.Errorf("with the headers:\n%s", strings.Join(got, "\n"))
		}
		if !strings.Contains(got[0], "OBSERVER_SCOPE") || !strings.Contains(got[0], "not in V(h)") {
			t.Errorf("with the headers, a ROUND-CHANGE of a non-validator: %s", got[0])
		}
	})
}
