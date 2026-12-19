package sec

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/rejections"
)

func runPreprepareChecks(t *testing.T, in *check.Inputs) []string {
	t.Helper()
	var got sink
	if err := (preprepareChecks{check.Base{ID: "sm.preprepare_checks"}}).Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	return out
}

// TestPreprepareChecks decides WBFT-SM-037 for PRE-PREPAREs node
// 0x24667eec received and processed, with the headers of
// testdata/simulator/proposer_stop (the proposer of (5, 1) is 0x6ec929ec,
// Q = 3).
//
// The honest proposal of (5, 1) passes checks 1 to 3: accepted (row 15) or
// deferred (row 14) it passes; rejected (row 13), it passes with a
// rejection record of the proposal and is undecided without one. The
// PRE-PREPARE of the test key 0x11..11 with one ROUND-CHANGE fails check 1:
// accepted it fails, rejected it passes, and rejected with a rejection
// record between its receipt and the outcome it fails (the application was
// asked first). Without the headers (Q = 3 from a QUORUM record) the same
// message fails check 3 when accepted, and a justified one is undecided.
// A rejection received directly whose step records a STATE fails.
func TestPreprepareChecks(t *testing.T) {
	cfg, hdr := proposerStopInputs(t)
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
	node := "0x24667eecdc879d40c9396d604ef787f341fff494"
	at, _ := time.Parse(time.RFC3339, "2023-11-14T22:13:25Z")
	rejectBlock5 := []*rejections.Set{{Node: node, Records: []*rejections.Record{{Node: node, Number: "5", Path: "preprepare", Step: "P3",
		Hash: "0x68c1d7418d08a9bf2f4eabfcc6ab9ac5e793193a00a64431a3cc5ea037b8dfaa", At: at}}}}

	t.Run("the honest proposal", func(t *testing.T) {
		b := &receivedDump{t: t, dir: t.TempDir(), node: node}
		b.add(honest, "in", rowPreprepareAccepted)
		b.add(honest, "in", rowPreprepareFuture)
		b.add(honest, "in", rowPreprepareRejected)
		in := &check.Inputs{Frames: b.dumps(), Config: cfg, Headers: hdr}
		wantInstances(t, runPreprepareChecks(t, in), []string{
			"frame:r1:2 PASS  accepted (row 15): checks 1 to 3 pass",
			"frame:r1:4 PASS  deferred as a proposal from the future (row 14): checks 1 to 3 pass",
			"frame:r1:6 CANNOT_DECIDE OBSERVER_SCOPE  rejected (row 13): checks 1 to 3 pass, and no rejection record",
		})
		in.Rejections = rejectBlock5
		wantInstances(t, runPreprepareChecks(t, in)[2:], []string{
			"frame:r1:6 PASS  checks 1 to 3 pass, and the application rejected the proposal (step P3)",
		})
	})
	t.Run("a sender that is not the proposer", func(t *testing.T) {
		b := &receivedDump{t: t, dir: t.TempDir(), node: node}
		b.add(signed("ppOneRC"), "in", rowPreprepareAccepted)
		b.add(signed("ppOneRC"), "in", rowPreprepareRejected)
		in := &check.Inputs{Frames: b.dumps(), Config: cfg, Headers: hdr}
		wantInstances(t, runPreprepareChecks(t, in), []string{
			"frame:r1:2 FAIL  accepted (row 15): check 1 fails: the proposer is 0x6ec929eceadbb91ee11394270ea90d60d11c70fe",
			"frame:r1:4 PASS  rejected (row 13): check 1 fails",
		})
		in.Rejections = rejectBlock5
		wantInstances(t, runPreprepareChecks(t, in)[1:], []string{
			"frame:r1:4 FAIL  check 1 fails: the proposer is 0x6ec929eceadbb91ee11394270ea90d60d11c70fe (calc_proposer of the 4 validators of block 5",
		})
		if got := runPreprepareChecks(t, in)[1]; !strings.Contains(got, "and the node asked the application to validate the proposal (step P3)") {
			t.Errorf("order: %s", got)
		}
	})
	t.Run("without the headers", func(t *testing.T) {
		b := &receivedDump{t: t, dir: t.TempDir(), node: node}
		b.add(signed("ppOneRC"), "in", rowPreprepareAccepted)
		b.add(signed("ppJustified"), "in", rowPreprepareAccepted)
		quorum := &events.Set{Runs: []*events.Run{{Node: node, ID: "r1", Events: []*events.Event{
			{Node: node, Run: "r1", Kind: "QUORUM", View: &events.View{Seq: "5", Round: "1"}, F: map[string]json.RawMessage{"quorum": json.RawMessage("3")}}}}}}
		wantInstances(t, runPreprepareChecks(t, &check.Inputs{Frames: b.dumps(), Events: quorum}), []string{
			"frame:r1:2 FAIL  check 3 fails: is_justified is false: 1 ROUND-CHANGEs from 1 sources",
			"frame:r1:4 CANNOT_DECIDE MISSING_DATA  the proposer of the view is unknown: no headers and chain configuration",
		})
	})
	t.Run("a rejection that changes the state", func(t *testing.T) {
		b := &receivedDump{t: t, dir: t.TempDir(), node: node}
		b.add(honest, "in", rowPreprepareRejected)
		step, run := uint64(7), uint64(1)
		b.recs[1].Via, b.recs[1].Step, b.recs[1].EngineRun = "direct", &step, &run
		state := &events.Set{Runs: []*events.Run{{Node: node, ID: "r1", Events: []*events.Event{
			{Node: node, Run: "r1", Kind: "STATE", Step: &step, View: &events.View{Seq: "5", Round: "1"},
				F: map[string]json.RawMessage{"engine_run": json.RawMessage("1"), "from": json.RawMessage(`"AcceptRequest"`), "to": json.RawMessage(`"Preprepared"`)}}}}}}
		got := runPreprepareChecks(t, &check.Inputs{Frames: b.dumps(), Config: cfg, Headers: hdr, Events: state, Rejections: rejectBlock5})
		if len(got) != 1 || !strings.Contains(got[0], " FAIL ") || !strings.Contains(got[0], "the step of the rejection records STATE (5, 1)") {
			t.Errorf("%s", strings.Join(got, "\n"))
		}
	})
}
