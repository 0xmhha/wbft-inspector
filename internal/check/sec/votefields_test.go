package sec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
)

func runVoteFields(t *testing.T, c voteFields, in *check.Inputs) []string {
	t.Helper()
	var got sink
	if err := c.Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	return out
}

// signedVotes builds a dump of node 0x19e7… (the test key 0x11..11) with
// one frame per vote of testdata/vote-seals.txt given (name and cause, in
// run r1 or r2), and an event stream in which step 1 of run r1 accepts
// the PRE-PREPARE of block 5 for (5, 1) (and, for COMMITs, reaches
// Prepared) and broadcasts the votes of r1.
func signedVotes(t *testing.T, code uint64, votes ...[3]string) *check.Inputs {
	t.Helper()
	pl := testPayloads(t, "vote-seals.txt")
	node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	dir := t.TempDir()
	var frs []*frames.Record
	ev := map[string][]map[string]any{}
	at := func(run, kind string, more map[string]any) map[string]any {
		r := map[string]any{"v": 1, "node": node, "run": run, "t_wall": "2023-11-14T22:13:25Z", "t_mono_ns": 0, "kind": kind,
			"step": 1, "engine_run": 1, "view": map[string]any{"seq": "5", "round": "1"}}
		for k, v := range more {
			r[k] = v
		}
		return r
	}
	for _, run := range []string{"r1", "r2"} {
		ev[run] = []map[string]any{{"v": 1, "node": node, "run": run, "t_wall": "2023-11-14T22:13:20Z", "t_mono_ns": 0, "kind": "NODE_START", "impl": "wbft"}}
	}
	ev["r1"] = append(ev["r1"], at("r1", "PREPREPARE_ACCEPT", map[string]any{"digest": "0x68c1d7418d08a9bf2f4eabfcc6ab9ac5e793193a00a64431a3cc5ea037b8dfaa",
		"block_time": 1700000005, "proposer": "0x6ec929eceadbb91ee11394270ea90d60d11c70fe"}))
	if code == message.CodeCommit {
		ev["r1"] = append(ev["r1"], at("r1", "STATE", map[string]any{"from": "Preprepared", "to": "Prepared"}))
	}
	for _, v := range votes {
		b, err := hex.DecodeString(pl[v[0]])
		if err != nil || len(b) == 0 {
			t.Fatal(v[0], err)
		}
		s := sha256.Sum256(b)
		sum := hex.EncodeToString(s[:])
		if err := os.MkdirAll(filepath.Join(dir, "payloads", sum[:2]), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "payloads", sum[:2], sum), b, 0o644); err != nil {
			t.Fatal(err)
		}
		frs = append(frs, &frames.Record{Type: "frame", Node: node, Run: v[2], File: "frames-" + v[2] + ".jsonl", Dir: "out", Code: "0x" + hex.EncodeToString([]byte{byte(code)}),
			Cause: v[1], Payload: sum, Seq: uint64(len(frs) + 1)})
		if v[1] == "broadcast" {
			ev[v[2]] = append(ev[v[2]], at(v[2], "SEND", map[string]any{"code": code, "cause": "broadcast", "payload_sha256": "0x" + sum, "dedup_key": "0x" + sum}))
		}
	}
	return &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: frs}}, Events: loadEvents(t, append(ev["r1"], ev["r2"]...))}
}

// TestPrepareFields decides WBFT-SM-040.
//
// The honest run of testdata/simulator/proposer_stop: node 0x6ec929ec's
// PREPARE for (5, 1), broadcast in the step that accepted its PRE-PREPARE
// (event seq 258), passes its fields; its seal instance is OBSERVER_SCOPE.
// Copies of the stream: without the acceptance, or with another digest
// accepted, the fields fail.
//
// PREPAREs for (5, 1) signed with wbft by the test key 0x11..11
// (testdata/vote-seals.txt): its own seal passes; the seal of 0x22..22
// after it fails (a second seal for one seal_data), and so do the point at
// infinity and a seal of 48 bytes; the first one re-sent alone in a later
// run (replay) is OBSERVER_SCOPE.
func TestPrepareFields(t *testing.T) {
	c := voteFields{check.Base{ID: "msg.prepare_fields", Reqs: []string{reqPrepareFields}}, message.CodePrepare, "PREPARE"}
	dump, err := frames.Load(filepath.Join(proposerStop, "frames"))
	if err != nil {
		t.Fatal(err)
	}
	dump.SetInput("in-1")
	stream := eventLines(t, filepath.Join(proposerStop, "events-sim-1-6ec929ec-1.jsonl"))
	own := func(t *testing.T, recs []map[string]any) []string {
		var out []string
		for _, g := range runVoteFields(t, c, &check.Inputs{Frames: []*frames.Dump{dump}, Events: loadEvents(t, recs)}) {
			if strings.Contains(g, "PREPARE for (5, 1)") {
				out = append(out, g)
			}
		}
		return out
	}
	t.Run("the honest run", func(t *testing.T) {
		got := own(t, without(stream))
		if len(got) != 2 || !strings.Contains(got[0], " PASS ") || !strings.Contains(got[0], "the view and digest of the step's PRE-PREPARE") ||
			!strings.Contains(got[1], ":seal CANNOT_DECIDE OBSERVER_SCOPE ") {
			t.Errorf("%s", strings.Join(got, "\n"))
		}
	})
	t.Run("copies", func(t *testing.T) {
		if got := own(t, without(stream, "258")); len(got) != 2 || !strings.Contains(got[0], " FAIL ") || !strings.Contains(got[0], "which accepted no PRE-PREPARE") {
			t.Errorf("without the acceptance:\n%s", strings.Join(got, "\n"))
		}
		recs := without(stream)
		for _, r := range recs {
			if string(r["seq"].(json.Number)) == "258" {
				r["digest"] = "0x" + strings.Repeat("ab", 32)
			}
		}
		if got := own(t, recs); len(got) != 2 || !strings.Contains(got[0], " FAIL ") || !strings.Contains(got[0], "the accepted PRE-PREPARE has digest 0xabab") {
			t.Errorf("another digest:\n%s", strings.Join(got, "\n"))
		}
	})
	t.Run("signed votes", func(t *testing.T) {
		in := signedVotes(t, message.CodePrepare, [3]string{"pGood", "broadcast", "r1"}, [3]string{"pOtherSeal", "broadcast", "r1"},
			[3]string{"pInfinity", "broadcast", "r1"}, [3]string{"pShort", "broadcast", "r1"}, [3]string{"pGood", "replay", "r2"})
		wantInstances(t, runVoteFields(t, c, in), []string{
			"frame:r1:1 PASS  PREPARE for (5, 1) with digest 0x68c1d741",
			"frame:r1:1:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r1:2 FAIL  another seal than an earlier vote of the node with the same digest and round",
			"frame:r1:2:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r1:3 FAIL  the seal is the point at infinity",
			"frame:r1:3:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r1:4 FAIL  the seal has 48 bytes, not 96",
			"frame:r1:4:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r2:5 CANNOT_DECIDE OBSERVER_SCOPE  the run holds it only as a re-send (replay)",
			"frame:r2:5:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
		})
	})
}

// TestBroadcastsOfVotes: the index of a run's votes holds the first
// broadcast of each payload, without re-sends and other messages.
func TestBroadcastsOfVotes(t *testing.T) {
	send := func(code, cause, sum string) *events.Event {
		return &events.Event{Kind: "SEND", F: map[string]json.RawMessage{"code": json.RawMessage(code), "cause": json.RawMessage(`"` + cause + `"`),
			"payload_sha256": json.RawMessage(`"` + sum + `"`)}}
	}
	run := &events.Run{Events: []*events.Event{send("20", "broadcast", "0xaa"), send("19", "replay", "0xbb"), send("19", "broadcast", "0xAA"),
		{Kind: "RECV"}, send("19", "broadcast", "0xbb"), send("19", "broadcast", "0xaa")}}
	got := voteFields{code: message.CodePrepare}.broadcasts(run)
	if want := map[string]int{"aa": 2, "bb": 4}; !maps.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// TestCommitFields decides WBFT-SM-044.
//
// The honest run of testdata/simulator/proposer_stop: node 0x6ec929ec's
// COMMIT for (5, 1), broadcast in the step that reached Prepared (event seq
// 271) with the digest of the PRE-PREPARE it accepted (seq 258), passes its
// fields; its seal instance is OBSERVER_SCOPE. Copies of the stream:
// without the transition to Prepared the fields fail; without the
// acceptance they are MISSING_DATA (a view resumed from the write-ahead
// log).
//
// COMMITs signed with wbft by the test key 0x11..11 (testdata/
// vote-seals.txt): as for WBFT-SM-040, with a stream whose step 1 accepts
// the PRE-PREPARE of block 5 and reaches Prepared.
func TestCommitFields(t *testing.T) {
	c := voteFields{check.Base{ID: "msg.commit_fields", Reqs: []string{reqCommitFields}}, message.CodeCommit, "COMMIT"}
	dump, err := frames.Load(filepath.Join(proposerStop, "frames"))
	if err != nil {
		t.Fatal(err)
	}
	dump.SetInput("in-1")
	stream := eventLines(t, filepath.Join(proposerStop, "events-sim-1-6ec929ec-1.jsonl"))
	own := func(t *testing.T, recs []map[string]any) []string {
		var out []string
		for _, g := range runVoteFields(t, c, &check.Inputs{Frames: []*frames.Dump{dump}, Events: loadEvents(t, recs)}) {
			if strings.Contains(g, "COMMIT for (5, 1)") {
				out = append(out, g)
			}
		}
		return out
	}
	t.Run("the honest run", func(t *testing.T) {
		got := own(t, without(stream))
		if len(got) != 2 || !strings.Contains(got[0], " PASS ") || !strings.Contains(got[0], "the view and digest of the step's PRE-PREPARE") ||
			!strings.Contains(got[1], ":seal CANNOT_DECIDE OBSERVER_SCOPE ") {
			t.Errorf("%s", strings.Join(got, "\n"))
		}
	})
	t.Run("copies", func(t *testing.T) {
		if got := own(t, without(stream, "271")); len(got) != 2 || !strings.Contains(got[0], " FAIL ") || !strings.Contains(got[0], "which did not reach Prepared") {
			t.Errorf("without Prepared:\n%s", strings.Join(got, "\n"))
		}
		if got := own(t, without(stream, "258")); len(got) != 2 || !strings.Contains(got[0], " CANNOT_DECIDE MISSING_DATA ") || !strings.Contains(got[0], "accepted no PRE-PREPARE of (5, 1)") {
			t.Errorf("without the acceptance:\n%s", strings.Join(got, "\n"))
		}
	})
	t.Run("signed votes", func(t *testing.T) {
		in := signedVotes(t, message.CodeCommit, [3]string{"cGood", "broadcast", "r1"}, [3]string{"cOtherSeal", "broadcast", "r1"},
			[3]string{"cInfinity", "broadcast", "r1"}, [3]string{"cShort", "broadcast", "r1"}, [3]string{"cGood", "replay", "r2"})
		got := runVoteFields(t, c, in)
		wantInstances(t, got, []string{
			"frame:r1:1 PASS  COMMIT for (5, 1) with digest 0x68c1d741",
			"frame:r1:1:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r1:2 FAIL  another seal than an earlier vote of the node with the same digest and round",
			"frame:r1:2:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r1:3 FAIL  the seal is the point at infinity",
			"frame:r1:3:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r1:4 FAIL  the seal has 48 bytes, not 96",
			"frame:r1:4:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
			"frame:r2:5 CANNOT_DECIDE OBSERVER_SCOPE  the run holds it only as a re-send (replay)",
			"frame:r2:5:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
		})
	})
}
