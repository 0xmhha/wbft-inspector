package sec

import (
	"bytes"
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
)

// eventLines returns the records of an event file as JSON objects.
func eventLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		d := json.NewDecoder(bytes.NewReader(l))
		d.UseNumber()
		var r map[string]any
		if err := d.Decode(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// loadEvents writes records with consecutive seq numbers in each run and
// loads them as an event stream.
func loadEvents(t *testing.T, recs []map[string]any) *events.Set {
	t.Helper()
	var buf bytes.Buffer
	next := map[any]int{}
	for _, r := range recs {
		r["seq"] = json.Number(strconv.Itoa(next[r["run"]]))
		next[r["run"]]++
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(append(b, '\n'))
	}
	p := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := events.Load([]string{p})
	if err != nil || len(set.Errors) > 0 {
		t.Fatal(err, set.Errors)
	}
	return set
}

// without returns copies of the records without those of the seq numbers
// given.
func without(recs []map[string]any, seqs ...string) []map[string]any {
	var out []map[string]any
	for _, x := range recs {
		r := map[string]any{}
		for k, v := range x {
			r[k] = v
		}
		keep := true
		for _, s := range seqs {
			if string(r["seq"].(json.Number)) == s {
				keep = false
			}
		}
		if keep {
			out = append(out, r)
		}
	}
	return out
}

func runQuorumPropose(t *testing.T, in *check.Inputs) []string {
	t.Helper()
	var got sink
	if err := (rcQuorumPropose{check.Base{ID: "sm.rc_quorum_propose"}}).Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	return out
}

// TestRoundChangeQuorumPropose decides WBFT-SM-059.
//
// The honest run of testdata/simulator/proposer_stop (node 0x6ec929ec's
// event stream and its frame dump of height 5, the run's headers): the
// quorum rule for (5, 1) (row 26, seq 254) passes, its PRE-PREPARE (seq
// 252) justified and carrying the three ROUND-CHANGEs the node stored
// (seq 241, 250, 254); that of (8, 1) is MISSING_DATA, the dump holding
// height 5 only. Copies of the stream: without the broadcast the instance
// fails; without the stored ROUND-CHANGE of seq 241 the justification
// differs and fails, and is OBSERVER_SCOPE when the entry into sequence 5
// (seq 232) is removed as well; row 27 with the broadcast fails, and
// without it is OBSERVER_SCOPE (no prepared block, the proposal is the
// pending request).
//
// Row 27 with a prepared block: a node that stored the ROUND-CHANGE rcCert
// of testdata/rc-prepared-cert.txt (block 3 and three PREPAREs, Q = 3 from
// a QUORUM record) passes, is_justified being false for one ROUND-CHANGE.
func TestRoundChangeQuorumPropose(t *testing.T) {
	cfg, hdr := proposerStopInputs(t)
	dump, err := frames.Load(filepath.Join(proposerStop, "frames"))
	if err != nil {
		t.Fatal(err)
	}
	dump.SetInput("in-1")
	stream := eventLines(t, filepath.Join(proposerStop, "events-sim-1-6ec929ec-1.jsonl"))
	run := func(t *testing.T, recs []map[string]any) []string {
		return runQuorumPropose(t, &check.Inputs{Events: loadEvents(t, recs), Frames: []*frames.Dump{dump}, Config: cfg, Headers: hdr})
	}
	const at = "event:sim-1-6ec929ec-1:254 "
	t.Run("the honest run", func(t *testing.T) {
		wantInstances(t, run(t, without(stream)), []string{
			at + "PASS  quorum rule for (5, 1), outcome row 26: sent a justified PRE-PREPARE (3 ROUND-CHANGEs from 3 sources",
			"event:sim-1-6ec929ec-1:395 CANNOT_DECIDE MISSING_DATA  quorum rule for (8, 1), outcome row 26: the frame dump of the run does not hold the PRE-PREPARE sent",
		})
	})
	t.Run("copies of row 26", func(t *testing.T) {
		// The records after a removed one are renumbered: seq 254 becomes 253
		// or 252.
		const at1, at2 = "event:sim-1-6ec929ec-1:253 ", "event:sim-1-6ec929ec-1:252 "
		wantInstances(t, run(t, without(stream, "252"))[:1], []string{at1 + "FAIL  no PRE-PREPARE broadcast in the step"})
		wantInstances(t, run(t, without(stream, "241"))[:1], []string{at1 + "FAIL  the PRE-PREPARE sent carries ROUND-CHANGEs of"})
		wantInstances(t, run(t, without(stream, "241", "232"))[:1], []string{at2 + "CANNOT_DECIDE OBSERVER_SCOPE  the engine run did not enter sequence 5"})
	})
	t.Run("copies of row 27", func(t *testing.T) {
		recs := eventLines(t, filepath.Join(proposerStop, "events-sim-1-6ec929ec-1.jsonl"))
		for _, r := range recs {
			if string(r["seq"].(json.Number)) == "254" {
				r["row"] = json.Number("27")
			}
		}
		wantInstances(t, run(t, without(recs))[:1], []string{at + "FAIL  quorum rule for (5, 1), outcome row 27: the node sent a PRE-PREPARE in the step"})
		wantInstances(t, run(t, without(recs, "252"))[:1], []string{"event:sim-1-6ec929ec-1:253 CANNOT_DECIDE OBSERVER_SCOPE  no prepared block among the 3 stored ROUND-CHANGEs"})
	})
	t.Run("row 27 with a prepared block", func(t *testing.T) {
		node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
		b, err := hex.DecodeString(rcCertPayloads(t)["rcCert"])
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		sum := hex.EncodeToString(s[:])
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "payloads", sum[:2]), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "payloads", sum[:2], sum), b, 0o644); err != nil {
			t.Fatal(err)
		}
		key := "0x" + strings.Repeat("ab", 32)
		d := &frames.Dump{Input: "in-1", Dir: dir, Records: []*frames.Record{{Type: "frame", Node: node, Run: "r1", File: "frames-r1.jsonl", Dir: "out", Code: "0x15", Payload: sum, DedupKey: key, Seq: 1}}}
		rec := func(seq int, kind string, step int, more map[string]any) map[string]any {
			r := map[string]any{"v": 1, "node": node, "run": "r1", "seq": seq, "t_wall": "2023-11-14T22:13:23Z", "t_mono_ns": 0, "kind": kind,
				"step": step, "engine_run": 1, "view": map[string]any{"seq": "3", "round": "1"}}
			for k, v := range more {
				r[k] = v
			}
			return r
		}
		recs := []map[string]any{
			{"v": 1, "node": node, "run": "r1", "seq": 0, "t_wall": "2023-11-14T22:13:20Z", "t_mono_ns": 0, "kind": "NODE_START", "impl": "wbft"},
			rec(1, "ROUND_ENTER", 1, map[string]any{"view": map[string]any{"seq": "3", "round": "0"}, "branch": "CATCH_UP", "cause": "new_head", "requested_round": "0"}),
			rec(2, "QUORUM", 2, map[string]any{"quorum": 3, "what": "ROUND_CHANGE"}),
			rec(3, "MSG_OUTCOME", 2, map[string]any{"code": 21, "check": "PROCESS", "row": 24, "via": "self", "source": node, "dedup_key": key, "outcome": "ACCEPT"}),
			rec(4, "MSG_OUTCOME", 3, map[string]any{"code": 21, "check": "PROCESS", "row": 27, "via": "self", "source": node, "dedup_key": key, "outcome": "ACCEPT"}),
		}
		wantInstances(t, runQuorumPropose(t, &check.Inputs{Events: loadEvents(t, recs), Frames: []*frames.Dump{d}}), []string{
			"event:r1:4 PASS  quorum rule for (3, 1), outcome row 27: is_justified is false for the highest prepared block 0x",
		})
	})
}
