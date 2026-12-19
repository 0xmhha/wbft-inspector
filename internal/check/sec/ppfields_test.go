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
	"github.com/0xmhha/wbft-inspector/internal/frames"
)

func runPreprepareFields(t *testing.T, in *check.Inputs) []string {
	t.Helper()
	var got sink
	if err := (preprepareFields{check.Base{ID: "msg.preprepare_fields"}}).Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	return out
}

// pick returns the instances whose key is one of keys.
func pick(got []string, keys ...string) []string {
	var out []string
	for _, g := range got {
		for _, k := range keys {
			if strings.HasPrefix(g, k+" ") {
				out = append(out, g)
			}
		}
	}
	return out
}

// TestPreprepareFields decides WBFT-SM-035.
//
// The honest run of testdata/simulator/proposer_stop: node 0x6ec929ec's
// broadcast of (5, 1) (SEND seq 252) passes, carrying the three
// ROUND-CHANGEs it stored for the view; its other broadcasts are of
// heights the dump does not hold (MISSING_DATA). Copies of the stream: the
// entry into (5, 1) recorded as (5, 2) fails the view; without the stored
// ROUND-CHANGE of seq 241 the justification differs and fails, and is
// OBSERVER_SCOPE when the entry into sequence 5 is removed as well.
//
// PRE-PREPAREs for (5, 0) signed with wbft by the test key 0x11..11: an
// empty justification passes, one ROUND-CHANGE fails.
func TestPreprepareFields(t *testing.T) {
	cfg, hdr := proposerStopInputs(t)
	dump, err := frames.Load(filepath.Join(proposerStop, "frames"))
	if err != nil {
		t.Fatal(err)
	}
	dump.SetInput("in-1")
	stream := eventLines(t, filepath.Join(proposerStop, "events-sim-1-6ec929ec-1.jsonl"))
	run := func(t *testing.T, recs []map[string]any) []string {
		return runPreprepareFields(t, &check.Inputs{Events: loadEvents(t, recs), Frames: []*frames.Dump{dump}, Config: cfg, Headers: hdr})
	}
	const run1 = "event:sim-1-6ec929ec-1:"
	t.Run("the honest run", func(t *testing.T) {
		got := run(t, without(stream))
		wantInstances(t, pick(got, run1+"252"), []string{
			run1 + "252 PASS  PRE-PREPARE broadcast for (5, 1): the view at the send, the 3 stored ROUND-CHANGEs and the 0 PREPAREs",
		})
		for _, g := range got {
			if !strings.HasPrefix(g, run1+"252 ") && !strings.Contains(g, "MISSING_DATA PRE-PREPARE broadcast: the frame dump of the run does not hold it") {
				t.Errorf("another broadcast: %s", g)
			}
		}
	})
	t.Run("copies", func(t *testing.T) {
		recs := without(stream)
		for _, r := range recs {
			if string(r["seq"].(json.Number)) == "243" {
				r["view"] = map[string]any{"seq": "5", "round": "2"}
			}
		}
		wantInstances(t, pick(run(t, recs), run1+"252"), []string{run1 + "252 FAIL  PRE-PREPARE broadcast for (5, 1): the node's view at the send is (5, 2)"})
		// The records after a removed one are renumbered.
		wantInstances(t, pick(run(t, without(stream, "241")), run1+"251"), []string{run1 + "251 FAIL  carries ROUND-CHANGEs of"})
		wantInstances(t, pick(run(t, without(stream, "241", "232")), run1+"250"), []string{run1 + "250 CANNOT_DECIDE OBSERVER_SCOPE  the engine run did not enter sequence 5"})
	})
	t.Run("round 0", func(t *testing.T) {
		pl := testPayloads(t, "rc-proposal-justified.txt")
		node := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
		dir := t.TempDir()
		var frs []*frames.Record
		recs := []map[string]any{
			{"v": 1, "node": node, "run": "r1", "t_wall": "2023-11-14T22:13:20Z", "t_mono_ns": 0, "kind": "NODE_START", "impl": "wbft"},
			{"v": 1, "node": node, "run": "r1", "t_wall": "2023-11-14T22:13:20Z", "t_mono_ns": 0, "kind": "ROUND_ENTER", "step": 1, "engine_run": 1,
				"view": map[string]any{"seq": "5", "round": "0"}, "branch": "CATCH_UP", "cause": "new_head", "requested_round": "0"},
		}
		for _, name := range []string{"pp0Empty", "pp0WithRC"} {
			b, err := hex.DecodeString(pl[name])
			if err != nil {
				t.Fatal(err)
			}
			s := sha256.Sum256(b)
			sum := hex.EncodeToString(s[:])
			if err := os.MkdirAll(filepath.Join(dir, "payloads", sum[:2]), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "payloads", sum[:2], sum), b, 0o644); err != nil {
				t.Fatal(err)
			}
			frs = append(frs, &frames.Record{Type: "frame", Node: node, Run: "r1", File: "frames-r1.jsonl", Dir: "out", Code: "0x12", Cause: "broadcast", Payload: sum, Seq: uint64(len(frs) + 1)})
			recs = append(recs, map[string]any{"v": 1, "node": node, "run": "r1", "t_wall": "2023-11-14T22:13:20Z", "t_mono_ns": 0, "kind": "SEND", "step": 1, "engine_run": 1,
				"view": map[string]any{"seq": "5", "round": "0"}, "code": 18, "cause": "broadcast", "payload_sha256": "0x" + sum, "dedup_key": "0x" + sum})
		}
		wantInstances(t, runPreprepareFields(t, &check.Inputs{Events: loadEvents(t, recs), Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: frs}}}), []string{
			"event:r1:2 PASS  PRE-PREPARE broadcast for (5, 0): the view at the send, an empty justification",
			"event:r1:3 FAIL  PRE-PREPARE broadcast for (5, 0): a round-0 justification of 1 ROUND-CHANGEs and 0 PREPAREs",
		})
	})
}
