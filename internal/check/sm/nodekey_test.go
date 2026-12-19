package sm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
)

// sharedRunStream writes the rows of one node in a run whose ID another
// node's stream also uses.
func sharedRunStream(t *testing.T, dir, node string, rows []map[string]any) string {
	t.Helper()
	var data strings.Builder
	for i, row := range rows {
		row["v"], row["node"], row["run"], row["seq"], row["t_wall"], row["t_mono_ns"] = 1, node, "shared", i, "2026-01-01T00:00:00Z", i
		line, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		data.Write(line)
		data.WriteByte('\n')
	}
	path := filepath.Join(dir, node+".jsonl")
	if err := os.WriteFile(path, []byte(data.String()), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRetryRCKeepsTargetsPerNode: the round that one node's retry timer
// remembers is not the target of another node's retry expiry with the same
// run ID, engine run and generation. The second node re-sends its
// ROUND-CHANGE for its own round, which passes with or without the first
// stream.
func TestRetryRCKeepsTargetsPerNode(t *testing.T) {
	dir := t.TempDir()
	a := sharedRunStream(t, dir, "0x1111111111111111111111111111111111111111", []map[string]any{
		{"kind": "TIMER_ARM", "timer": "retry", "gen": 1, "target_round": "1", "engine_run": 1, "step": 1, "view": map[string]any{"seq": "5", "round": "1"}},
	})
	v := map[string]any{"seq": "5", "round": "3"}
	b := sharedRunStream(t, dir, "0x2222222222222222222222222222222222222222", []map[string]any{
		{"kind": "ROUND_ENTER", "engine_run": 1, "step": 4, "view": v, "requested_round": "3"},
		{"kind": "TIMER_FIRE", "timer": "retry", "gen": 1, "engine_run": 1, "step": 5, "view": v},
		{"kind": "SEND", "code": 21, "cause": "retry", "dedup_key": "rc", "engine_run": 1, "step": 5, "view": v},
		{"kind": "TIMER_ARM", "timer": "retry", "gen": 2, "target_round": "3", "engine_run": 1, "step": 5, "view": v},
	})
	for _, files := range [][]string{{b}, {a, b}} {
		set, err := events.Load(files)
		if err != nil || len(set.Errors) != 0 {
			t.Fatal(err, set.Errors)
		}
		var got relaySink
		if err := (retryRC{}).Run(context.Background(), &check.Inputs{Events: set}, &got); err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, i := range got {
			lines = append(lines, i.Requirement+" "+string(i.Verdict))
		}
		if strings.Join(lines, ",") != "WBFT-SM-077 PASS,WBFT-TIMER-021 PASS" {
			t.Fatalf("%d streams: %v", len(files), lines)
		}
	}
}
