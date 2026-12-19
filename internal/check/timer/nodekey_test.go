package timer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

type nodeKeySink []verdict.Instance

func (s *nodeKeySink) Emit(v verdict.Instance) { *s = append(*s, v) }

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

// TestStaleExpiryKeepsArmsPerNode: a round timer that one node armed does
// not make the expiry of another node's timer with the same run ID, engine
// run and generation a known arm. The second node's expiry, whose arm its
// stream does not hold, is not judged with or without the first stream.
func TestStaleExpiryKeepsArmsPerNode(t *testing.T) {
	dir := t.TempDir()
	view := map[string]any{"seq": "5", "round": "0"}
	a := sharedRunStream(t, dir, "0x1111111111111111111111111111111111111111", []map[string]any{
		{"kind": "TIMER_ARM", "timer": "round", "gen": 1, "engine_run": 1, "step": 1, "view": view},
	})
	b := sharedRunStream(t, dir, "0x2222222222222222222222222222222222222222", []map[string]any{
		{"kind": "TIMER_FIRE", "timer": "round", "gen": 1, "engine_run": 1, "step": 5, "view": view},
		{"kind": "ROUND_ENTER", "engine_run": 1, "step": 5, "view": map[string]any{"seq": "5", "round": "1"}},
	})
	for _, files := range [][]string{{b}, {a, b}} {
		set, err := events.Load(files)
		if err != nil || len(set.Errors) != 0 {
			t.Fatal(err, set.Errors)
		}
		var got nodeKeySink
		if err := (staleExpiry{}).Run(context.Background(), &check.Inputs{Events: set}, &got); err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("%d streams: %+v", len(files), got)
		}
	}
}
