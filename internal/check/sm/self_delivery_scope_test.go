package sm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func TestSelfDeliveryDoesNotPairAcrossEngineStop(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart=", restart), func(t *testing.T) {
			rows := []map[string]any{
				{"kind": "SEND", "cause": "broadcast", "dedup_key": "same-bytes", "code": 19, "step": 1, "engine_run": 1},
				{"kind": "ENGINE_STOP", "engine_run": 1},
			}
			if restart {
				rows = append(rows, map[string]any{"kind": "ENGINE_START", "engine_run": 2}, map[string]any{"kind": "SEND", "cause": "retry", "dedup_key": "same-bytes", "code": 19, "step": 1, "engine_run": 2})
			}
			rows = append(rows, map[string]any{"kind": "MSG_OUTCOME", "via": "self", "check": "PROCESS", "outcome": "ACCEPT", "dedup_key": "same-bytes", "code": 19, "step": 2, "engine_run": 2})
			var data strings.Builder
			for i, row := range rows {
				row["v"] = 1
				row["node"] = "0x1111111111111111111111111111111111111111"
				row["run"] = "writer"
				row["seq"] = i
				row["t_wall"] = "2026-01-01T00:00:00Z"
				row["t_mono_ns"] = i
				line, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				data.Write(line)
				data.WriteByte('\n')
			}
			path := filepath.Join(t.TempDir(), "events.jsonl")
			if err := os.WriteFile(path, []byte(data.String()), 0600); err != nil {
				t.Fatal(err)
			}
			set, err := events.Load([]string{path})
			if err != nil {
				t.Fatal(err)
			}
			if len(set.Errors) != 0 {
				t.Fatal(set.Errors)
			}
			var sink relaySink
			if err := (selfDelivery{}).Run(context.Background(), &check.Inputs{Events: set}, &sink); err != nil {
				t.Fatal(err)
			}
			got := map[string]verdict.Instance{}
			for _, instance := range sink {
				got[instance.Key] = instance
			}
			first, ok := got["event:writer:0"]
			if !ok || first.Verdict != verdict.CannotDecide || first.Reason != verdict.NotExercised {
				t.Fatalf("stopped engine's send consumed a later self-delivery: %+v", first)
			}
			if restart {
				second, ok := got["event:writer:3"]
				if !ok || second.Verdict != verdict.Pass {
					t.Fatalf("restarted engine's send lost its own self-delivery: %+v", second)
				}
				if len(got) != 2 {
					t.Fatal(got)
				}
			} else if len(got) != 1 {
				t.Fatal(got)
			}
		})
	}
}

// selfDeliveryRows loads one run of the given rows as an event stream.
func selfDeliveryRows(t *testing.T, rows []map[string]any) *events.Set {
	t.Helper()
	var data strings.Builder
	for i, row := range rows {
		row["v"] = 1
		row["node"] = "0x1111111111111111111111111111111111111111"
		row["run"] = "writer"
		row["seq"] = i
		row["t_wall"] = "2026-01-01T00:00:00Z"
		row["t_mono_ns"] = i
		line, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		data.Write(line)
		data.WriteByte('\n')
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, []byte(data.String()), 0600); err != nil {
		t.Fatal(err)
	}
	set, err := events.Load([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Errors) != 0 {
		t.Fatal(set.Errors)
	}
	return set
}

// A send without a step (the field is optional) is judged without one: one
// of the later steps may be the send's own, so it fails only after one more
// step than a send with a step, and is undecided before.
func TestSelfDeliveryOfSendWithoutStep(t *testing.T) {
	for _, later := range []int{minLaterSteps, minLaterSteps + 1} {
		t.Run(fmt.Sprint("later=", later), func(t *testing.T) {
			rows := []map[string]any{{"kind": "SEND", "cause": "broadcast", "dedup_key": "own", "code": 19, "engine_run": 1}}
			for s := range later {
				rows = append(rows, map[string]any{"kind": "MSG_OUTCOME", "via": "direct", "check": "PROCESS", "outcome": "ACCEPT",
					"dedup_key": fmt.Sprint("other-", s), "code": 19, "step": s + 1, "engine_run": 1})
			}
			var sink relaySink
			if err := (selfDelivery{}).Run(context.Background(), &check.Inputs{Events: selfDeliveryRows(t, rows)}, &sink); err != nil {
				t.Fatal(err)
			}
			want := verdict.CannotDecide
			if later > minLaterSteps {
				want = verdict.Fail
			}
			if len(sink) != 1 || sink[0].Verdict != want {
				t.Fatalf("%d later steps: %+v, want %s", later, sink, want)
			}
		})
	}
}
