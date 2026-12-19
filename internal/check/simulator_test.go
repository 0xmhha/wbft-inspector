package check_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/catalog"
	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/headers"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// simDir is the honest simulator run of testdata/simulator/normal: the
// event stream of one node, the run's blocks 0 to 8 and its chain
// configuration.
var simDir = filepath.Join("..", "..", "testdata", "simulator", "normal")

// simRecs returns the records of the fixture's event stream.
func simRecs(t *testing.T) []rec {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(simDir, "events-sim-1-24667eec-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []rec
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		d := json.NewDecoder(bytes.NewReader(l))
		d.UseNumber()
		var r rec
		if err := d.Decode(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// simBlocks returns a directory with the fixture's blocks from..to.
func simBlocks(t *testing.T, from, to int) string {
	t.Helper()
	dir := t.TempDir()
	for n := from; n <= to; n++ {
		name := strings.Repeat("0", 12-len(jsonInt(n))) + jsonInt(n) + ".rlp"
		b, err := os.ReadFile(filepath.Join(simDir, "blocks", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// decideSim runs every checker on the records (with consecutive seq
// numbers), the blocks of the directory blocks as headers from..to and the
// fixture's chain configuration, and aggregates the instances.
func decideSim(t *testing.T, recs []rec, blocks string, from, to uint64) map[string]verdict.Result {
	t.Helper()
	var buf bytes.Buffer
	for i, r := range recs {
		r["seq"] = json.Number(jsonInt(i))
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
	cb, err := os.ReadFile(filepath.Join(simDir, "chain-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := params.ParseGenesis(cb)
	if err != nil {
		t.Fatal(err)
	}
	in := &check.Inputs{Events: set, Config: cfg, Clock: check.Clock{Model: "shared-host", SchedMs: 100, Margin: 100},
		Headers: &headers.Range{Source: &headers.Source{Blocks: blocks, Context: context.Background()}, From: from, To: to, Node: "chain", Input: "in-2"},
		Given:   map[check.Kind]bool{check.Events: true, check.ChainConfig: true, check.Headers: true}}
	sel := map[string]bool{}
	for _, r := range catalog.Rows() {
		sel[r.Requirement] = true
	}
	out := check.Run(context.Background(), in, sel)
	if len(out.Errors) > 0 {
		t.Fatalf("checker errors: %v", out.Errors)
	}
	res := map[string]verdict.Result{}
	for id, insts := range out.Instances {
		res[id] = verdict.Aggregate(insts)
	}
	return res
}

// TestSimulatorFixtureHasNoFailures: no checker fails the honest run.
func TestSimulatorFixtureHasNoFailures(t *testing.T) {
	noFail(t, decideSim(t, simRecs(t), simBlocks(t, 0, 8), 1, 8))
}
