package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/0xmhha/wbft/conformance/sim"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/crypto/bls"
)

// nodeOptions are the optional behaviours of the pinned wbft that a node
// enables only on its operator's request: every known improvement except
// the restart-safety rules every node runs with.
func nodeOptions() []string {
	var out []string
	for _, name := range consensus.KnownImprovements().Names() {
		if !slices.Contains(consensus.RestartSafety.Names(), name) {
			out = append(out, name)
		}
	}
	return out
}

// declare adds to every NODE_START record of the event streams in dir the
// improvements list a wbft node writes: the restart-safety rules (source
// profile) and the given node options (source node). The simulator does
// not write the list.
func declare(t *testing.T, dir string, options []string) {
	t.Helper()
	var list []map[string]string
	for _, name := range consensus.RestartSafety.Names() {
		list = append(list, map[string]string{"name": name, "source": "profile"})
	}
	for _, name := range options {
		list = append(list, map[string]string{"name": name, "source": "node"})
	}
	edit(t, dir, func(m map[string]any) bool {
		if m["kind"] != "NODE_START" || m["refused"] != nil {
			return false
		}
		m["improvements"] = list
		return true
	})
}

// edit rewrites the records of the event streams in dir for which change
// reports true.
func edit(t *testing.T, dir string, change func(map[string]any) bool) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no event streams in %s: %v", dir, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 1<<20), 1<<26)
		for sc.Scan() {
			line := sc.Bytes()
			d := json.NewDecoder(bytes.NewReader(line))
			d.UseNumber()
			m := map[string]any{}
			if err := d.Decode(&m); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if change(m) {
				if line, err = json.Marshal(m); err != nil {
					t.Fatal(err)
				}
			}
			out.Write(line)
			out.WriteByte('\n')
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

type optionReport struct {
	reportDoc
	Observations []struct {
		Kind         string   `json:"kind"`
		Imp          []string `json:"imp"`
		Requirements []string `json:"requirements"`
		Node         string   `json:"node"`
		Note         string   `json:"note"`
	} `json:"observations"`
}

func checkStreams(t *testing.T, bin string, dir string, p sim.Params) optionReport {
	t.Helper()
	out := filepath.Join(dir, "report.json")
	cmd := exec.Command(bin, "check", "--events", filepath.Join(dir, "events"), "--chain-config", chainConfig(t, dir, p), "--out", out)
	_, _ = cmd.CombinedOutput()
	readReport(t, schema(t), out)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r optionReport
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	for _, e := range r.Errors {
		t.Errorf("report error: %s", e.Message)
	}
	return r
}

// TestNodeOptionsAreKnown declares every node option of the pinned wbft on
// a stream with a failure that none of them explains (a PREPARE quorum
// reported below Q, WBFT-SM-043). The failure must stay a failure: an
// option the inspector does not know would make it undecided and report
// it as an undecided_failure observation naming the option.
func TestNodeOptionsAreKnown(t *testing.T) {
	bls.SetParallelism(1)
	bin := build(t, t.TempDir(), "./cmd/wbft-inspector", "wbft-inspector")
	keys := testKeys()
	var tmpl sim.Template
	for _, x := range sim.Bundle() {
		if x.Name == "normal" {
			tmpl = x
		}
	}
	sc := tmpl.Make(1, keys)
	dir := t.TempDir()
	res, err := sim.Run(context.Background(), sc, sim.Output{EventsDir: filepath.Join(dir, "events")})
	if err != nil || len(res.Violations) > 0 {
		t.Fatalf("simulation: %v %v", err, res.Violations)
	}
	declare(t, filepath.Join(dir, "events"), nodeOptions())
	changed := false
	edit(t, filepath.Join(dir, "events"), func(m map[string]any) bool {
		if changed || m["kind"] != "QUORUM" || m["what"] != "PREPARE" {
			return false
		}
		m["count"] = json.Number("1")
		changed = true
		return true
	})
	if !changed {
		t.Fatal("no PREPARE quorum in the streams")
	}
	r := checkStreams(t, bin, dir, sc.Params)
	for _, o := range r.Observations {
		if o.Kind == "undecided_failure" {
			t.Errorf("node %s: the inspector does not know %v: %s", o.Node, o.Imp, o.Note)
		}
	}
	for _, x := range r.Results {
		if x.Requirement == "WBFT-SM-043" && x.Verdict != "FAIL" {
			t.Errorf("WBFT-SM-043: %s, want FAIL", x.Verdict)
		}
	}
}

// TestSimulatorEventsWithNodeOptions runs the scenario bundle once per node
// option, with the option enabled and declared on every node, and requires
// that no requirement fails: a requirement an option changes is undecided
// on its nodes, every other one is decided as for a node without it.
func TestSimulatorEventsWithNodeOptions(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the bundle once per node option")
	}
	bls.SetParallelism(1)
	bin := build(t, t.TempDir(), "./cmd/wbft-inspector", "wbft-inspector")
	keys := testKeys()
	for _, name := range nodeOptions() {
		imp, _ := consensus.ParseImprovement(name)
		t.Run(name, func(t *testing.T) {
			for _, tmpl := range scenarios(keys) {
				sc := tmpl.Make(1, keys)
				sc.Nodes = make([]sim.NodeSpec, len(sc.Validators))
				for i := range sc.Nodes {
					n := sim.DefaultNode()
					n.Options.Improvements = n.Options.Improvements.With(imp)
					sc.Nodes[i] = n
				}
				dir := t.TempDir()
				res, err := sim.Run(context.Background(), sc, sim.Output{EventsDir: filepath.Join(dir, "events")})
				if err != nil {
					t.Fatalf("%s: simulation: %v", tmpl.Name, err)
				}
				if len(res.Violations) > 0 {
					t.Fatalf("%s: the simulator reports violations: %v", tmpl.Name, res.Violations)
				}
				declare(t, filepath.Join(dir, "events"), []string{name})
				r := checkStreams(t, bin, dir, sc.Params)
				for _, x := range r.Results {
					if x.Verdict == "FAIL" {
						t.Errorf("%s: %s FAIL: %s", tmpl.Name, x.Requirement, x.Violations[0].Message)
					}
				}
				for _, o := range r.Observations {
					if o.Kind == "undecided_failure" {
						t.Errorf("%s: %s undecided: %s", tmpl.Name, fmt.Sprint(o.Requirements), o.Note)
					}
				}
				if r.Summary.ExitCode != 0 {
					t.Errorf("%s: exit code %d", tmpl.Name, r.Summary.ExitCode)
				}
			}
		})
	}
}
