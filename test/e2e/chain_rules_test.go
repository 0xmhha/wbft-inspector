package e2e

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"github.com/0xmhha/wbft/conformance/sim"
	"github.com/0xmhha/wbft/crypto/bls"
	eventschema "github.com/0xmhha/wbft/observe/event/schema"
	"github.com/0xmhha/wbft/types"
)

// chainRules returns the chain rules of the pinned wbft: the names its
// event schema accepts in NODE_START rule_activations, which wbft keeps
// equal to its rule names.
func chainRules(t *testing.T) []string {
	t.Helper()
	var doc struct {
		Defs map[string]struct {
			Properties map[string]json.RawMessage `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(eventschema.File(), &doc); err != nil {
		t.Fatal(err)
	}
	var activations struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(doc.Defs["NODE_START"].Properties["rule_activations"], &activations); err != nil {
		t.Fatal(err)
	}
	var out []string
	for name := range activations.Properties {
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) == 0 {
		t.Fatal("the pinned wbft schema lists no chain rule")
	}
	return out
}

// declareRules adds to every NODE_START of the streams in dir the
// rule_activations a wbft node writes for activations, and, when listed,
// an improvements entry of source chain for every rule, as a node writes
// for the rules active when it starts. Every edited record must follow the
// pinned wbft schema.
func declareRules(t *testing.T, dir string, activations map[types.RuleName]string, listed bool) {
	t.Helper()
	s, err := eventschema.Load()
	if err != nil {
		t.Fatal(err)
	}
	edit(t, dir, func(m map[string]any) bool {
		if m["kind"] != "NODE_START" || m["refused"] != nil {
			return false
		}
		rules := map[string]any{}
		for name, at := range activations {
			rules[string(name)] = at
			if listed {
				imps, _ := m["improvements"].([]any)
				m["improvements"] = append(imps, map[string]any{"name": string(name), "source": "chain"})
			}
		}
		m["rule_activations"] = rules
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Validate(b); err != nil {
			t.Fatalf("the edited NODE_START does not follow the pinned wbft schema: %v", err)
		}
		return true
	})
}

// allRules activates every chain rule of the pinned wbft at height 3 (an
// activation of 3 satisfies every ordering wbft requires between rules).
func allRules(t *testing.T) map[types.RuleName]string {
	t.Helper()
	out := map[types.RuleName]string{}
	for _, name := range chainRules(t) {
		out[types.RuleName(name)] = "3"
	}
	return out
}

// TestChainRulesAreKnown runs the normal scenario with every chain rule of
// the pinned wbft active from height 3, declares them as a wbft node does
// (rule_activations, and chain improvements as after a restart above the
// activation), and reports a PREPARE quorum below Q at a height at or above
// 3 (WBFT-SM-043), which no chain rule explains. The failure must stay a
// failure and no undecided_failure observation may name a chain rule.
func TestChainRulesAreKnown(t *testing.T) {
	bls.SetParallelism(1)
	bin := build(t, t.TempDir(), "./cmd/wbft-inspector", "wbft-inspector")
	keys := testKeys()
	var tmpl sim.Template
	for _, x := range sim.Bundle() {
		if x.Name == "normal" {
			tmpl = x
		}
	}
	for _, listed := range []bool{false, true} {
		sc := tmpl.Make(1, keys)
		sc.Params.RuleActivations = allRules(t)
		dir := t.TempDir()
		events := filepath.Join(dir, "events")
		res, err := sim.Run(context.Background(), sc, sim.Output{EventsDir: events})
		if err != nil || len(res.Violations) > 0 {
			t.Fatalf("simulation: %v %v", err, res.Violations)
		}
		declare(t, events, nil)
		declareRules(t, events, sc.Params.RuleActivations, listed)
		changed := false
		edit(t, events, func(m map[string]any) bool {
			view, _ := m["view"].(map[string]any)
			seq, _ := view["seq"].(string)
			if n, err := strconv.ParseUint(seq, 10, 64); changed || m["kind"] != "QUORUM" || m["what"] != "PREPARE" || err != nil || n < 3 {
				return false
			}
			m["count"] = json.Number("1")
			changed = true
			return true
		})
		if !changed {
			t.Fatal("no PREPARE quorum at a height of 3 or more in the streams")
		}
		r := checkStreams(t, bin, dir, sc.Params)
		for _, o := range r.Observations {
			if o.Kind == "undecided_failure" {
				t.Errorf("listed %v: node %s: the inspector does not know %v: %s", listed, o.Node, o.Imp, o.Note)
			}
		}
		for _, x := range r.Results {
			if x.Requirement == "WBFT-SM-043" && x.Verdict != "FAIL" {
				t.Errorf("listed %v: WBFT-SM-043: %s, want FAIL", listed, x.Verdict)
			}
		}
	}
}

// TestSimulatorEventsWithChainRules runs the scenario bundle once with
// every chain rule of the pinned wbft active from height 3 on every node,
// declared as a wbft node does, and requires that no requirement fails and
// that no failure is left undecided for a chain rule.
func TestSimulatorEventsWithChainRules(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the bundle with every chain rule")
	}
	bls.SetParallelism(1)
	bin := build(t, t.TempDir(), "./cmd/wbft-inspector", "wbft-inspector")
	keys := testKeys()
	for _, tmpl := range scenarios(keys) {
		sc := tmpl.Make(1, keys)
		sc.Params.RuleActivations = allRules(t)
		dir := t.TempDir()
		events := filepath.Join(dir, "events")
		res, err := sim.Run(context.Background(), sc, sim.Output{EventsDir: events})
		if err != nil {
			t.Fatalf("%s: simulation: %v", tmpl.Name, err)
		}
		if len(res.Violations) > 0 {
			t.Fatalf("%s: the simulator reports violations: %v", tmpl.Name, res.Violations)
		}
		declare(t, events, nil)
		declareRules(t, events, sc.Params.RuleActivations, true)
		r := checkStreams(t, bin, dir, sc.Params)
		for _, x := range r.Results {
			if x.Verdict == "FAIL" {
				t.Errorf("%s: %s FAIL: %s", tmpl.Name, x.Requirement, x.Violations[0].Message)
			}
		}
		for _, o := range r.Observations {
			if o.Kind == "undecided_failure" {
				t.Errorf("%s: %v undecided: %s", tmpl.Name, o.Requirements, o.Note)
			}
		}
		if r.Summary.ExitCode != 0 {
			t.Errorf("%s: exit code %d", tmpl.Name, r.Summary.ExitCode)
		}
	}
}
