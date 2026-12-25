package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	lines := `{"v":1,"node":"0xaa","run":"r1","seq":0,"t_wall":"2023-01-01T00:00:00Z","t_mono_ns":0,"kind":"NODE_START","impl":"x"}
{"v":1,"node":"0xaa","run":"r1","seq":1,"t_wall":"2023-01-01T00:00:00Z","t_mono_ns":5,"kind":"ROUND_ENTER","view":{"seq":"1","round":"0"},"step":1}
not json
{"v":2,"node":"0xaa","run":"r1","seq":2,"t_wall":"x","t_mono_ns":6,"kind":"STATE"}
{"v":1,"node":"0xaa","run":"r1","seq":4,"t_wall":"2023-01-01T00:00:01Z","t_mono_ns":9,"kind":"NEW_THING","step":1}
{"v":1,"node":"0xaa","run":"r1","seq":5,"t_wall":"2023-01-01T00:00:01Z","t_mono_ns":9,"kind":"ENGINE_STOP"}
{"v":1,"node":"0xaa","run":"r1","seq":6,"t_wall":"2023-01-01T00:00:01Z","t_mono_ns":9,"kind":"STATE","step":1,"imp":["x"]}
`
	p := filepath.Join(dir, "e.jsonl")
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Runs) != 1 || len(s.Runs[0].Events) != 5 {
		t.Fatalf("runs %d", len(s.Runs))
	}
	// A malformed line, an unsupported version and a gap in seq.
	if len(s.Errors) != 3 {
		t.Fatalf("errors %v", s.Errors)
	}
	if s.UnknownKinds["NEW_THING"] != 1 {
		t.Errorf("unknown kinds %v", s.UnknownKinds)
	}
	if n := s.Nodes["0xaa"]; n.Impl != "x" || !n.Optional || !n.Unnamed {
		t.Errorf("node %+v", n)
	}
	r := s.Runs[0]
	// Step 1 before and after the engine stop are different steps.
	if len(r.StepOf(1)) != 2 || len(r.StepOf(4)) != 1 {
		t.Errorf("steps %v %v", r.StepOf(1), r.StepOf(4))
	}
	if r.Events[1].View.SeqBig().Int64() != 1 || s.Inputs[0].Records != 5 {
		t.Error("view or input count")
	}
}

// TestApplicationRecords: an application module of the node owns the kinds
// of its records (src "app"). They are no unknown part of the vocabulary,
// and their seq numbers belong to the run.
func TestApplicationRecords(t *testing.T) {
	rec := func(seq, kind, more string) string {
		return `{"v":1,"node":"0xaa","run":"r1","seq":` + seq + `,"t_wall":"2023-01-01T00:00:00Z","t_mono_ns":` + seq + `,"kind":"` + kind + `"` + more + "}\n"
	}
	p := filepath.Join(t.TempDir(), "e.jsonl")
	lines := rec("0", "NODE_START", "") + rec("1", "ACCOUNT_CREATED", `,"src":"app","number":"3"`) + rec("2", "NEW_THING", "") + rec("3", "NEW_THING", `,"src":"node"`) + rec("4", "STATE", "")
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Errors) != 0 || len(s.UnknownKinds) != 1 || s.UnknownKinds["NEW_THING"] != 2 {
		t.Errorf("errors %v, unknown kinds %v; want NEW_THING twice", s.Errors, s.UnknownKinds)
	}
	if len(s.Runs) != 1 || len(s.Runs[0].Events) != 5 || s.Runs[0].Events[1].Kind != "ACCOUNT_CREATED" {
		t.Errorf("runs %+v", s.Runs)
	}
}

// TestFieldValues: Str and Int return what encoding/json decodes, and read
// a plain value without its decoder.
func TestFieldValues(t *testing.T) {
	for _, raw := range []string{`"a"`, `""`, `"0x1f"`, `"PRE-PREPARE sent"`, `"a\"b"`, `"a\\"`, `"\u0041"`, `"\n"`, "\"a\nb\"", `"é"`, "\"\xff\"", "\"\x7f\"",
		`5`, `0`, `-1`, `-0`, `1.5`, `1e3`, `9223372036854775807`, `9223372036854775808`, `-9223372036854775808`, `-9223372036854775809`,
		`"5"`, `"-5"`, `"x5"`, `null`, `true`, `{"a":1}`, `["a"]`, `[5]`, ``} {
		e := &Event{F: map[string]json.RawMessage{"k": json.RawMessage(raw)}}
		var s string
		_ = json.Unmarshal([]byte(raw), &s)
		if got := e.Str("k"); got != s {
			t.Errorf("Str of %s: %q, want %q", raw, got, s)
		}
		var n json.Number
		var v int64
		ok := json.Unmarshal([]byte(raw), &n) == nil
		if ok {
			x, err := n.Int64()
			v, ok = x, err == nil
		}
		if got, gotOK := e.Int("k"); gotOK != ok || got != v {
			t.Errorf("Int of %s: %d %v, want %d %v", raw, got, gotOK, v, ok)
		}
	}
	e := &Event{F: map[string]json.RawMessage{"s": json.RawMessage(`"broadcast"`), "n": json.RawMessage(`17`)}}
	if n := testing.AllocsPerRun(100, func() { e.Str("s"); e.Int("n") }); n > 1 {
		t.Errorf("%v allocations for a plain string and a plain number, want one for the string", n)
	}
	if v, ok := e.Int("none"); v != 0 || ok || e.Str("none") != "" {
		t.Error("a missing field has a value")
	}
}

// TestDropped: a dropped record that matches a seq gap marks the gap lost
// without an error, one after the last record marks the records lost at
// the end, and a gap without a dropped record, a dropped record that fits
// no gap, one of a run without events and an unknown record type are
// errors.
func TestDropped(t *testing.T) {
	dir := t.TempDir()
	rec := func(run string, seq int) string {
		return `{"v":1,"node":"0xaa","run":"` + run + `","seq":` + itoa(seq) + `,"t_wall":"2023-01-01T00:00:00Z","t_mono_ns":` + itoa(seq) + `,"kind":"STATE"}` + "\n"
	}
	drop := func(run string, from, n int) string {
		return `{"v":1,"type":"dropped","node":"0xaa","run":"` + run + `","count":` + itoa(n) + `,"from_seq":` + itoa(from) + "}\n"
	}
	lines := rec("r1", 0) + rec("r1", 1) + drop("r1", 2, 3) + rec("r1", 5) + rec("r1", 6) + drop("r1", 7, 2) + // explained gap, lost tail
		rec("r2", 0) + rec("r2", 4) + // unexplained gap
		rec("r3", 0) + rec("r3", 1) + rec("r3", 2) + drop("r3", 1, 1) + // fits no gap
		drop("r9", 0, 1) + // no run
		`{"v":1,"type":"other","node":"0xaa","run":"r1"}` + "\n"
	p := filepath.Join(dir, "e.jsonl")
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	lost := map[string][]Span{}
	for _, r := range s.Runs {
		lost[r.ID] = r.Lost
	}
	if l := lost["r1"]; len(l) != 2 || l[0] != (Span{2, 4}) || l[1] != (Span{7, 8}) {
		t.Errorf("r1 lost %v", l)
	}
	if l := lost["r2"]; len(l) != 1 || l[0] != (Span{1, 3}) {
		t.Errorf("r2 lost %v", l)
	}
	if l := lost["r3"]; len(l) != 1 || l[0] != (Span{1, 1}) {
		t.Errorf("r3 lost %v", l)
	}
	if len(s.Errors) != 4 {
		t.Fatalf("errors %q", s.Errors)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// TestBehaviours reads the names of NODE_START "improvements", once each
// across runs and sources, and marks a declaration without a name.
func TestBehaviours(t *testing.T) {
	dir := t.TempDir()
	start := func(run, imps string) string {
		return `{"v":1,"node":"0xaa","run":"` + run + `","seq":0,"t_wall":"2023-01-01T00:00:00Z","t_mono_ns":0,"kind":"NODE_START","impl":"wbft","improvements":` + imps + "}\n"
	}
	load := func(lines string) *NodeInfo {
		t.Helper()
		p := filepath.Join(dir, "e.jsonl")
		if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Load([]string{p})
		if err != nil {
			t.Fatal(err)
		}
		return s.Nodes["0xaa"]
	}
	n := load(start("r1", `[{"name":"a","source":"profile"},{"name":"b","source":"app"}]`) +
		start("r2", `[{"name":"b","source":"app"},{"name":"c","source":"node"}]`))
	if !n.Optional || n.Unnamed || strings.Join(n.Behaviours, ",") != "a,b,c" {
		t.Errorf("named: %+v", n)
	}
	// An option that acts in the node and in its application is listed with
	// both sources; an application without its part leaves one entry.
	for _, list := range []string{
		`[{"name":"b","source":"node"},{"name":"b","source":"app"}]`,
		`[{"name":"b","source":"node"}]`,
		`[{"name":"b","source":"app"}]`,
	} {
		if n := load(start("r1", list)); !n.Optional || n.Unnamed || strings.Join(n.Behaviours, ",") != "b" {
			t.Errorf("%s: %+v", list, n)
		}
	}
	if n := load(start("r1", `[{"id":"X","source":"node"}]`)); !n.Optional || !n.Unnamed {
		t.Errorf("without a name: %+v", n)
	}
	if n := load(start("r1", `[]`)); n.Optional || n.Unnamed || len(n.Behaviours) != 0 {
		t.Errorf("empty list: %+v", n)
	}
}

// TestChainRules reads the chain rules of NODE_START: every rule of
// "rule_activations" with its activation, and an "improvements" entry of
// source chain, which is not a behaviour and counts from height 0 when the
// record gives no activation. Across runs the lowest activation is kept;
// a run keeps its own.
func TestChainRules(t *testing.T) {
	dir := t.TempDir()
	start := func(run, fields string) string {
		return `{"v":1,"node":"0xaa","run":"` + run + `","seq":0,"t_wall":"2023-01-01T00:00:00Z","t_mono_ns":0,"kind":"NODE_START","impl":"wbft",` + fields + "}\n"
	}
	load := func(lines string) *Set {
		t.Helper()
		p := filepath.Join(dir, "e.jsonl")
		if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Load([]string{p})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	rules := func(n *NodeInfo) string {
		var out []string
		for name, at := range n.Rules {
			out = append(out, name+"="+at)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	n := load(start("r1", `"improvements":[{"name":"one_round0_proposal","source":"profile"},{"name":"rejectNumberJump","source":"chain"}],`+
		`"rule_activations":{"rejectNumberJump":"0","blsRandao":"30"}`)).Nodes["0xaa"]
	if !n.Optional || strings.Join(n.Behaviours, ",") != "one_round0_proposal" || rules(n) != "blsRandao=30,rejectNumberJump=0" {
		t.Errorf("one record: behaviours %v, rules %s", n.Behaviours, rules(n))
	}
	n = load(start("r1", `"improvements":[],"rule_activations":{"blsRandao":12,"rejectNumberJump":"x"}`)).Nodes["0xaa"]
	if rules(n) != "blsRandao=0,rejectNumberJump=0" {
		t.Errorf("activations that are not decimal strings: rules %s", rules(n))
	}
	n = load(start("r1", `"improvements":[{"name":"minimalSealerBitmap","source":"chain"}]`)).Nodes["0xaa"]
	if !n.Optional || len(n.Behaviours) != 0 || rules(n) != "minimalSealerBitmap=0" {
		t.Errorf("chain improvement without activations: behaviours %v, rules %s", n.Behaviours, rules(n))
	}
	s := load(start("r1", `"improvements":[],"rule_activations":{"roundChangeDomain":"12"}`) +
		start("r2", `"improvements":[],"rule_activations":{"roundChangeDomain":"7"}`))
	if n := s.Nodes["0xaa"]; !n.Optional || len(n.Behaviours) != 0 || rules(n) != "roundChangeDomain=7" {
		t.Errorf("two runs: optional %v, rules %s", n.Optional, rules(n))
	}
	if n, ok := s.RunNode("0xaa", "r1"); !ok || !n.Optional || rules(n) != "roundChangeDomain=12" {
		t.Errorf("run r1: %v optional %v, rules %s", ok, n.Optional, rules(n))
	}
}

func TestBuildLifecycleVocabularyPreservesSourceAndEngineGeneration(t *testing.T) {
	lines := `{"v":1,"node":"0xaa","run":"r","seq":0,"t_wall":"2026-01-01T00:00:00Z","t_mono_ns":0,"kind":"BUILD_HANDOVER","view":{"seq":"18446744073709551616","round":"0"},"number":"18446744073709551616","build_id":"build-1","wait_ns":"1000000000","parent":"0x01","engine_run":2,"step":7}
{"v":1,"node":"0xaa","run":"r","seq":1,"t_wall":"2026-01-01T00:00:01Z","t_mono_ns":1000000000,"kind":"BUILD_STARTED","view":{"seq":"18446744073709551616","round":"0"},"number":"18446744073709551616","build_id":"build-1"}
{"v":1,"node":"0xaa","run":"r","seq":2,"t_wall":"2026-01-01T00:00:01Z","t_mono_ns":1000000001,"kind":"BUILD_FINISHED","view":{"seq":"18446744073709551616","round":"0"},"number":"18446744073709551616","build_id":"build-1","status":"submitted","hash":"0x02"}
`
	path := filepath.Join(t.TempDir(), "build.jsonl")
	if err := os.WriteFile(path, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	set, err := Load([]string{path})
	if err != nil || len(set.Errors) != 0 || len(set.UnknownKinds) != 0 || len(set.Runs) != 1 {
		t.Fatal(set, err)
	}
	records := set.Runs[0].Events
	if len(records) != 3 || records[0].Str("number") != "18446744073709551616" || records[2].Str("build_id") != "build-1" || records[2].Line != 3 {
		t.Fatal("build evidence/source changed", records)
	}
	if generation, ok := records[0].Int("engine_run"); !ok || generation != 2 {
		t.Fatal("legacy engine-generation accessor lost", generation, ok)
	}
	for _, bad := range []string{"null", "true", "-1", "1.5"} {
		raw := strings.ReplaceAll(lines, `"engine_run":2`, `"engine_run":`+bad)
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		set, err = Load([]string{path})
		if err != nil || len(set.Errors) == 0 {
			t.Fatal("malformed generation accepted", bad, set, err)
		}
	}
}
