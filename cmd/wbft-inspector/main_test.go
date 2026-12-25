package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/report"
)

func testdata(p string) string { return filepath.Join("..", "..", "testdata", p) }

func runCLI(t *testing.T, args ...string) (int, *report.Report, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := run(append(args, "--out", out), &stdout, &stderr)
	b, err := os.ReadFile(out)
	if err != nil {
		return code, nil, stderr.String()
	}
	var r report.Report
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("report is not JSON: %v", err)
	}
	return code, &r, stderr.String()
}

func TestCheckReport(t *testing.T) {
	code, r, stderr := runCLI(t, "check", "--events", testdata("events"), "--chain-config", testdata("chain-config.json"),
		"--checks", "P0,P1,P2,V,WBFT-SM-999")
	if code != report.ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if r.Schema != report.SchemaID || r.Run.Inspector.Build != "public" || r.Run.Inspector.CatalogSHA256 == "" {
		t.Fatalf("run header: %+v", r.Run.Inspector)
	}
	if len(r.Run.Inputs) != 3 || len(r.Run.Nodes) != 1 {
		t.Fatalf("inputs %d, nodes %d", len(r.Run.Inputs), len(r.Run.Nodes))
	}
	byID := map[string]report.Result{}
	for _, x := range r.Results {
		byID[x.Requirement] = x
	}
	if x := byID["WBFT-SM-999"]; x.Verdict != "CANNOT_DECIDE" || x.Reason == nil || x.Reason.Code != "NOT_IN_BUILD" {
		t.Errorf("unknown ID: %+v", x)
	}
	if x := byID["WBFT-TIMER-005"]; x.Verdict != "PASS" || x.Coverage.Instances == 0 {
		t.Errorf("WBFT-TIMER-005: %+v", x)
	}
	// Every catalog row has a checker in this build. A known requirement
	// without a catalog row is NOT_RUN (TestKnownRequirementWithoutCheckerIsNotUnknown).
	for _, x := range r.Results {
		if x.Verdict == "NOT_RUN" {
			t.Errorf("a catalog row without a checker: %+v", x)
		}
	}
	if x := byID["WBFT-SM-003"]; x.Verdict != "CANNOT_DECIDE" || x.Reason == nil || x.Reason.Code != "MISSING_DATA" {
		t.Errorf("a checker without its header input: %+v", x)
	}
	if r.Summary.Requirements.Fail != 0 || r.Summary.ExitCode != 0 {
		t.Errorf("summary %+v", r.Summary)
	}
}

func TestCheckIsDeterministic(t *testing.T) {
	args := []string{"check", "--events", testdata("events"), "--chain-config", testdata("chain-config.json")}
	_, a, _ := runCLI(t, args...)
	_, b, _ := runCLI(t, args...)
	for _, r := range []*report.Report{a, b} {
		r.Run.StartedAt, r.Run.FinishedAt, r.Run.Command = "", "", nil
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) {
		t.Fatal("two runs on the same input differ beyond the run times")
	}
}

func TestCheckWithoutConfigLeavesDurationsUndecided(t *testing.T) {
	code, r, _ := runCLI(t, "check", "--events", testdata("events"), "--checks", "timer.round_timeout")
	if code != report.ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, x := range r.Results {
		if x.Verdict != "CANNOT_DECIDE" || x.Reason.Code != "MISSING_DATA" {
			t.Errorf("%s: %s %+v", x.Requirement, x.Verdict, x.Reason)
		}
	}
}

func TestRequireDecided(t *testing.T) {
	f := filepath.Join(t.TempDir(), "ids.txt")
	// WBFT-TIMER-017 is not exercised by the fixtures; WBFT-SM-011 is.
	if err := os.WriteFile(f, []byte("# scenario list\nWBFT-SM-011\nWBFT-TIMER-017\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, r, stderr := runCLI(t, "check", "--events", testdata("events"), "--chain-config", testdata("chain-config.json"), "--require-decided", f)
	if code != report.ExitCoverage || r.Summary.ExitCode != report.ExitCoverage {
		t.Fatalf("exit %d, want %d", code, report.ExitCoverage)
	}
	found := false
	for _, e := range r.Errors {
		if strings.Contains(e.Message, "WBFT-TIMER-017") {
			found = true
		}
	}
	if !found {
		t.Errorf("errors %v do not name WBFT-TIMER-017", r.Errors)
	}
	if !strings.Contains(stderr, "check: WBFT-TIMER-017: required to be decided, verdict CANNOT_DECIDE (NOT_EXERCISED)\n") {
		t.Errorf("output %q does not name WBFT-TIMER-017", stderr)
	}
}

func TestFailExitCode(t *testing.T) {
	// A stream whose round timer is armed with a wrong duration.
	b, err := os.ReadFile(testdata("events/round-changes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), `"duration_ms":8000`, `"duration_ms":7000`, 1)
	p := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	code, r, _ := runCLI(t, "check", "--events", p, "--chain-config", testdata("chain-config.json"))
	if code != report.ExitFail || r.Summary.FailBySeverity["medium"] == 0 {
		t.Fatalf("exit %d, summary %+v", code, r.Summary)
	}
	code, _, _ = runCLI(t, "check", "--events", p, "--chain-config", testdata("chain-config.json"), "--fail-on", "critical")
	if code != report.ExitOK {
		t.Fatalf("exit %d with --fail-on critical", code)
	}
}

// A failure on a node that declares a behaviour this build does not know is
// CANNOT_DECIDE, but it is not hidden: the report lists it as an
// observation naming the behaviour, and a failure of a --fail-on severity
// gives the coverage exit code instead of a clean exit.
func TestUnknownBehaviourFailureIsReported(t *testing.T) {
	b, err := os.ReadFile(testdata("events/round-changes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), `"duration_ms":8000`, `"duration_ms":7000`, 1)
	declared := strings.Replace(s, `"kind":"NODE_START",`, `"kind":"NODE_START","improvements":[{"name":"one_round0_proposal","source":"profile"},{"name":"future_option","source":"node"}],`, 1)
	if declared == s {
		t.Fatal("fixture has no NODE_START record")
	}
	p := filepath.Join(t.TempDir(), "declared.jsonl")
	if err := os.WriteFile(p, []byte(declared), 0o644); err != nil {
		t.Fatal(err)
	}
	code, r, stderr := runCLI(t, "check", "--events", p, "--chain-config", testdata("chain-config.json"))
	if r.Summary.Requirements.Fail != 0 {
		t.Fatalf("summary %+v: a failure on the node was decided", r.Summary.Requirements)
	}
	if code != report.ExitCoverage || r.Summary.ExitCode != report.ExitCoverage {
		t.Errorf("exit %d (summary %d), want %d", code, r.Summary.ExitCode, report.ExitCoverage)
	}
	var obs []report.Observation
	for _, o := range r.Observations {
		if o.Kind == "undecided_failure" {
			obs = append(obs, o)
		}
	}
	if len(obs) == 0 {
		t.Fatalf("no undecided_failure observation in %+v", r.Observations)
	}
	for _, o := range obs {
		if len(o.Imp) != 1 || o.Imp[0] != "future_option" || len(o.Requirements) != 1 || o.Node == "" || o.Count < 1 || len(o.Evidence) == 0 {
			t.Errorf("observation %+v", o)
		}
		var res *report.Result
		for i := range r.Results {
			if r.Results[i].Requirement == o.Requirements[0] {
				res = &r.Results[i]
			}
		}
		if res == nil || res.Verdict != "CANNOT_DECIDE" || res.Coverage.Reasons["NOT_IN_BUILD"] < o.Count {
			t.Errorf("%s: result %+v", o.Requirements[0], res)
		}
	}
	found := false
	for _, e := range r.Errors {
		if strings.Contains(e.Message, obs[0].Requirements[0]) && strings.Contains(e.Message, "future_option") {
			found = true
		}
	}
	if !found {
		t.Errorf("errors %v do not name %s and the behaviour", r.Errors, obs[0].Requirements[0])
	}
	if !strings.Contains(stderr, "future_option") {
		t.Errorf("standard error does not name the behaviour: %s", stderr)
	}
	// The severity of the failure is not one of --fail-on: the exit code is
	// that of an undecided result.
	code, r, _ = runCLI(t, "check", "--events", p, "--chain-config", testdata("chain-config.json"), "--fail-on", "critical")
	if code != report.ExitOK || len(r.Observations) == 0 {
		t.Errorf("--fail-on critical: exit %d, observations %d", code, len(r.Observations))
	}
	// A node that declares the unknown behaviour without failing anything
	// keeps a clean exit.
	clean := strings.Replace(string(b), `"kind":"NODE_START",`, `"kind":"NODE_START","improvements":[{"name":"future_option","source":"node"}],`, 1)
	q := filepath.Join(t.TempDir(), "clean.jsonl")
	if err := os.WriteFile(q, []byte(clean), 0o644); err != nil {
		t.Fatal(err)
	}
	code, r, _ = runCLI(t, "check", "--events", q, "--chain-config", testdata("chain-config.json"))
	if code != report.ExitOK || len(r.Observations) != 0 {
		t.Errorf("no failure: exit %d, observations %+v", code, r.Observations)
	}
}

func TestUsageAndMissingInput(t *testing.T) {
	var o, e bytes.Buffer
	if code := run([]string{"nope"}, &o, &e); code != report.ExitUsage {
		t.Errorf("unknown command: exit %d", code)
	}
	code, r, _ := runCLI(t, "check", "--events", filepath.Join(t.TempDir(), "missing.jsonl"))
	if code != report.ExitNoInput || len(r.Errors) == 0 {
		t.Errorf("missing input: exit %d", code)
	}
}

func TestCatalogList(t *testing.T) {
	var o, e bytes.Buffer
	if code := run([]string{"catalog", "list", "--chapter", "A-06"}, &o, &e); code != 0 {
		t.Fatalf("exit %d: %s", code, e.String())
	}
	if !strings.Contains(o.String(), "WBFT-TIMER-005") || !strings.Contains(o.String(), "implemented") {
		t.Fatalf("output: %s", o.String())
	}
}

// TestFramesVerify validates the wbft frame dump fixture, and refuses a
// directory without frame files and a missing --frames.
func TestFramesVerify(t *testing.T) {
	var o, e bytes.Buffer
	if code := run([]string{"frames", "verify", "--frames", testdata("frames/wbft-kvstore")}, &o, &e); code != report.ExitOK {
		t.Fatalf("exit %d: %s %s", code, o.String(), e.String())
	}
	var out struct {
		Problems []string       `json:"problems"`
		Records  map[string]int `json:"records"`
	}
	if err := json.Unmarshal(o.Bytes(), &out); err != nil || len(out.Problems) != 0 || out.Records["frame"] == 0 {
		t.Fatalf("output %s: %v", o.String(), err)
	}
	if code := run([]string{"frames", "verify", "--frames", t.TempDir()}, &o, &e); code != report.ExitNoInput {
		t.Fatalf("empty directory: exit %d", code)
	}
	if code := run([]string{"frames", "verify"}, &o, &e); code != report.ExitUsage {
		t.Fatalf("no --frames: exit %d", code)
	}
}

// TestCheckFrames decides the frame checkers from the wbft frame dump: the
// node sent only consensus codes, and the dump has no frame of the other
// decided rows.
func TestCheckFrames(t *testing.T) {
	code, r, stderr := runCLI(t, "check", "--frames", testdata("frames/wbft-kvstore"), "--checks", "net.*")
	if code != report.ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(r.Run.Inputs) != 1 || r.Run.Inputs[0].Kind != "frames" || r.Run.Inputs[0].Records == 0 || len(r.Errors) != 0 {
		t.Fatalf("inputs %+v errors %+v", r.Run.Inputs, r.Errors)
	}
	byID := map[string]report.Result{}
	for _, x := range r.Results {
		byID[x.Requirement] = x
	}
	if x := byID["WBFT-NET-011"]; x.Verdict != "PASS" || x.Coverage.Instances == 0 {
		t.Errorf("WBFT-NET-011: %+v", x)
	}
	for _, id := range []string{"WBFT-NET-013", "WBFT-NET-020", "WBFT-NET-021", "WBFT-NET-028"} {
		if x := byID[id]; x.Verdict != "CANNOT_DECIDE" || x.Reason == nil || x.Reason.Code != "NOT_EXERCISED" {
			t.Errorf("%s: %+v", id, x)
		}
	}
	// Without --frames the checker lacks its input.
	_, r, _ = runCLI(t, "check", "--events", testdata("events"), "--checks", "WBFT-NET-011")
	if x := r.Results[0]; x.Verdict != "CANNOT_DECIDE" || x.Reason == nil || x.Reason.Code != "MISSING_DATA" {
		t.Errorf("without frames: %+v", x)
	}
}

// TestCheckRejections reads a node's rejections with its frame dump: a
// rejection of a block the dump does not hold leaves WBFT-APP-051
// undecided, the input is listed as an RPC input, and a malformed record
// is reported. Without --rejections the checker lacks its input.
func TestCheckRejections(t *testing.T) {
	node := "0x448389b6f807d345035a9f428a22c5d033e5be5c"
	p := filepath.Join(t.TempDir(), "rejections.json")
	rec := `{"number":"2","hash":"0x6284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1e","step":"P3","errorClass":"ErrInvalidProposal","path":"preprepare","time":"2026-10-04T16:53:22.5Z"}`
	if err := os.WriteFile(p, []byte("["+rec+`,{"number":"x"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, r, stderr := runCLI(t, "check", "--frames", testdata("frames/wbft-kvstore"), "--rejections", node+"="+p, "--checks", "WBFT-APP-051")
	if code != report.ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(r.Run.Inputs) != 2 || r.Run.Inputs[1].Kind != "rpc" || r.Run.Inputs[1].Node != node || r.Run.Inputs[1].Records != 1 || len(r.Errors) != 1 {
		t.Fatalf("inputs %+v errors %+v", r.Run.Inputs, r.Errors)
	}
	if x := r.Results[0]; x.Verdict != "CANNOT_DECIDE" || x.Coverage.Instances != 1 || x.Coverage.CannotDecide != 1 {
		t.Errorf("WBFT-APP-051: %+v", x)
	}
	_, r, _ = runCLI(t, "check", "--frames", testdata("frames/wbft-kvstore"), "--checks", "WBFT-APP-051")
	if x := r.Results[0]; x.Verdict != "CANNOT_DECIDE" || x.Reason == nil || x.Reason.Code != "MISSING_DATA" {
		t.Errorf("without rejections: %+v", x)
	}
	if code, _, _ := runCLI(t, "check", "--frames", testdata("frames/wbft-kvstore"), "--rejections", p); code != report.ExitUsage {
		t.Errorf("--rejections without NODE=: exit %d", code)
	}
}

// TestCheckRetryWire decides WBFT-TIMER-024 from the dump of a stalled
// wbft network: every retransmission was left off the wire.
func TestCheckRetryWire(t *testing.T) {
	code, r, stderr := runCLI(t, "check", "--frames", testdata("frames/wbft-kvstore-stalled"), "--checks", "WBFT-TIMER-024")
	if code != report.ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(r.Results) != 1 || r.Results[0].Verdict != "PASS" || r.Results[0].Coverage.Instances == 0 || len(r.Errors) != 0 {
		t.Fatalf("results %+v errors %+v", r.Results, r.Errors)
	}
}

// TestCheckLogs checks a node through its log instead of its event stream:
// both files come from one run of a wbft node with every module at trace
// (internal/logs/testdata). A checker that judges log runs reaches the same
// verdict and instance count from either; a checker that measures
// monotonic time cannot decide the log run (NEEDS_NODE_FEATURE).
func TestCheckLogs(t *testing.T) {
	const node = "0xa79140f1543ba4be52a0bb330e8088c67a89e655"
	logsDir := filepath.Join("..", "..", "internal", "logs", "testdata")
	sel := "sm.*,timer.*"
	code, fromEvents, stderr := runCLI(t, "check", "--events", filepath.Join(logsDir, "node.events.jsonl"), "--checks", sel)
	if code != report.ExitOK {
		t.Fatalf("events: exit %d: %s", code, stderr)
	}
	code, fromLogs, stderr := runCLI(t, "check", "--logs", strings.ToUpper(node[:4])+node[4:]+"="+filepath.Join(logsDir, "node.log"),
		"--log-profile", filepath.Join(logsDir, "wbft-profile.json"), "--checks", sel)
	if code != report.ExitOK {
		t.Fatalf("logs: exit %d: %s", code, stderr)
	}
	if in := fromLogs.Run.Inputs; len(in) != 1 || in[0].Kind != "log" || in[0].Node != node || len(fromLogs.Errors) != 0 {
		t.Fatalf("log input %+v, errors %v", in, fromLogs.Errors)
	}
	evBy := map[string]report.Result{}
	for _, x := range fromEvents.Results {
		evBy[x.Requirement] = x
	}
	mono := map[string]bool{"sm.round_timer_on_entry": true, "sm.accept_preprepare_order": true, "sm.first_rc_cause": true,
		"timer.round_timeout": true, "timer.overflow_clamp": true, "timer.cancel_on_arm": true, "timer.single_deferred": true,
		"timer.monotonic": true}
	passes := 0
	for _, x := range fromLogs.Results {
		e := evBy[x.Requirement]
		switch {
		case x.Verdict == "NOT_RUN":
		case mono[x.Checker]:
			if x.Verdict != "CANNOT_DECIDE" || x.Reason == nil || x.Reason.Code != "NEEDS_NODE_FEATURE" {
				t.Errorf("%s (%s) from logs: %+v", x.Requirement, x.Checker, x)
			}
		default:
			if x.Verdict != e.Verdict || x.Coverage.Instances != e.Coverage.Instances {
				t.Errorf("%s (%s): %s with %d instances from logs, %s with %d from events", x.Requirement, x.Checker,
					x.Verdict, x.Coverage.Instances, e.Verdict, e.Coverage.Instances)
			}
			if x.Verdict == "PASS" {
				passes++
			}
		}
	}
	if passes == 0 {
		t.Fatal("no requirement passed from logs")
	}
	// Both together: the inputs and the instances add up.
	code, both, stderr := runCLI(t, "check", "--events", filepath.Join(logsDir, "node.events.jsonl"),
		"--logs", node+"="+filepath.Join(logsDir, "node.log"), "--log-profile", filepath.Join(logsDir, "wbft-profile.json"), "--checks", sel)
	if code != report.ExitOK || len(both.Run.Inputs) != 2 {
		t.Fatalf("both: exit %d, inputs %+v: %s", code, both.Run.Inputs, stderr)
	}
	logBy := map[string]report.Result{}
	for _, x := range fromLogs.Results {
		logBy[x.Requirement] = x
	}
	for _, x := range both.Results {
		if x.Verdict == "PASS" && x.Coverage.Instances != evBy[x.Requirement].Coverage.Instances+logBy[x.Requirement].Coverage.Instances {
			t.Errorf("%s: %d instances from both, %d + %d apart", x.Requirement, x.Coverage.Instances,
				evBy[x.Requirement].Coverage.Instances, logBy[x.Requirement].Coverage.Instances)
		}
	}
	// Without the profile, --logs is a usage error.
	if code, _, _ := runCLI(t, "check", "--logs", node+"="+filepath.Join(logsDir, "node.log")); code != report.ExitUsage {
		t.Fatalf("--logs without --log-profile: exit %d", code)
	}
}

// TestLimitGarbage: the command sets its own limit, and GOGC wins over it.
func TestLimitGarbage(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(100))
	for _, tt := range []struct {
		env  string
		want int
	}{{"", 50}, {"200", 100}} {
		t.Setenv("GOGC", tt.env)
		debug.SetGCPercent(100)
		limitGarbage()
		if got := debug.SetGCPercent(100); got != tt.want {
			t.Errorf("GOGC=%q: limit %d, want %d", tt.env, got, tt.want)
		}
	}
}
