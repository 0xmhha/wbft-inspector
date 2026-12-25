package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/conformance/sim"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/crypto/keccak"
	"github.com/0xmhha/wbft/types"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// repoRoot is the root of the inspector repository.
var repoRoot = filepath.Join("..", "..")

// build compiles a command of the inspector module into dir.
func build(t *testing.T, dir, pkg, name string) string {
	t.Helper()
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = repoRoot
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
	return out
}

func seeds(t *testing.T) int {
	if s := os.Getenv("WBFT_E2E_SEEDS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			t.Fatalf("WBFT_E2E_SEEDS=%q", s)
		}
		return n
	}
	if testing.Short() {
		return 1
	}
	return 3
}

// testKeys are the simulator's test keys (never keys of a real network).
func testKeys() []sim.Validator {
	keys := make([]sim.Validator, 8)
	for i := range keys {
		keys[i] = sim.Validator{ECDSA: keccak.Sum256Bytes([]byte("wbft-sim-key-" + strconv.Itoa(i)))}
	}
	return keys
}

// chainConfig writes the consensus part of the chain configuration of a
// scenario, with the simulator's defaults for parameters left at zero and
// the simulator's chain id (the randao reveal of a header signs it).
func chainConfig(t *testing.T, dir string, p sim.Params) string {
	t.Helper()
	w := map[string]any{"requestTimeoutSeconds": p.RequestTimeoutSeconds, "blockPeriodSeconds": p.BlockPeriodSeconds,
		"epochLength": p.EpochLength, "proposerPolicy": 0}
	if p.RequestTimeoutSeconds == 0 {
		w["requestTimeoutSeconds"] = 2
	}
	if p.BlockPeriodSeconds == 0 {
		w["blockPeriodSeconds"] = 1
	}
	if p.EpochLength == 0 {
		w["epochLength"] = uint64(1) << 40
	}
	if p.MaxRequestTimeoutSeconds != nil {
		w["maxRequestTimeoutSeconds"] = *p.MaxRequestTimeoutSeconds
	}
	b, err := json.Marshal(map[string]any{"config": map[string]any{"chainId": sim.ChainID, "anzeon": map[string]any{"wbft": w}}})
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "chain-config.json")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// exportFrames exports the message journal of every honest node in
// journals (a sim.Output.JournalDir) as an R-01 frame dump with the
// wbft-journal command journalBin, one directory per node under dir, and
// returns the directories of the dumps that hold a writer run. An
// adversary of the scenario rewrites what its node sends, so its dump is
// not an honest node's record and is left out. The simulator can leave a
// node's journal without records (a stopped proposer, a node's earlier
// incarnation); such a node has no frame dump.
func exportFrames(t *testing.T, journalBin, journals, dir string, sc sim.Scenario) (dumps []string, empty int) {
	t.Helper()
	nodes, _, err := sim.ReadJournalDir(journals)
	if err != nil || len(nodes) == 0 {
		t.Fatalf("journals in %s: %d nodes, %v", journals, len(nodes), err)
	}
	adversary := map[string]bool{}
	for _, a := range sc.Adversaries {
		adversary[fmt.Sprintf("%x", a.Node[:])] = true
	}
	for _, n := range nodes {
		if adversary[filepath.Base(n)] {
			continue
		}
		o := filepath.Join(dir, filepath.Base(n))
		cmd := exec.Command(journalBin, "export", "--format", "r01", "--dir", n, "--out", o)
		var msg bytes.Buffer
		cmd.Stderr = &msg
		b, err := cmd.Output()
		var res struct {
			Runs []json.RawMessage `json:"runs"`
		}
		if err != nil || json.Unmarshal(b, &res) != nil {
			t.Fatalf("%s: export the journal of %s: %v\n%s%s", sc.Name, filepath.Base(n), err, msg.Bytes(), b)
		}
		if len(res.Runs) == 0 {
			empty++
			continue
		}
		dumps = append(dumps, o)
	}
	return dumps, empty
}

// rejectionsOf returns the --rejections argument of the node with the frame
// dump dump: its rejection store in stores (a sim.Output.RejectionsDir).
func rejectionsOf(stores, dump string) string {
	node := filepath.Base(dump)
	return "0x" + node + "=" + filepath.Join(stores, node)
}

// writeBlocks writes the blocks of a chain from genesis as the block RLP
// files that --blocks reads and returns their directory.
func writeBlocks(t *testing.T, dir string, chain []*types.Block) string {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for n, b := range chain {
		raw, err := codec.EncodeBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%012d.rlp", n)), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// buildJournal compiles the wbft-journal command of the pinned wbft.
func buildJournal(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "wbft-journal")
	cmd := exec.Command("go", "build", "-o", bin, "github.com/0xmhha/wbft/cmd/wbft-journal")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build wbft-journal: %v\n%s", err, b)
	}
	return bin
}

type result struct {
	Requirement string `json:"requirement"`
	Verdict     string `json:"verdict"`
	Checker     string `json:"checker"`
	Reason      *struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"reason"`
	Violations []struct {
		Message string `json:"message"`
	} `json:"violations"`
}

type reportDoc struct {
	Run struct {
		Inspector struct {
			Build string `json:"build"`
		} `json:"inspector"`
	} `json:"run"`
	Summary struct {
		ExitCode int `json:"exit_code"`
	} `json:"summary"`
	Results []result `json:"results"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	s, err := c.Compile(filepath.Join(repoRoot, "schema", "report-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readReport(t *testing.T, s *jsonschema.Schema, path string) reportDoc {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("%s does not follow schema/report-v1.json: %v", path, err)
	}
	var r reportDoc
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// scenarios returns the simulator's scenario bundle and one scenario of its
// own: a stopped proposer on a chain whose round timeout is capped below the
// base timeout, where every round >= 1 lasts the cap (A-06 WBFT-TIMER-006,
// WBFT-TIMER-007).
func scenarios(keys []sim.Validator) []sim.Template {
	ts := sim.Bundle()
	capped := sim.Template{Name: "capped_timeout", Needs: 4, Make: func(seed int64, k []sim.Validator) sim.Scenario {
		one := uint64(1)
		v1, _ := sim.NewValidator(k[1].ECDSA)
		return sim.Scenario{Name: "capped_timeout", Seed: seed, Validators: append([]sim.Validator(nil), k[:4]...),
			Params: sim.Params{RequestTimeoutSeconds: 2, MaxRequestTimeoutSeconds: &one},
			Schedule: []sim.NodeEvent{{At: 1500 * time.Millisecond, Node: v1.Address(), Action: sim.ActionStop},
				{At: 9 * time.Second, Node: v1.Address(), Action: sim.ActionRestart}},
			Until: sim.Stop{Height: 8, Duration: 3 * time.Minute}}
	}}
	return append(ts, capped)
}

// TestSimulatorEvents runs every scenario of the simulator, writes the event
// streams and the message journals of all nodes, checks the streams with
// the inspector together with the R-01 frame dumps of the journals, the
// rejection records of the nodes and the blocks of the run's chain, and
// requires that no requirement fails and
// that every report follows the schema. It prints which requirements of
// A-05 and A-06 were decided.
func TestSimulatorEvents(t *testing.T) {
	bls.SetParallelism(1)
	tools := t.TempDir()
	bin := build(t, tools, "./cmd/wbft-inspector", "wbft-inspector")
	journalBin := buildJournal(t, tools)
	sch := schema(t)
	keys := testKeys()
	n := seeds(t)
	decided := map[string]map[string]int{} // requirement -> verdict -> reports
	checkers := map[string]string{}
	runs, frameRuns, emptyJournals := 0, 0, 0
	for _, tmpl := range scenarios(keys) {
		for seed := int64(1); seed <= int64(n); seed++ {
			name := fmt.Sprintf("%s-%d", tmpl.Name, seed)
			sc := tmpl.Make(seed, keys)
			dir := t.TempDir()
			evDir, jDir, rDir := filepath.Join(dir, "events"), filepath.Join(dir, "journals"), filepath.Join(dir, "rejections")
			res, err := sim.Run(context.Background(), sc, sim.Output{EventsDir: evDir, JournalDir: jDir, RejectionsDir: rDir})
			if err != nil {
				t.Fatalf("%s: simulation: %v", name, err)
			}
			if len(res.Violations) > 0 {
				t.Fatalf("%s: the simulator reports violations: %v", name, res.Violations)
			}
			if len(res.Chain) < 2 {
				t.Fatalf("%s: chain of %d blocks", name, len(res.Chain))
			}
			out := filepath.Join(dir, "report.json")
			args := []string{"check", "--events", evDir, "--chain-config", chainConfig(t, dir, sc.Params),
				"--blocks", writeBlocks(t, filepath.Join(dir, "blocks"), res.Chain), "--from", "1", "--to", strconv.Itoa(len(res.Chain) - 1),
				"--header-node", "simulator-chain", "--out", out}
			dumps, empty := exportFrames(t, journalBin, jDir, filepath.Join(dir, "frames"), sc)
			if len(dumps) == 0 {
				t.Fatalf("%s: no node journal holds records", name)
			}
			for _, f := range dumps {
				args = append(args, "--frames", f, "--rejections", rejectionsOf(rDir, f))
			}
			frameRuns += len(dumps)
			emptyJournals += empty
			cmd := exec.Command(bin, args...)
			msg, err := cmd.CombinedOutput()
			rep := readReport(t, sch, out)
			if err != nil || rep.Summary.ExitCode != 0 {
				for _, r := range rep.Results {
					if r.Verdict == "FAIL" {
						t.Errorf("%s: %s FAIL: %s", name, r.Requirement, r.Violations[0].Message)
					}
				}
				t.Fatalf("%s: inspector exit %v (%s), errors %v", name, err, msg, rep.Errors)
			}
			if rep.Run.Inspector.Build != "public" {
				t.Fatalf("%s: build %q", name, rep.Run.Inspector.Build)
			}
			for _, e := range rep.Errors {
				t.Errorf("%s: report error: %s", name, e.Message)
			}
			for _, r := range rep.Results {
				if decided[r.Requirement] == nil {
					decided[r.Requirement] = map[string]int{}
				}
				decided[r.Requirement][r.Verdict]++
				checkers[r.Requirement] = r.Checker
			}
			runs++
		}
	}
	// Coverage table: PASS in at least one scenario, only undecided, or no
	// checker yet.
	var ids []string
	for id := range decided {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var passed, undecided, notRun []string
	for _, id := range ids {
		v := decided[id]
		switch {
		case v["FAIL"] > 0:
			t.Errorf("%s failed in %d reports", id, v["FAIL"])
		case v["PASS"] > 0:
			passed = append(passed, id)
		case v["NOT_RUN"] > 0:
			notRun = append(notRun, id)
		default:
			undecided = append(undecided, id)
		}
		t.Logf("%-16s %-32s %v", id, checkers[id], v)
	}
	t.Logf("%d reports: %d requirements PASS in at least one scenario, %d only undecided (%s), %d without a checker",
		runs, len(passed), len(undecided), strings.Join(undecided, " "), len(notRun))
	t.Logf("%d frame dumps; %d node journals without records", frameRuns, emptyJournals)
	// Requirements every run of the bundle exercises; a checker that stops
	// deciding them is a regression of the inspector, of the event stream,
	// of the frame dump or of the blocks. The frame checkers (WBFT-SM-053,
	// -035, -037, -054, -059, -062, -083, -084, -085, -087, WBFT-NET-011, -043) and the header checkers (WBFT-ENC-021,
	// WBFT-HDR-011, WBFT-SM-003, -026, -047, -067, -086) need the dumps and
	// the blocks. WBFT-APP-051 needs the dumps and the rejection records.
	// WBFT-SM-078 and -081 are observations of allowed behaviours
	// that the bundle shows.
	for _, id := range []string{"WBFT-APP-051", "WBFT-ENC-021", "WBFT-HDR-011", "WBFT-NET-011", "WBFT-NET-043", "WBFT-SM-003", "WBFT-SM-011", "WBFT-SM-013", "WBFT-SM-014", "WBFT-SM-020", "WBFT-SM-026", "WBFT-SM-030", "WBFT-SM-035", "WBFT-SM-037", "WBFT-SM-039",
		"WBFT-SM-043", "WBFT-SM-046", "WBFT-SM-047", "WBFT-SM-048", "WBFT-SM-050", "WBFT-SM-053", "WBFT-SM-054", "WBFT-SM-057", "WBFT-SM-059", "WBFT-SM-062", "WBFT-SM-067", "WBFT-SM-077", "WBFT-SM-078", "WBFT-SM-081", "WBFT-SM-083", "WBFT-SM-084", "WBFT-SM-085",
		"WBFT-SM-086", "WBFT-SM-087", "WBFT-SM-089", "WBFT-TIMER-002",
		"WBFT-TIMER-003", "WBFT-TIMER-005", "WBFT-TIMER-006", "WBFT-TIMER-007", "WBFT-TIMER-010", "WBFT-TIMER-012",
		"WBFT-TIMER-013", "WBFT-TIMER-015", "WBFT-TIMER-016", "WBFT-TIMER-018", "WBFT-TIMER-020", "WBFT-TIMER-021",
		"WBFT-TIMER-022", "WBFT-TIMER-023", "WBFT-TIMER-030", "WBFT-TIMER-031", "WBFT-TIMER-041"} {
		if decided[id]["PASS"] == 0 {
			t.Errorf("%s was not decided PASS in any scenario: %v", id, decided[id])
		}
	}
}

// TestVectorsAgainstWbftAdapter runs every public vector against the vector
// adapter of the pinned wbft version (WBFT_SPEC_DIR names a wbft-spec
// checkout) and requires that no case fails and that every file is read.
func TestVectorsAgainstWbftAdapter(t *testing.T) {
	spec := os.Getenv("WBFT_SPEC_DIR")
	if spec == "" {
		t.Skip("WBFT_SPEC_DIR is not set")
	}
	dir := t.TempDir()
	bin := build(t, dir, "./cmd/wbft-inspector", "wbft-inspector")
	adapter := filepath.Join(dir, "wbft-vector-adapter")
	cmd := exec.Command("go", "build", "-o", adapter, "github.com/0xmhha/wbft/cmd/wbft-vector-adapter")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build the wbft adapter: %v\n%s", err, b)
	}
	self := build(t, dir, "./adapters/self", "self-adapter")
	out := filepath.Join(dir, "vectors.json")
	// The inspector's own model answers what the wbft adapter does not.
	run := exec.Command(bin, "vectors", "--impl", adapter, "--impl", self, "--vectors", filepath.Join(spec, "spec", "vectors"), "--out", out)
	msg, err := run.CombinedOutput()
	t.Logf("%s", msg)
	rep := readReport(t, schema(t), out)
	if err != nil || rep.Summary.ExitCode != 0 {
		t.Fatalf("vectors: exit %v, report exit %d", err, rep.Summary.ExitCode)
	}
}
