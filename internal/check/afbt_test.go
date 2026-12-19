package check_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/catalog"
	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// skewDir is the honest simulator run of testdata/simulator/clock_skew:
// the event stream of one node, which defers the proposals of blocks 1 and
// 5 from the node whose clock is ahead, and the chain configuration.
var skewDir = filepath.Join("..", "..", "testdata", "simulator", "clock_skew")

// skewRecs returns the records of the fixture's event stream.
func skewRecs(t *testing.T) []rec {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(skewDir, "events-sim-1-24667eec-1.jsonl"))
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

// decideSkew runs every checker on the records (with consecutive seq
// numbers) and the fixture's chain configuration with the transitions
// given (JSON objects of the genesis "transitions" list), and aggregates
// the instances.
func decideSkew(t *testing.T, recs []rec, transitions ...string) map[string]verdict.Result {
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
	cb, err := os.ReadFile(filepath.Join(skewDir, "chain-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var genesis struct {
		Config map[string]json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(cb, &genesis); err != nil {
		t.Fatal(err)
	}
	ts := "["
	for i, x := range transitions {
		if i > 0 {
			ts += ","
		}
		ts += x
	}
	genesis.Config["transitions"] = json.RawMessage(ts + "]")
	if cb, err = json.Marshal(genesis); err != nil {
		t.Fatal(err)
	}
	cfg, err := params.ParseGenesis(cb)
	if err != nil {
		t.Fatal(err)
	}
	in := &check.Inputs{Events: set, Config: cfg, Clock: check.Clock{Model: "shared-host", SchedMs: 100, Margin: 100},
		Given: map[check.Kind]bool{check.Events: true, check.ChainConfig: true}}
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

// skewDeferral5 is the seq of the fixture's deferral of block 5 (time
// 1700000005, deferred at 22:13:24.059 in step 57).
const skewDeferral5 = "262"

// TestAllowedFutureBlockTimeBaseOnly decides WBFT-TIMER-004 on the honest
// clock_skew run. The nodes ran with the base allowance 0 and no
// transition; a transition that carries only allowedFutureBlockTime
// changes nothing a conforming node does, so the same stream answers for a
// chain whose configuration has one. The node deferred the proposals of
// blocks 1 and 5, 958 and 941 ms ahead of its clock: the base allowance 0
// defers them, an allowance of 3 s would accept them.
func TestAllowedFutureBlockTimeBaseOnly(t *testing.T) {
	const req = "WBFT-TIMER-004"
	const afbt3 = `{"block":1,"allowedFutureBlockTime":3}`
	t.Run("the deferrals follow the base allowance", func(t *testing.T) {
		res := decideSkew(t, skewRecs(t), afbt3)
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 2 || res[req].Instances != 2 {
			t.Errorf("%d passed of %d, want the fixture's 2 deferrals", res[req].Pass, res[req].Instances)
		}
		noFail(t, res)
	})
	t.Run("no transition carries an allowance", func(t *testing.T) {
		res := decideSkew(t, skewRecs(t))
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none", res[req].Instances)
		}
		noFail(t, res)
	})
	t.Run("a zero allowance in a transition leaves the base one", func(t *testing.T) {
		res := decideSkew(t, skewRecs(t), `{"block":1,"requestTimeoutSeconds":2,"allowedFutureBlockTime":0}`)
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none", res[req].Instances)
		}
	})
	t.Run("a transition above the deferred heights", func(t *testing.T) {
		res := decideSkew(t, skewRecs(t), `{"block":6,"allowedFutureBlockTime":3}`)
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none", res[req].Instances)
		}
	})
	t.Run("an acceptance of block 5 at the deferral", func(t *testing.T) {
		r := skewRecs(t)
		i := index(t, r, skewDeferral5)
		r[i]["kind"], r[i]["block_time"], r[i]["proposer"] = "PREPREPARE_ACCEPT", json.Number("1700000005"), "0xbfb4a625a69630e1fe2c1ae4824e2d4825eb7d35"
		delete(r[i], "wait_ns")
		res := decideSkew(t, r, afbt3)
		wantVerdict(t, res, verdict.Fail, req)
		if res[req].Fail != 1 || res[req].Pass != 1 {
			t.Errorf("%d failed, %d passed; want block 5 failed and block 1 passed", res[req].Fail, res[req].Pass)
		}
		// The same copy on a node that declares the inherited allowance.
		r[0]["improvements"] = []any{map[string]any{"name": "use_future_time_allowance", "source": "node"}}
		res = decideSkew(t, r, afbt3)
		if res[req].Fail != 0 || res[req].Reasons[verdict.NotInBuild] != 1 {
			t.Errorf("with use_future_time_allowance: %d failed, reasons %v; want one NOT_IN_BUILD", res[req].Fail, res[req].Reasons)
		}
	})
	t.Run("a deferral within the scheduling bound of the base limit", func(t *testing.T) {
		r := set(t, skewRecs(t), skewDeferral5, "t_wall", "2023-11-14T22:13:24.900Z")
		res := decideSkew(t, r, afbt3)
		if res[req].Pass != 1 || res[req].Reasons[verdict.ClockUncertainty] != 1 {
			t.Errorf("%d passed, reasons %v; want block 1 passed and block 5 CLOCK_UNCERTAINTY", res[req].Pass, res[req].Reasons)
		}
	})
	t.Run("a deferral of a proposal no node accepted", func(t *testing.T) {
		r := set(t, skewRecs(t), skewDeferral5, "digest", "0xa119c3fcbfa91eb814af940441bcc6d1ed5a303f49cddba7b006aafc8e5002aa")
		res := decideSkew(t, r, afbt3)
		if res[req].Pass != 1 || res[req].Reasons[verdict.MissingData] != 1 {
			t.Errorf("%d passed, reasons %v; want block 1 passed and block 5 MISSING_DATA", res[req].Pass, res[req].Reasons)
		}
	})
}
