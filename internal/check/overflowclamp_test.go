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
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// decideWbft runs every checker on the records (with consecutive seq
// numbers) with a chain configuration whose anzeon.wbft object is wbft, or
// without a chain configuration when wbft is empty, and aggregates the
// instances.
func decideWbft(t *testing.T, recs []rec, wbft string) map[string]verdict.Result {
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
	in := &check.Inputs{Events: set, Clock: check.Clock{Model: "shared-host", SchedMs: 100, Margin: 100},
		Given: map[check.Kind]bool{check.Events: true}}
	if wbft != "" {
		cfg, err := params.ParseGenesis([]byte(`{"config":{"chainId":1,"anzeon":{"wbft":` + wbft + `}}}`))
		if err != nil {
			t.Fatal(err)
		}
		in.Config = cfg
		in.Given[check.ChainConfig] = true
	}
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

// TestOverflowClamp decides WBFT-TIMER-008 on round-changes.jsonl, whose
// round timers of rounds 1 to 3 (seq 1, 15, 38, 56; the round-1 timer
// expires live at seq 12, 4 s after it was armed) were armed with a
// request timeout of 2 s. With a request timeout of 5·10^9 s and no cap,
// base is 5·10^18 ns and 2^r × base is above 2^63 for every r >= 1, so each
// of the four arms must be clamped to MAX_INT64 ns (9223372036854 ms); the
// copies change only the unsigned duration_ms and expiry records.
func TestOverflowClamp(t *testing.T) {
	const req = "WBFT-TIMER-008"
	const clamp = `{"requestTimeoutSeconds":5000000000,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}`
	arms := []string{"1", "15", "38", "56"}
	clamped := func(t *testing.T) []rec {
		r := loadRecs(t, "round-changes.jsonl")
		for _, s := range arms {
			set(t, r, s, "duration_ms", json.Number("9223372036854"))
		}
		return r
	}
	t.Run("clamped timers that do not expire pass", func(t *testing.T) {
		res := decideWbft(t, remove(t, clamped(t), "12"), clamp)
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Pass != 4 || res[req].Instances != 4 {
			t.Errorf("%d passed of %d, want the 4 arms of rounds 1 to 3", res[req].Pass, res[req].Instances)
		}
	})
	t.Run("the durations of the stream are not clamped", func(t *testing.T) {
		res := decideWbft(t, loadRecs(t, "round-changes.jsonl"), clamp)
		wantVerdict(t, res, verdict.Fail, req)
		if res[req].Fail != 4 {
			t.Errorf("%d failed, want the 4 arms of rounds 1 to 3", res[req].Fail)
		}
		if v := res[req].Violations; len(v) == 0 || !strings.Contains(v[0].Message, "is 9223372036854 ms") {
			t.Errorf("violations %v do not name the clamped duration", v)
		}
	})
	t.Run("a clamped timer that expires after 4 s fails", func(t *testing.T) {
		res := decideWbft(t, clamped(t), clamp)
		wantVerdict(t, res, verdict.Fail, req)
		if res[req].Fail != 1 || res[req].Pass != 3 {
			t.Errorf("%d failed, %d passed; want the round-1 timer failed and 3 passed", res[req].Fail, res[req].Pass)
		}
		if v := res[req].Violations; len(v) == 0 || !strings.Contains(v[0].Message, "expired 4000 ms after it was armed") {
			t.Errorf("violations %v do not name the expiry", v)
		}
	})
	t.Run("rounds 2 and 3 clamp, round 1 does not", func(t *testing.T) {
		// base = 4 611 686 018 s: 2 × base is below 2^63, 4 × base above.
		res := decideWbft(t, clamped(t), `{"requestTimeoutSeconds":4611686018,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}`)
		if res[req].Instances != 3 || res[req].Pass != 3 {
			t.Errorf("%d passed of %d, want the 3 arms of rounds 2 and 3", res[req].Pass, res[req].Instances)
		}
	})
	t.Run("the capped branch has no instance", func(t *testing.T) {
		res := decideWbft(t, clamped(t), `{"requestTimeoutSeconds":5000000000,"maxRequestTimeoutSeconds":10,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}`)
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none: the capped branch is WBFT-TIMER-007's", res[req].Instances)
		}
	})
	t.Run("the stream's own configuration does not clamp", func(t *testing.T) {
		res := decideWbft(t, loadRecs(t, "round-changes.jsonl"), `{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}`)
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none", res[req].Instances)
		}
		noFail(t, res)
	})
	t.Run("without a chain configuration", func(t *testing.T) {
		res := decideWbft(t, loadRecs(t, "round-changes.jsonl"), "")
		if r := res[req]; r.Verdict != verdict.CannotDecide || r.Reason != verdict.MissingData || r.Instances == 0 {
			t.Errorf("%s %s of %d instances, want CANNOT_DECIDE MISSING_DATA", r.Verdict, r.Reason, r.Instances)
		}
	})
}
