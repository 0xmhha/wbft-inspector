package e2e

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xmhha/wbft/conformance/sim"
	"github.com/0xmhha/wbft/crypto/bls"
)

// TestSlowFailingImport judges four correct nodes that decide a block whose
// import fails about when the round timer (2 s) expires. The next round then
// proposes the block again, before or after the nodes recorded it as bad.
// No requirement fails, and each time decides the requirement that the
// order of its records shows:
//
//   - 2 s: the nodes recorded the block as bad and reject the proposal of
//     the next round at P2 (WBFT-HDR-061);
//   - 2.02 s: three nodes accepted the proposal of the next round before
//     their import failed, and complete that round (undecided for
//     WBFT-APP-100 and WBFT-SEC-081). The fourth node rejects it at P2 and
//     sends no PREPARE for it (WBFT-APP-051).
func TestSlowFailingImport(t *testing.T) {
	bls.SetParallelism(1)
	tools := t.TempDir()
	bin := build(t, tools, "./cmd/wbft-inspector", "wbft-inspector")
	journalBin := buildJournal(t, tools)
	sch := schema(t)
	keys := testKeys()[:4]
	stop := sim.Stop{Height: 4, Duration: 2 * time.Minute}
	plain, err := sim.Run(context.Background(), sim.Scenario{Name: "plain", Seed: 1, Validators: keys, Until: stop}, sim.Output{})
	if err != nil {
		t.Fatal(err)
	}
	proposer := plain.Chain[2].Header.Coinbase
	for _, tt := range []struct {
		delay time.Duration
		want  map[string]string
	}{
		{2 * time.Second, map[string]string{"WBFT-HDR-061": "PASS"}},
		{2020 * time.Millisecond, map[string]string{"WBFT-APP-051": "PASS", "WBFT-APP-100": "CANNOT_DECIDE", "WBFT-SEC-081": "CANNOT_DECIDE"}},
	} {
		t.Run(tt.delay.String(), func(t *testing.T) {
			dir := t.TempDir()
			sc := sim.Scenario{Name: "slow_failing_import", Seed: 1, Validators: keys, Until: stop,
				App: sim.AppModel{FailedImports: []sim.FailedImport{{Height: 2, Proposer: proposer, Delay: tt.delay}}}}
			evDir, jDir, rDir := filepath.Join(dir, "events"), filepath.Join(dir, "journals"), filepath.Join(dir, "rejections")
			res, err := sim.Run(context.Background(), sc, sim.Output{EventsDir: evDir, JournalDir: jDir, RejectionsDir: rDir})
			if err != nil || len(res.Violations) > 0 {
				t.Fatalf("simulation: %v, %v", err, res.Violations)
			}
			out := filepath.Join(dir, "report.json")
			args := []string{"check", "--events", evDir, "--chain-config", chainConfig(t, dir, sc.Params), "--out", out}
			dumps, _ := exportFrames(t, journalBin, jDir, filepath.Join(dir, "frames"), sc)
			for _, f := range dumps {
				args = append(args, "--frames", f, "--rejections", rejectionsOf(rDir, f))
			}
			msg, runErr := exec.Command(bin, args...).CombinedOutput()
			got := map[string]string{}
			for _, r := range readReport(t, sch, out).Results {
				got[r.Requirement] = r.Verdict
				if r.Verdict == "FAIL" {
					t.Errorf("%s FAIL: %s", r.Requirement, r.Violations[0].Message)
				}
			}
			if runErr != nil {
				t.Errorf("inspector: %v (%s)", runErr, msg)
			}
			for id, want := range tt.want {
				if got[id] != want {
					t.Errorf("%s is %s, want %s", id, got[id], want)
				}
			}
		})
	}
}
