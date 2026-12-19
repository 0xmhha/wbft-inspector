package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/report"
)

// TestHeadersCLI checks the P0 requirements on the public testnet headers.
// Two are partly decided: WBFT-HDR-014 (the aggregated seals are not
// verified) and WBFT-SM-086 (the sealer counts pass; without frames or
// event streams no sealer's vote is shown).
func TestHeadersCLI(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCheck([]string{"--blocks", "../../internal/headers/testdata", "--chain-config", "../../internal/headers/testdata/config.json", "--from", "1", "--to", "3", "--header-node", "archive", "--checks", "P0"}, &stdout, &stderr)
	if code != 0 {
		t.Fatal(code, stderr.String())
	}
	var r report.Report
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Run.Network == nil || r.Run.Network.ChainID != "8283" || r.Run.Range == nil || r.Run.Range.From != "1" || r.Run.Range.To != "3" || r.Summary.Requirements.Pass != 7 || r.Summary.Requirements.PartlyDecided != 2 {
		t.Fatal(r.Run, r.Summary)
	}
	if len(r.Observations) == 0 || len(r.Observations[0].Evidence) == 0 {
		t.Fatal("real header observations missing")
	}
	for _, o := range r.Observations {
		if o.Count < 1 || len(o.Evidence) > 20 || len(o.Imp) != 0 {
			t.Fatal(o)
		}
	}
}
func TestHeaderRPCCommandSanitized(t *testing.T) {
	for _, args := range [][]string{{"check", "--rpc", "https://dummy:dummy@example.invalid/private/path?dummy=secret"}, {"check", "--rpc=https://dummy:dummy@example.invalid/private/path?dummy=secret"}} {
		cmd := sanitizedCommand(args)
		text := strings.Join(cmd, " ")
		if strings.Contains(text, "dummy") || strings.Contains(text, "private") || strings.Contains(text, "secret") || !strings.Contains(text, "https://example.invalid") {
			t.Fatal(text)
		}
	}
}

// TestHeadersKeepLogWindowOption: a check of headers and a log window
// records the options of both in run.options: the log window and the
// header capabilities.
func TestHeadersKeepLogWindowOption(t *testing.T) {
	const node = "0xa79140f1543ba4be52a0bb330e8088c67a89e655"
	logsDir := filepath.Join("..", "..", "internal", "logs", "testdata")
	_, r, stderr := runCLI(t, "check", "--logs", node+"="+filepath.Join(logsDir, "node.log"), "--log-profile", filepath.Join(logsDir, "wbft-profile.json"),
		"--log-from", "2000-01-01T00:00:00Z", "--log-to", "2100-01-01T00:00:00Z",
		"--blocks", "../../internal/headers/testdata", "--chain-config", "../../internal/headers/testdata/config.json", "--from", "1", "--to", "3", "--header-node", "archive", "--checks", "P0")
	o := r.Run.Options
	if _, ok := o["header_capabilities"]; !ok || o["log_from"] != "2000-01-01T00:00:00Z" || o["log_to"] != "2100-01-01T00:00:00Z" {
		t.Fatalf("options %v: %s", o, stderr)
	}
}
