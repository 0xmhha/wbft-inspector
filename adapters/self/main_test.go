package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestHelloAndCases: hello lists every handler of the model, and a case of
// each new handler gets an answer (the vectors themselves run in CI with
// make vectors).
func TestHelloAndCases(t *testing.T) {
	in := strings.Join([]string{
		`{"type":"hello","protocol":"wbft-vector/1","runner":{"name":"t"}}`,
		`{"type":"case","id":1,"runner":"validators","handler":"quorum","input":{"n":"4"}}`,
		`{"type":"case","id":2,"runner":"validators","handler":"proposer","input":{"validators":["0x0000000000000000000000000000000000001000","0x0000000000000000000000000000000000001001"],"policy":"0","last_proposer":"0x0000000000000000000000000000000000001000","round":"0"}}`,
		`{"type":"case","id":3,"runner":"state_machine","handler":"is_justified","input":{"proposal":"0x0000000000000000000000000000000000000000000000000000000000000001","target_view":{"sequence":"10","round":"1"},"round_changes":[{"source":"0x0000000000000000000000000000000000000001","sequence":"10","round":"1","prepared_round":null,"prepared_digest":"0x0000000000000000000000000000000000000000000000000000000000000000"}],"prepares":[],"quorum":"1"}}`,
		`{"type":"bye"}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := serve(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d answers, want 4:\n%s", len(lines), out.String())
	}
	var hello struct{ Handlers []string }
	if err := json.Unmarshal([]byte(lines[0]), &hello); err != nil {
		t.Fatal(err)
	}
	want := []string{"chain/config_at", "crypto/seal_data", "encoding/hash_with_round", "state_machine/is_justified",
		"timers/round_timeout", "validators/proposer", "validators/quorum"}
	if strings.Join(hello.Handlers, " ") != strings.Join(want, " ") {
		t.Errorf("handlers %v, want %v", hello.Handlers, want)
	}
	for i, w := range []string{
		`"output":{"f_float64_bits":"0x3ff0000000000000","f_plus_one":"2","quorum":"3"}`,
		`"output":{"address":"0x0000000000000000000000000000000000001001","index":"1"}`,
		`"output":{"justified":true}`,
	} {
		if !strings.Contains(lines[i+1], w) || !strings.Contains(lines[i+1], `"status":"ok"`) {
			t.Errorf("case %d: %s, want status ok and %s", i+1, lines[i+1], w)
		}
	}
}
