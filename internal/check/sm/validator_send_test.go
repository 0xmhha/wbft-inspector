package sm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/headers"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

type sink []verdict.Instance

func (s *sink) Emit(i verdict.Instance) { *s = append(*s, i) }

// TestNoSendOutsideValidatorSet decides WBFT-SM-003 with the headers of
// the public testnet fixture (internal/headers/testdata: epoch length 140,
// the seven validators of block 0 govern heights 1 .. 140). A validator's
// own messages pass, a node outside the set fails for each sequence it
// sent in, relays are not its own, and a sequence whose epoch header the
// headers do not hold is undecided.
func TestNoSendOutsideValidatorSet(t *testing.T) {
	const member = "0x20f681210071932dbe6387378adf6f26af029f7d"
	const outsider = "0x24667eecdc879d40c9396d604ef787f341fff494"
	var lines []string
	add := func(node, run string, seq int, kind, view, more string) {
		v := ""
		if view != "" {
			v = `,"view":` + view
		}
		lines = append(lines, fmt.Sprintf(`{"v":1,"node":"%s","run":"%s","seq":%d,"t_wall":"2026-01-29T07:41:00Z","t_mono_ns":%d,"kind":"%s"%s%s}`,
			node, run, seq, seq*1000, kind, v, more))
	}
	enter := func(node, run string, seq int, s, r string) {
		add(node, run, seq, "ROUND_ENTER", `{"seq":"`+s+`","round":"`+r+`"}`, `,"step":`+fmt.Sprint(seq)+`,"branch":"CATCH_UP","cause":"new_head","requested_round":"0","proposer":"`+member+`","is_proposer":false,"valset_digest":"0x`+strings.Repeat("00", 32)+`"`)
	}
	send := func(node, run string, seq int, code int, cause, view string) {
		add(node, run, seq, "SEND", view, fmt.Sprintf(`,"step":%d,"code":%d,"cause":"%s","dedup_key":"0x%s"`, seq, code, cause, strings.Repeat("ab", 32)))
	}
	enter(member, "m-1", 0, "2", "0")
	send(member, "m-1", 1, 0x13, "broadcast", `{"seq":"2","round":"0"}`) // PASS (2)
	send(member, "m-1", 2, 0x14, "broadcast", `{"seq":"2","round":"0"}`) // same sequence
	send(member, "m-1", 3, 0x15, "retry", `{"seq":"3","round":"1"}`)     // PASS (3)
	enter(outsider, "o-1", 0, "2", "0")
	send(outsider, "o-1", 1, 0x13, "relay", "")                              // a relay: not its own
	send(outsider, "o-1", 2, 0x13, "broadcast", "")                          // FAIL (2), view from ROUND_ENTER
	send(outsider, "o-1", 3, 0x15, "broadcast", `{"seq":"300","round":"1"}`) // CANNOT_DECIDE: epoch header 280 absent
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := events.Load([]string{path})
	if err != nil || len(set.Errors) > 0 {
		t.Fatal(err, set.Errors)
	}
	raw, err := os.ReadFile("../../headers/testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := params.ParseGenesis(raw)
	if err != nil {
		t.Fatal(err)
	}
	in := &check.Inputs{Events: set, Config: cfg,
		Headers: &headers.Range{Source: &headers.Source{Blocks: "../../headers/testdata", Context: context.Background()}, From: 0, To: 3, Node: "a", Input: "in-2"}}
	var got sink
	c := noSendOutsideValidatorSet{check.Base{ID: "sm.no_send_non_validator"}}
	if err := c.Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Node+" "+i.Key+" "+string(i.Verdict)+" "+string(i.Reason))
	}
	want := []string{
		member + " event:m-1:1 PASS ",
		member + " event:m-1:3 PASS ",
		outsider + " event:o-1:2 FAIL ",
		outsider + " event:o-1:3 CANNOT_DECIDE MISSING_ANCESTOR",
	}
	if strings.Join(out, "\n") != strings.Join(want, "\n") {
		t.Fatalf("instances\n%s\nwant\n%s", strings.Join(out, "\n"), strings.Join(want, "\n"))
	}
}
