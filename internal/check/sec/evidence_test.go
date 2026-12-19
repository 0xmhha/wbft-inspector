package sec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestEquivocationReported reads node N's received votes of A and B (both
// signing two digests for (5, 0)) in three runs:
//   - r1, with events at sequence 5: B's pair with its EVIDENCE passes (and
//     the EVIDENCE passes), A's pair without one fails;
//   - r2, without an event run: A's pair is undecided (MISSING_DATA);
//   - r3, with events at sequence 9: A's pair is undecided (outside the
//     tracked sequences), and an EVIDENCE of B whose messages the dump
//     does not hold is undecided (INCONSISTENT_INPUT).
func TestEquivocationReported(t *testing.T) {
	dir := t.TempDir()
	node := "0x00000000000000000000000000000000000000cc"
	addrA, addrB := "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a", "0x1563915e194d8cfba1943570603f7606a3115508"
	d1, d2 := "0x01"+strings.Repeat("00", 31), "0x02"+strings.Repeat("00", 31)
	var recs []*frames.Record
	seq := map[string]uint64{}
	add := func(run, code, payload string, mono int64) {
		b, err := hex.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		r := &frames.Record{Type: "frame", Node: node, Run: run, File: "frames-" + run + ".jsonl", Dir: "in", Code: code, Payload: hex.EncodeToString(s[:]), TMono: mono}
		p := filepath.Join(dir, "payloads", r.Payload[:2])
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, r.Payload), b, 0o644); err != nil {
			t.Fatal(err)
		}
		seq[run]++
		r.Seq = seq[run]
		recs = append(recs, r)
	}
	add("r1", "0x13", prepB5r0d1, 20) // 1
	add("r1", "0x13", prepB5r0d2, 21) // 2 PASS: EVIDENCE of B
	add("r1", "0x13", prepA5r0d1, 22) // 3
	add("r1", "0x13", prepA5r0d2, 23) // 4 FAIL: no EVIDENCE of A
	add("r1", "0x14", commA5r0d1, 24) // 5 one digest: no instance
	add("r2", "0x13", prepA5r0d1, 20) // 1
	add("r2", "0x13", prepA5r0d2, 21) // 2 CANNOT_DECIDE: no event run
	add("r3", "0x13", prepA5r0d1, 20) // 1
	add("r3", "0x13", prepA5r0d2, 21) // 2 CANNOT_DECIDE: the node is at sequence 9

	ev := func(run string, line int, kind, seq, round string, mono int64, f map[string]any) *events.Event {
		raw := map[string]json.RawMessage{}
		for k, v := range f {
			b, _ := json.Marshal(v)
			raw[k] = b
		}
		return &events.Event{Input: "ev", Line: line, Node: node, Run: run, Kind: kind, View: &events.View{Seq: seq, Round: round}, TMono: mono, F: raw}
	}
	outcome := func(run string, src string) *events.Event {
		return ev(run, 2, "MSG_OUTCOME", "5", "0", 15, map[string]any{"source": src, "check": "PROCESS"})
	}
	evidence := map[string]any{"code": 19, "source": addrB, "digest_a": d1, "digest_b": d2}
	r1 := &events.Run{Node: node, ID: "r1", Events: []*events.Event{
		ev("r1", 1, "ROUND_ENTER", "5", "0", 10, nil), outcome("r1", addrA), outcome("r1", addrB),
		ev("r1", 4, "EVIDENCE", "5", "0", 30, evidence)}}
	r3 := &events.Run{Node: node, ID: "r3", Events: []*events.Event{
		ev("r3", 1, "ROUND_ENTER", "9", "0", 10, nil), outcome("r3", addrA),
		ev("r3", 3, "EVIDENCE", "5", "0", 30, evidence)}}
	var got sink
	c := equivocationReported{check.Base{ID: "sec.equivocation_reported"}}
	in := &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}, Events: &events.Set{Runs: []*events.Run{r1, r3}}}
	if err := c.Run(context.Background(), in, &got); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range got {
		lines = append(lines, i.Key+" "+string(i.Verdict)+" "+string(i.Reason))
	}
	want := []string{"frame:r1:2 PASS ", "frame:r1:4 FAIL ", lines0(got, 2, verdict.Pass),
		"frame:r2:2 CANNOT_DECIDE MISSING_DATA", "frame:r3:2 CANNOT_DECIDE OBSERVER_SCOPE", lines0(got, 5, verdict.CannotDecide)}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("instances\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if got[2].Evidence[0].Line != 4 || got[5].Reason != verdict.InconsistentInput {
		t.Fatalf("EVIDENCE instances %+v %+v", got[2], got[5])
	}
}

// PREPAREs of key 1 of the wbft-spec vectors for view (10, 0), with the
// digests 0xf970..11 (network/receive_outcome/accept_relay_and_known) and
// 0x30ed..0f (state_machine/rounds/future_proposal_replaced), copied
// verbatim.
const (
	specPrepK1V10d1 = "f8caf8850a80a0f97034dfa4c11a110ce9fdc4e4baea66b9a7abba48052d8bbeeff65789b36511b860ab74e1550eadaa3ae646eba9016befcf24910534f392f82b370b2ade2093516b4a2cb056835eea53febb86ed5c690b5d01a7b6a7fa816eb7c817baa0178814350e817f98216bfcf691963f1556160334bd6eb2a6c639592a13490f166b17fc30b841695485bcb5827c738dd7e2a2d10562ab1a1cd39746a55a1ee9ca825f7b2bee4a3b0876487bbc57c22ed17c0fb80b4b1e76ffe54d2c457a9c568e809f39c237a201"
	specPrepK1V10d2 = "f8caf8850a80a030ed037155057d96505836edc0247afc558e354087da03e044c06e4cc73ef20fb8609982daa925a05ba07bd9e04d19881fae87bb88e521e9226e2780b5d5afad9f41c5d0abfd442339fc1c681f69d3d74d670f5e4f968017ab7bac8bdaa4479e65dfe233f2e101b706a0030d0617d1fb9781bc673f4472ed692c33cdcfcdce1404f9b8418618fcef23bd523d08b35cd16a44729c8c6a26bb14e57e6c64380229d96d9e753e903e53ef12d6b557808b9c13cdf1a2429ec81edcc7a187dfd62d7a691e742501"
)

// TestEquivocationLowSNode decides a pair of PREPAREs of one signer for one
// view without EVIDENCE on a node that declares require_low_s_messages. The
// checker recovers the received frames itself and accepts a high-S
// signature (WBFT-CRYPTO-014), while such a node ignores a message whose
// outer signature has a high S (prefilter, reason high_s), so it may never
// have verified the second digest; the build cannot tell which message the
// node ignored, and the failure is undecided (NOT_IN_BUILD). A node that
// declares only the public defaults keeps the failure. The wbft-spec
// vectors hold one high-S message (encoding/signing_payload/prepare_high_s)
// and no other digest of its signer and view, so the pair is two PREPAREs
// of the vectors, unchanged.
func TestEquivocationLowSNode(t *testing.T) {
	node := "0x00000000000000000000000000000000000000cc"
	signer := "0x1111f6010b9b757b30e00a7d519cd98094b7a610"
	for _, c := range []struct {
		options []string
		want    verdict.Verdict
		reason  verdict.Reason
	}{
		{nil, verdict.Fail, ""},
		{[]string{"require_low_s_messages"}, verdict.CannotDecide, verdict.NotInBuild},
	} {
		dir := t.TempDir()
		var recs []*frames.Record
		for i, payload := range []string{specPrepK1V10d1, specPrepK1V10d2} {
			b, err := hex.DecodeString(payload)
			if err != nil {
				t.Fatal(err)
			}
			s := sha256.Sum256(b)
			r := &frames.Record{Type: "frame", Node: node, Run: "r1", File: "frames-r1.jsonl", Dir: "in", Code: "0x13",
				Payload: hex.EncodeToString(s[:]), Seq: uint64(i + 1), TMono: int64(20 + i)} //nolint:gosec // a small index
			p := filepath.Join(dir, "payloads", r.Payload[:2])
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, r.Payload), b, 0o644); err != nil {
				t.Fatal(err)
			}
			recs = append(recs, r)
		}
		improvements := []map[string]string{{"name": "one_round0_proposal", "source": "profile"},
			{"name": "bad_block_release_mark", "source": "profile"}}
		for _, o := range c.options {
			improvements = append(improvements, map[string]string{"name": o, "source": "node"})
		}
		ev := func(line int, kind string, mono int64, f map[string]any) *events.Event {
			raw := map[string]json.RawMessage{}
			for k, v := range f {
				b, _ := json.Marshal(v)
				raw[k] = b
			}
			return &events.Event{Input: "ev", Line: line, Node: node, Run: "r1", Kind: kind, View: &events.View{Seq: "10", Round: "0"}, TMono: mono, F: raw}
		}
		run := &events.Run{Node: node, ID: "r1", Input: "ev", Events: []*events.Event{
			ev(1, "NODE_START", 1, map[string]any{"impl": "wbft", "improvements": improvements}),
			ev(2, "ROUND_ENTER", 10, nil),
			ev(3, "MSG_OUTCOME", 15, map[string]any{"source": signer, "check": "PROCESS"})}}
		set := &events.Set{Nodes: map[string]*events.NodeInfo{}, UnknownKinds: map[string]int{}}
		set.Add(events.Input{ID: "ev"}, run)
		in := &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Dir: dir, Records: recs}}, Events: set,
			Given: map[check.Kind]bool{check.Frames: true, check.Events: true}}
		out := check.Run(context.Background(), in, map[string]bool{reqReported: true})
		if len(out.Errors) > 0 {
			t.Fatalf("%v: errors %v", c.options, out.Errors)
		}
		var got []string
		for _, i := range out.Instances[reqReported] {
			got = append(got, i.Key+" "+string(i.Verdict)+" "+string(i.Reason))
		}
		want := "frame:r1:2 " + string(c.want) + " " + string(c.reason)
		if strings.Join(got, "\n") != want {
			t.Errorf("%v: instances\n%s\nwant\n%s", c.options, strings.Join(got, "\n"), want)
		}
	}
}

// lines0 formats instance i of got when it is an event instance with v.
func lines0(got sink, i int, v verdict.Verdict) string {
	if i >= len(got) || got[i].Verdict != v || strings.HasPrefix(got[i].Key, "frame:") {
		return "an event instance with " + string(v)
	}
	return got[i].Key + " " + string(got[i].Verdict) + " " + string(got[i].Reason)
}
