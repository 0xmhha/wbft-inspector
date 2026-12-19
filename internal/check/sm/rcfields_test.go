package sm

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/message"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// Round changes signed with wbft (codec.SigningPayload, ecdsa.SignData) by
// the key 0x11..11 for view (5, 2): without a prepared pair, and with the
// prepared round 1 and the digest 0x0d00..00 (the sec tests' fixtures).
const (
	rcA5r2None = "f84bf847c30502c0b841e867df2cd8ee2efee9d8e159d26bd25e837dab81fa33aaff53e15d9e4f67734b334ee8432075b3575aeb1e0122e4088f1e54d261a239f649b37dd457949b4e1b00c0c0"
	rcA5r2pr1  = "f86df869e50502e201a00d00000000000000000000000000000000000000000000000000000000000000b841b0e7bd584a4b1b9f7f28dcb499afe26407327040bbe35b3a80c974ab896b907b390770fc885325ba34226b48dce4254d3aa599d176e2795b2beed59a4e9833ff01c0c0"
)

// TestRoundChangeFields decides WBFT-SM-053 for ROUND-CHANGEs signed with
// wbft by the test key 0x11..11 (see also sec/testdata/rc-prepared-cert.txt)
// against hand-written event streams of that node: the sequence, the
// target round from the step's cause, the prepared pair of the last
// transition to Prepared and the justification of the PREPAREs stored for
// it.
func TestRoundChangeFields(t *testing.T) {
	const node = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	signed := map[string]string{"none": rcA5r2None, "pr1": rcA5r2pr1}
	f, err := os.Open(filepath.Join("..", "sec", "testdata", "rc-prepared-cert.txt"))
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		if w := strings.Fields(sc.Text()); len(w) == 2 && !strings.HasPrefix(w[0], "#") {
			signed[w[0]] = w[1]
		}
	}
	f.Close()
	sha := func(p string) string {
		b, _ := hex.DecodeString(p)
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	// The sources and digest of rcCert's justification.
	b, _ := hex.DecodeString(signed["rcCert"])
	body, err := message.DecodeRoundChangeBody(b)
	if err != nil {
		t.Fatal(err)
	}
	var src []string
	var digest string
	for _, raw := range body.Justification {
		p, err := message.Decode(message.CodePrepare, raw)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, "0x"+hex.EncodeToString(p.Signer[:]))
		digest = "0x" + hex.EncodeToString(p.Digest[:])
	}
	view := func(s, r string) string { return fmt.Sprintf(`,"view":{"seq":"%s","round":"%s"}`, s, r) }
	run := func(t *testing.T, payload string, lines ...string) []string {
		t.Helper()
		head := []string{`"kind":"NODE_START","impl":"wbft"`, `"kind":"ENGINE_START","engine_run":1,"reason":"initial","replay":false`}
		var out []string
		for i, l := range append(head, lines...) {
			l = strings.ReplaceAll(l, "PAYLOAD", sha(signed[payload]))
			out = append(out, fmt.Sprintf(`{"v":1,"node":"%s","run":"r1","seq":%d,"t_wall":"2026-01-01T00:00:%02dZ","t_mono_ns":%d,%s}`, node, i, i, int64(i)*1e9, l))
		}
		dir := t.TempDir()
		p := filepath.Join(dir, "events.jsonl")
		if err := os.WriteFile(p, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		set, err := events.Load([]string{p})
		if err != nil || len(set.Errors) > 0 {
			t.Fatal(err, set.Errors)
		}
		raw, _ := hex.DecodeString(signed[payload])
		r := &frames.Record{Type: "frame", Node: node, Run: "r1", File: "frames-r1.jsonl", Dir: "out", Code: "0x15", Cause: "broadcast", Payload: sha(signed[payload]), Seq: 1}
		pd := filepath.Join(dir, "payloads", r.Payload[:2])
		if err := os.MkdirAll(pd, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pd, r.Payload), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		var got []verdict.Instance
		sink := emitter(func(i verdict.Instance) { got = append(got, i) })
		in := &check.Inputs{Events: set, Frames: []*frames.Dump{{Input: "in-2", Dir: dir, Records: []*frames.Record{r}}}}
		if err := (roundChangeFields{check.Base{ID: "msg.roundchange_fields"}}).Run(context.Background(), in, sink); err != nil {
			t.Fatal(err)
		}
		var res []string
		for _, i := range got {
			res = append(res, string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
		}
		return res
	}
	expect := func(t *testing.T, got []string, want string) {
		t.Helper()
		if len(got) != 1 || !strings.HasPrefix(got[0], want) && !strings.Contains(got[0], want) {
			t.Errorf("got %v, want one instance with %q", got, want)
		}
	}
	enter := func(s, r string, step int) string {
		return fmt.Sprintf(`"kind":"ROUND_ENTER"%s,"step":%d,"engine_run":1,"branch":"ROUND_CHANGE","cause":"timeout","requested_round":"%s"`, view(s, r), step, r)
	}
	fire := func(timer, s, r string, gen, step int) string {
		return fmt.Sprintf(`"kind":"TIMER_FIRE"%s,"timer":"%s","gen":%d,"stale":false,"step":%d,"engine_run":1`, view(s, r), timer, gen, step)
	}
	send := func(cause, s, r string, step int) string {
		return fmt.Sprintf(`"kind":"SEND"%s,"step":%d,"engine_run":1,"cause":"%s","code":21,"dedup_key":"0x%s","payload_sha256":"0xPAYLOAD"`, view(s, r), step, cause, strings.Repeat("ab", 32))
	}
	prepared := func(s, r, d string, step int, sources ...string) []string {
		out := []string{fmt.Sprintf(`"kind":"PREPREPARE_ACCEPT"%s,"step":%d,"engine_run":1,"digest":"%s","proposer":"%s","block_time":1`, view(s, r), step, d, node)}
		for k, a := range sources {
			row := 17
			if k == len(sources)-1 {
				row = 18
			}
			out = append(out, fmt.Sprintf(`"kind":"MSG_OUTCOME"%s,"step":%d,"engine_run":1,"code":19,"check":"PROCESS","outcome":"ACCEPT","row":%d,"via":"direct","peer":"%s","source":"%s","dedup_key":"0x%s"`,
				view(s, r), step+1+k, row, a, a, strings.Repeat("cd", 32)))
		}
		return append(out, fmt.Sprintf(`"kind":"STATE"%s,"step":%d,"engine_run":1,"from":"Preprepared","to":"Prepared"`, view(s, r), step+len(sources)))
	}
	d0d := "0x0d" + strings.Repeat("00", 31)
	t.Run("round timer expiry without a pair", func(t *testing.T) {
		expect(t, run(t, "none", enter("5", "1", 1), fire("round", "5", "1", 1, 2), send("broadcast", "5", "2", 2)), "PASS")
	})
	t.Run("a round other than the expired round's next", func(t *testing.T) {
		expect(t, run(t, "none", enter("5", "0", 1), fire("round", "5", "0", 1, 2), send("broadcast", "5", "2", 2)), "round 2, the round after the expired round timer is 1")
	})
	t.Run("a retry for the timer's target round", func(t *testing.T) {
		arm := `"kind":"TIMER_ARM"` + view("5", "1") + `,"timer":"retry","gen":2,"duration_ms":1000,"target_round":"2","step":1,"engine_run":1`
		expect(t, run(t, "none", enter("5", "1", 1), arm, fire("retry", "5", "1", 2, 2), send("retry", "5", "2", 2)), "PASS")
	})
	t.Run("another sequence", func(t *testing.T) {
		expect(t, run(t, "none", enter("6", "1", 1), fire("round", "6", "1", 1, 2), send("broadcast", "6", "2", 2)), "the node was in sequence 6")
	})
	t.Run("a pair without Prepared", func(t *testing.T) {
		expect(t, run(t, "pr1", enter("5", "1", 1), fire("round", "5", "1", 1, 2), send("broadcast", "5", "2", 2)), "did not reach Prepared")
	})
	t.Run("the pair of Prepared without its justification", func(t *testing.T) {
		lines := append([]string{enter("5", "1", 1)}, prepared("5", "1", d0d, 2, src...)...)
		lines = append(lines, fire("round", "5", "1", 1, 9), send("broadcast", "5", "2", 9))
		expect(t, run(t, "pr1", lines...), "justification from []")
	})
	t.Run("Prepared but no pair in the message", func(t *testing.T) {
		lines := append([]string{enter("5", "1", 1)}, prepared("5", "1", d0d, 2, src...)...)
		lines = append(lines, fire("round", "5", "1", 1, 9), send("broadcast", "5", "2", 9))
		expect(t, run(t, "none", lines...), string(verdict.CannotDecide)+" "+string(verdict.ObserverScope))
	})
	t.Run("the prepared certificate", func(t *testing.T) {
		lines := append([]string{enter("3", "0", 1)}, prepared("3", "0", digest, 2, src...)...)
		lines = append(lines, fire("round", "3", "0", 1, 9), send("broadcast", "3", "1", 9))
		expect(t, run(t, "rcCert", lines...), "PASS")
	})
	t.Run("one PREPARE of the certificate missing", func(t *testing.T) {
		lines := append([]string{enter("3", "0", 1)}, prepared("3", "0", digest, 2, src...)...)
		lines = append(lines, fire("round", "3", "0", 1, 9), send("broadcast", "3", "1", 9))
		expect(t, run(t, "rcShort", lines...), "the node stored the PREPAREs of (3, 0) from")
	})
}

type emitter func(verdict.Instance)

func (e emitter) Emit(i verdict.Instance) { e(i) }
