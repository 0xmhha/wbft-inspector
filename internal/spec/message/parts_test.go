package message

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/yamlsubset"
)

// TestSpecVectorsParts reads the prepared block, the justification and the
// seal of every wbft-spec encoding/message_codec case that decodes, and
// compares them with the decoded fields of its expected.yaml: the prepared
// pair of a ROUND-CHANGE (and HasPreparedPair, WBFT-MSG-030), its prepared
// block and justification items, the justification items of a
// PRE-PREPARE and the seal of a PREPARE or COMMIT.
func TestSpecVectorsParts(t *testing.T) {
	dir := os.Getenv("WBFT_SPEC_VECTORS")
	if dir == "" {
		t.Skip("WBFT_SPEC_VECTORS is not set")
	}
	cases, err := filepath.Glob(filepath.Join(dir, "encoding", "message_codec", "*", "expected.yaml"))
	if err != nil || len(cases) == 0 {
		t.Fatal("no message_codec cases", err)
	}
	hexOf := func(b []byte) string { return "0x" + hex.EncodeToString(b) }
	list := func(v any) []string {
		var out []string
		for _, x := range v.([]any) {
			out = append(out, x.(string))
		}
		return out
	}
	n := 0
	for _, path := range cases {
		name := filepath.Base(filepath.Dir(path))
		read := func(f string) map[string]any {
			b, err := os.ReadFile(filepath.Join(filepath.Dir(path), f))
			if err != nil {
				t.Fatal(err)
			}
			m, err := yamlsubset.Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		in, want := read("input.yaml"), read("expected.yaml")
		code, _ := strconv.ParseUint(in["code"].(string), 10, 64)
		payload := unhex(t, in["payload"].(string))
		switch want["type"] {
		case "ROUND_CHANGE":
			m, err := Decode(code, payload)
			if err != nil {
				// Some cases have no valid signature; read the fields only.
				if m, _, _, err = fields(code, payload); err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
			}
			pr := "null"
			if m.PreparedRound != nil {
				pr = m.PreparedRound.String()
			}
			if w := want["prepared_round"]; (w == nil && pr != "null") || (w != nil && w.(string) != pr) {
				t.Errorf("%s: prepared round %s, want %v", name, pr, w)
			}
			if got := hexOf(m.Digest[:]); got != want["prepared_digest"] {
				t.Errorf("%s: prepared digest %s, want %v", name, got, want["prepared_digest"])
			}
			if got, w := m.HasPreparedPair(), want["prepared_round"] != nil && want["prepared_digest"] != hexOf(make([]byte, 32)); got != w {
				t.Errorf("%s: prepared pair %v, want %v", name, got, w)
			}
			b, err := DecodeRoundChangeBody(payload)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if w := want["prepared_block"]; (w == nil) != (b.PreparedBlock == nil) || (w != nil && hexOf(b.PreparedBlock) != w) {
				t.Errorf("%s: prepared block %x, want %v", name, b.PreparedBlock, w)
			}
			var got []string
			for _, j := range b.Justification {
				got = append(got, hexOf(j))
			}
			if strings.Join(got, " ") != strings.Join(list(want["justification"]), " ") {
				t.Errorf("%s: justification %v, want %v", name, got, want["justification"])
			}
		case "PREPREPARE":
			j, err := DecodePreprepareJustification(payload)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			var rcs, ps []string
			for _, it := range j.RoundChanges {
				if it.Err != nil {
					t.Errorf("%s: round change item: %v", name, it.Err)
				}
				rcs = append(rcs, hexOf(it.Raw))
			}
			for _, p := range j.Prepares {
				ps = append(ps, hexOf(p))
			}
			if strings.Join(rcs, " ") != strings.Join(list(want["justification_round_changes"]), " ") {
				t.Errorf("%s: round changes %v, want %v", name, rcs, want["justification_round_changes"])
			}
			if strings.Join(ps, " ") != strings.Join(list(want["justification_prepares"]), " ") {
				t.Errorf("%s: prepares %v, want %v", name, ps, want["justification_prepares"])
			}
		case "PREPARE", "COMMIT":
			m, _, _, err := fields(code, payload)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if got := hexOf(m.Seal); got != want["seal"] {
				t.Errorf("%s: seal %s, want %v", name, got, want["seal"])
			}
		default:
			continue
		}
		n++
	}
	t.Logf("%d cases", n)
	if n < 15 {
		t.Errorf("%d cases read, want the 15 of wbft-spec 1c91f50", n)
	}
}

// TestSpecVectorsPreprepareJustificationSigners recovers the signers of the
// justification ROUND-CHANGEs of preprepare_round1_justified: the third is
// the signed payload of round_change_prepared, signed by key 3.
func TestSpecVectorsPreprepareJustificationSigners(t *testing.T) {
	dir := os.Getenv("WBFT_SPEC_VECTORS")
	if dir == "" {
		t.Skip("WBFT_SPEC_VECTORS is not set")
	}
	b, err := os.ReadFile(filepath.Join(dir, "encoding", "message_codec", "preprepare_round1_justified", "input.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	in, err := yamlsubset.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	j, err := DecodePreprepareJustification(unhex(t, in["payload"].(string)))
	if err != nil || len(j.RoundChanges) != 3 {
		t.Fatalf("%v, %d round changes", err, len(j.RoundChanges))
	}
	seen := map[[20]byte]bool{}
	for i, it := range j.RoundChanges {
		if it.Err != nil || it.Message.Sequence.String() != "2" || it.Message.Round.String() != "1" || !it.Message.HasPreparedPair() {
			t.Fatalf("item %d: %+v", i, it)
		}
		seen[it.Message.Signer] = true
	}
	if len(seen) != 3 {
		t.Errorf("%d distinct signers, want 3", len(seen))
	}
	if got := hex.EncodeToString(j.RoundChanges[2].Message.Signer[:]); got != "084ac57c61cd5dd6244eb0b4c42ca72d073a6c14" {
		t.Errorf("third signer %s, want key 3", got)
	}
}

// TestRoundChangeBodyWithoutPair: the round changes signed with wbft for
// TestDecodeRoundChangePreparedPair have no block and no justification
// (0xc0 0xc0); a prepared round with the zero digest is no pair.
func TestRoundChangeBodyWithoutPair(t *testing.T) {
	for _, p := range []string{roundChangeNoPair, roundChangePair1} {
		b, err := DecodeRoundChangeBody(unhex(t, p))
		if err != nil || b.PreparedBlock != nil || b.PreparedHeader != nil || b.Justification != nil {
			t.Fatalf("%+v %v", b, err)
		}
	}
	m, err := Decode(CodeRoundChange, unhex(t, roundChangePair1))
	if err != nil || !m.HasPreparedPair() {
		t.Fatalf("pair of %+v: %v", m, err)
	}
	m.Digest = [32]byte{}
	if m.HasPreparedPair() {
		t.Error("prepared round with the zero digest read as a pair")
	}
	if _, err := DecodeRoundChangeBody(unhex(t, prepareKey1)); err == nil {
		t.Error("a PREPARE read as a round change")
	}
}
