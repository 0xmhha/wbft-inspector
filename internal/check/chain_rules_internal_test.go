package check

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/catalog"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// Payloads of the wbft-spec vectors, copied verbatim: a ROUND-CHANGE for
// view (2, 1) (encoding/signing_payload/round_change_none) and a PREPARE for
// view (10, 0) (network/receive_outcome/accept_relay_and_known).
const (
	specRoundChange2r1 = "f84bf847c30201c0b841789095e9d1a82b67dccb9490c515938a6e26fa3af3ba7484f287604b7e32e5c931fea427d585be99670a799d12ae59c22b1eb5bb337ceef815aa3108912417dc00c0c0"
	specPrepare10r0    = "f8caf8850a80a0f97034dfa4c11a110ce9fdc4e4baea66b9a7abba48052d8bbeeff65789b36511b860ab74e1550eadaa3ae646eba9016befcf24910534f392f82b370b2ade2093516b4a2cb056835eea53febb86ed5c690b5d01a7b6a7fa816eb7c817baa0178814350e817f98216bfcf691963f1556160334bd6eb2a6c639592a13490f166b17fc30b841695485bcb5827c738dd7e2a2d10562ab1a1cd39746a55a1ee9ca825f7b2bee4a3b0876487bbc57c22ed17c0fb80b4b1e76ffe54d2c457a9c568e809f39c237a201"
)

// chainRuleInputs returns the inputs of node 0xaa, run r: a NODE_START with
// the public defaults, the given chain improvements and rule activations,
// events at heights 5 and 20 (ROUND_ENTER), one without a height (HEALTH)
// and a NEW_HEAD of block 25, and a frame dump with the ROUND-CHANGE (2, 1),
// the PREPARE (10, 0) and a frame of a code that is not a consensus message.
func chainRuleInputs(t *testing.T, improvements []map[string]string, activations map[string]string) *Inputs {
	t.Helper()
	node := "0xaa"
	list := []map[string]string{{"name": "one_round0_proposal", "source": "profile"}, {"name": "bad_block_release_mark", "source": "profile"}}
	list = append(list, improvements...)
	start := map[string]any{"impl": "wbft", "improvements": list}
	if activations != nil {
		start["rule_activations"] = activations
	}
	ev := func(seq uint64, kind string, view *events.View, f map[string]any) *events.Event {
		raw := map[string]json.RawMessage{}
		for k, v := range f {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			raw[k] = b
		}
		return &events.Event{Input: "ev", Line: int(seq), Node: node, Run: "r", Seq: seq, Kind: kind, View: view, F: raw}
	}
	run := &events.Run{Node: node, ID: "r", Input: "ev", Events: []*events.Event{
		ev(1, "NODE_START", nil, start),
		ev(2, "ROUND_ENTER", &events.View{Seq: "5", Round: "0"}, nil),
		ev(3, "ROUND_ENTER", &events.View{Seq: "20", Round: "0"}, nil),
		ev(4, "HEALTH", nil, map[string]any{"condition": "x"}),
		ev(5, "NEW_HEAD", nil, map[string]any{"number": "25"}),
	}}
	set := &events.Set{Nodes: map[string]*events.NodeInfo{}, UnknownKinds: map[string]int{}}
	set.Add(events.Input{ID: "ev"}, run)
	dir := t.TempDir()
	var recs []*frames.Record
	for i, f := range []struct{ code, payload string }{{"0x15", specRoundChange2r1}, {"0x13", specPrepare10r0}, {"0x16", ""}} {
		r := &frames.Record{Type: "frame", Input: "frames", Node: node, Run: "r", File: "frames-r.jsonl", Dir: "in", Code: f.code, Seq: uint64(i + 1)} //nolint:gosec // a small index
		if f.payload != "" {
			b, err := hex.DecodeString(f.payload)
			if err != nil {
				t.Fatal(err)
			}
			s := sha256.Sum256(b)
			r.Payload = hex.EncodeToString(s[:])
			p := filepath.Join(dir, "payloads", r.Payload[:2])
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, r.Payload), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		recs = append(recs, r)
	}
	return &Inputs{Events: set, Frames: []*frames.Dump{{Input: "frames", Dir: dir, Records: recs}}}
}

// TestChainRulesByHeight: a failure on a node of a chain with consensus
// rules is judged by the rules active at its height. A requirement no
// known rule changes keeps its failure at every height; one a rule changes
// keeps it below the activation and is undecided (NOT_IN_BUILD) at and
// above it, also for a rule that activates after the start; without a
// height it is undecided (MISSING_DATA). A rule this build does not know
// leaves every failure undecided, with an undecided_failure observation.
// A blsRandao failure is kept when the chain configuration gives the same
// activation and contradicts the input (INCONSISTENT_INPUT) when it gives
// another, also below the node's activation from a lower one of the
// configuration, where the content check already applies the BLS reveal.
// A WBFT-HDR-060 failure is kept whenever the order check applied no
// reveal (no configuration, no chain id, or a reveal activation): the
// steps it applied do not read the reveal.
func TestChainRulesByHeight(t *testing.T) {
	chain := func(names ...string) []map[string]string {
		var out []map[string]string
		for _, n := range names {
			out = append(out, map[string]string{"name": n, "source": "chain"})
		}
		return out
	}
	at := func(n int64) *params.Config {
		return &params.Config{ChainID: big.NewInt(1), BLSRandaoAt: big.NewInt(n)}
	}
	type want struct {
		key    string
		v      verdict.Verdict
		reason verdict.Reason
	}
	for _, c := range []struct {
		name         string
		improvements []map[string]string
		activations  map[string]string
		config       *params.Config
		req          string
		want         []want
		observed     bool
	}{
		{"unrelated requirement", chain("rejectNumberJump"), map[string]string{"rejectNumberJump": "10"}, nil, "WBFT-SM-030",
			[]want{{"event:r:2", verdict.Fail, ""}, {"event:r:3", verdict.Fail, ""}, {"event:r:4", verdict.Fail, ""}}, false},
		{"changed requirement", chain("rejectNumberJump"), map[string]string{"rejectNumberJump": "10"}, nil, "WBFT-HDR-070",
			[]want{{"event:r:2", verdict.Fail, ""}, {"event:r:3", verdict.CannotDecide, verdict.NotInBuild},
				{"event:r:4", verdict.CannotDecide, verdict.MissingData}, {"event:r:5", verdict.CannotDecide, verdict.NotInBuild}}, false},
		{"activates after the start", nil, map[string]string{"minimalSealerBitmap": "15"}, nil, "WBFT-HDR-100",
			[]want{{"event:r:2", verdict.Fail, ""}, {"event:r:3", verdict.CannotDecide, verdict.NotInBuild}}, false},
		{"frame heights", nil, map[string]string{"roundChangeDomain": "3"}, nil, "WBFT-MSG-003",
			[]want{{"frame:r:1", verdict.Fail, ""}, {"frame:r:2", verdict.CannotDecide, verdict.NotInBuild},
				{"frame:r:3", verdict.CannotDecide, verdict.MissingData}}, false},
		{"chain improvement without activations", chain("minimalSealerBitmap"), nil, nil, "WBFT-HDR-100",
			[]want{{"event:r:2", verdict.CannotDecide, verdict.NotInBuild}}, false},
		{"unknown rule", nil, map[string]string{"laterRule": "100"}, nil, "WBFT-SM-030",
			[]want{{"event:r:2", verdict.CannotDecide, verdict.NotInBuild}}, true},
		{"reveal confirmed by the configuration", nil, map[string]string{"rejectNumberJump": "0", "blsRandao": "12"}, at(12), "WBFT-HDR-014",
			[]want{{"header:00000000000000000020:WBFT-HDR-014", verdict.Fail, ""}}, false},
		{"reveal contradicted by the configuration", nil, map[string]string{"rejectNumberJump": "0", "blsRandao": "12"}, at(30), "WBFT-HDR-014",
			[]want{{"header:00000000000000000011:WBFT-HDR-014", verdict.Fail, ""}, {"header:00000000000000000020:WBFT-HDR-014", verdict.CannotDecide, verdict.InconsistentInput}}, false},
		{"reveal activation of the configuration below the node's", nil, map[string]string{"rejectNumberJump": "0", "blsRandao": "30"}, at(10), "WBFT-HDR-014",
			[]want{{"header:00000000000000000005:WBFT-HDR-014", verdict.Fail, ""}, {"header:00000000000000000010:WBFT-HDR-014", verdict.CannotDecide, verdict.InconsistentInput},
				{"header:00000000000000000020:WBFT-HDR-014", verdict.CannotDecide, verdict.InconsistentInput}, {"header:00000000000000000035:WBFT-HDR-014", verdict.CannotDecide, verdict.InconsistentInput}}, false},
		{"reveal without a configuration", nil, map[string]string{"rejectNumberJump": "0", "blsRandao": "3"}, nil, "WBFT-HDR-060",
			[]want{{"frame:r:2", verdict.Fail, ""}, {"frame:r:3", verdict.Fail, ""}}, false},
		{"order check without a chain id", nil, map[string]string{"blsRandao": "3"}, &params.Config{}, "WBFT-HDR-060",
			[]want{{"frame:r:2", verdict.Fail, ""}}, false},
		{"order check with a reveal activation", nil, map[string]string{"blsRandao": "3"}, at(5), "WBFT-HDR-060",
			[]want{{"frame:r:2", verdict.Fail, ""}}, false},
		{"order check with the ECDSA reveal", nil, map[string]string{"blsRandao": "3"}, &params.Config{ChainID: big.NewInt(1)}, "WBFT-HDR-060",
			[]want{{"frame:r:1", verdict.Fail, ""}, {"frame:r:2", verdict.CannotDecide, verdict.InconsistentInput}}, false},
	} {
		in := chainRuleInputs(t, c.improvements, c.activations)
		in.Config = c.config
		out := &Outcome{Instances: map[string][]verdict.Instance{}}
		for _, w := range c.want {
			out.Instances[c.req] = append(out.Instances[c.req], verdict.Instance{Requirement: c.req, Node: "0xaa", Key: w.key, Verdict: verdict.Fail, Message: "failed"})
		}
		applyOptional(in, out)
		var got, wantLines []string
		for _, x := range out.Instances[c.req] {
			got = append(got, x.Key+" "+string(x.Verdict)+" "+string(x.Reason))
		}
		for _, w := range c.want {
			wantLines = append(wantLines, w.key+" "+string(w.v)+" "+string(w.reason))
		}
		if strings.Join(got, "\n") != strings.Join(wantLines, "\n") {
			t.Errorf("%s: instances\n%s\nwant\n%s", c.name, strings.Join(got, "\n"), strings.Join(wantLines, "\n"))
		}
		if observed := len(out.Observations) > 0; observed != c.observed {
			t.Errorf("%s: observations %+v, want %v", c.name, out.Observations, c.observed)
		}
	}
}

// The requirements of ChainRules are requirements of the catalog, and the
// rules are the nine of wbft.
func TestChainRulesTable(t *testing.T) {
	if len(ChainRules) != 9 {
		t.Errorf("%d chain rules, want 9", len(ChainRules))
	}
	for rule, reqs := range ChainRules {
		for _, id := range reqs {
			if _, ok := catalog.Lookup(id); !ok {
				t.Errorf("%s: %s is not a requirement of the catalog", rule, id)
			}
		}
	}
}

// TestHeaderLabelOfNodeAddress: a header copy is judged by the declarations
// of the node whose address its label (--header-node) is, in any letter
// case; a label that is not a node's address, such as the default "rpc",
// binds the copy to no node, so its failures stay.
func TestHeaderLabelOfNodeAddress(t *testing.T) {
	node := "0x" + strings.Repeat("ab", 20)
	start := map[string]json.RawMessage{
		"impl":             json.RawMessage(`"wbft"`),
		"improvements":     json.RawMessage(`[{"name":"one_round0_proposal","source":"profile"},{"name":"bad_block_release_mark","source":"profile"}]`),
		"rule_activations": json.RawMessage(`{"blsRandao":"12"}`),
	}
	set := &events.Set{Nodes: map[string]*events.NodeInfo{}, UnknownKinds: map[string]int{}}
	set.Add(events.Input{ID: "ev"}, &events.Run{Node: node, ID: "r", Input: "ev", Events: []*events.Event{
		{Input: "ev", Line: 1, Node: node, Run: "r", Seq: 1, Kind: "NODE_START", F: start}}})
	for _, c := range []struct {
		label  string
		v      verdict.Verdict
		reason verdict.Reason
	}{
		{node, verdict.CannotDecide, verdict.InconsistentInput},
		{"0x" + strings.Repeat("AB", 20), verdict.CannotDecide, verdict.InconsistentInput},
		{"0x" + strings.Repeat("aB", 20), verdict.CannotDecide, verdict.InconsistentInput},
		{"rpc", verdict.Fail, ""},
	} {
		in := &Inputs{Events: set, Config: &params.Config{ChainID: big.NewInt(1)}}
		x := verdict.Instance{Requirement: "WBFT-HDR-014", Node: c.label, Key: "header:00000000000000000020:WBFT-HDR-014", Verdict: verdict.Fail, Message: "failed"}
		out := &Outcome{Instances: map[string][]verdict.Instance{"WBFT-HDR-014": {x}}}
		applyOptional(in, out)
		got := out.Instances["WBFT-HDR-014"][0]
		if got.Verdict != c.v || got.Reason != c.reason {
			t.Errorf("label %s: %s %s, want %s %s", c.label, got.Verdict, got.Reason, c.v, c.reason)
		}
	}
}
