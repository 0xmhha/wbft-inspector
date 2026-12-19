// Command self is a wbft-vector/1 adapter around the inspector's own model
// of the specification. Running it with the vector runner checks that the
// model the checkers use computes what the reference computes:
//
//	wbft-inspector vectors --impl ./bin/self-adapter --vectors <wbft-spec>/spec/vectors --runner timers --handler round_timeout
//	wbft-inspector vectors --impl ./bin/self-adapter --vectors <wbft-spec>/spec/vectors --runner chain --handler config_at
//
// It supports timers/round_timeout (A-06 §4.1), chain/config_at (A-01
// §6.5), validators/quorum (A-04 §2), validators/proposer (A-04 §5),
// state_machine/is_justified (A-05 §11.6), encoding/hash_with_round (A-03
// §6.2) and crypto/seal_data (A-02 §6), and answers "unsupported" for every
// other handler.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"sort"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/buildinfo"
	"github.com/0xmhha/wbft-inspector/internal/spec/header"
	"github.com/0xmhha/wbft-inspector/internal/spec/justify"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/spec/timers"
	"github.com/0xmhha/wbft-inspector/internal/spec/validators"
)

func main() {
	if err := serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "self adapter:", err)
		os.Exit(1)
	}
}

var handlers = map[string]func(map[string]any) (map[string]any, error){
	"timers/round_timeout":       roundTimeout,
	"chain/config_at":            configAt,
	"validators/quorum":          quorum,
	"validators/proposer":        proposer,
	"state_machine/is_justified": isJustified,
	"encoding/hash_with_round":   hashWithRound,
	"crypto/seal_data":           sealData,
}

func serve(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 1<<20)
	out := bufio.NewWriter(w)
	send := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := out.Write(append(b, '\n')); err != nil {
			return err
		}
		return out.Flush()
	}
	for {
		line, err := br.ReadBytes('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		var msg struct {
			Type    string          `json:"type"`
			ID      json.RawMessage `json:"id"`
			Runner  json.RawMessage `json:"runner"` // an object in hello, a name in case
			Handler string          `json:"handler"`
			Input   map[string]any  `json:"input"`
		}
		if err := json.Unmarshal(line, &msg); err != nil {
			return fmt.Errorf("bad message: %w", err)
		}
		switch msg.Type {
		case "hello":
			names := make([]string, 0, len(handlers))
			for n := range handlers {
				names = append(names, n)
			}
			sort.Strings(names)
			if err := send(map[string]any{"type": "hello", "protocol": "wbft-vector/1",
				"impl":     map[string]string{"name": "wbft-inspector-self", "version": buildinfo.Version, "commit": buildinfo.Commit(), "lang": "go", "build": "nocgo"},
				"handlers": names, "improvements": []string{}}); err != nil {
				return err
			}
		case "case":
			var runner string
			_ = json.Unmarshal(msg.Runner, &runner)
			h := handlers[runner+"/"+msg.Handler]
			res := map[string]any{"type": "result", "id": msg.ID}
			if h == nil {
				res["status"] = "unsupported"
			} else if o, err := h(msg.Input); err != nil {
				res["status"], res["error_class"], res["message"] = "error", "input", err.Error()
			} else {
				res["status"], res["output"] = "ok", o
			}
			if err := send(res); err != nil {
				return err
			}
		case "bye":
			return nil
		default:
			return fmt.Errorf("unexpected message type %q", msg.Type)
		}
	}
}

func str(m map[string]any, k string) (string, error) {
	s, ok := m[k].(string)
	if !ok {
		return "", fmt.Errorf("%s: not a string", k)
	}
	return s, nil
}

func u64(m map[string]any, k string) (uint64, error) {
	s, err := str(m, k)
	if err != nil {
		return 0, err
	}
	b, ok := new(big.Int).SetString(s, 10)
	if !ok || b.Sign() < 0 || !b.IsUint64() {
		return 0, fmt.Errorf("%s: not a uint64: %s", k, s)
	}
	return b.Uint64(), nil
}

func optU64(m map[string]any, k string) (*uint64, error) {
	if v, ok := m[k]; !ok || v == nil {
		return nil, nil
	}
	x, err := u64(m, k)
	return &x, err
}

func roundTimeout(in map[string]any) (map[string]any, error) {
	rt, err := u64(in, "request_timeout")
	if err != nil {
		return nil, err
	}
	mrt, err := u64(in, "max_request_timeout_seconds")
	if err != nil {
		return nil, err
	}
	s, err := str(in, "round")
	if err != nil {
		return nil, err
	}
	r, ok := new(big.Int).SetString(s, 10)
	if !ok || r.Sign() < 0 {
		return nil, fmt.Errorf("round: not a non-negative integer: %s", s)
	}
	ns, warn := timers.RoundTimeout(rt, mrt, r)
	return map[string]any{"timeout": fmt.Sprint(ns), "warning": warn}, nil
}

func configAt(in map[string]any) (map[string]any, error) {
	cfg, ok := in["config"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config: not an object")
	}
	w, ok := cfg["wbft"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config.wbft: not an object")
	}
	base, err := wbftOf(w)
	if err != nil {
		return nil, err
	}
	list, _ := cfg["transitions"].([]any)
	var ts []params.Transition
	for i, x := range list {
		t, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("transitions[%d]: not an object", i)
		}
		p, err := wbftOf(t)
		if err != nil {
			return nil, fmt.Errorf("transitions[%d]: %w", i, err)
		}
		bs, err := str(t, "block")
		if err != nil {
			return nil, fmt.Errorf("transitions[%d]: %w", i, err)
		}
		b, ok := new(big.Int).SetString(bs, 10)
		if !ok {
			return nil, fmt.Errorf("transitions[%d].block: %s", i, bs)
		}
		ts = append(ts, params.Transition{Block: b, RequestTimeoutSeconds: p.RequestTimeoutSeconds, BlockPeriodSeconds: p.BlockPeriodSeconds,
			EpochLength: p.EpochLength, AllowedFutureBlockTime: p.AllowedFutureBlockTime, ProposerPolicy: p.ProposerPolicy,
			MaxRequestTimeoutSeconds: p.MaxRequestTimeoutSeconds})
	}
	c, err := params.New(base, ts)
	if err != nil {
		return nil, err
	}
	ns, err := str(in, "number")
	if err != nil {
		return nil, err
	}
	n, ok := new(big.Int).SetString(ns, 10)
	if !ok {
		return nil, fmt.Errorf("number: %s", ns)
	}
	r := c.At(n)
	var policy any
	if r.ProposerPolicy != nil {
		policy = fmt.Sprint(*r.ProposerPolicy)
	}
	return map[string]any{
		"request_timeout":             fmt.Sprint(r.RequestTimeoutMs),
		"block_period":                fmt.Sprint(r.BlockPeriodSeconds),
		"epoch":                       fmt.Sprint(r.Epoch),
		"proposer_policy":             policy,
		"max_request_timeout_seconds": fmt.Sprint(r.MaxRequestTimeoutSeconds),
		"allowed_future_block_time":   fmt.Sprint(r.AllowedFutureBlockTime),
	}, nil
}

func wbftOf(m map[string]any) (params.WBFT, error) {
	var w params.WBFT
	var err error
	if w.RequestTimeoutSeconds, err = u64(m, "request_timeout_seconds"); err != nil {
		return w, err
	}
	if w.BlockPeriodSeconds, err = u64(m, "block_period_seconds"); err != nil {
		return w, err
	}
	if w.EpochLength, err = u64(m, "epoch_length"); err != nil {
		return w, err
	}
	if w.AllowedFutureBlockTime, err = u64(m, "allowed_future_block_time"); err != nil {
		return w, err
	}
	if w.ProposerPolicy, err = optU64(m, "proposer_policy"); err != nil {
		return w, err
	}
	if w.MaxRequestTimeoutSeconds, err = optU64(m, "max_request_timeout_seconds"); err != nil {
		return w, err
	}
	return w, nil
}

func quorum(in map[string]any) (map[string]any, error) {
	n, err := u64(in, "n")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"f_float64_bits": fmt.Sprintf("0x%016x", math.Float64bits(validators.FValue(n))),
		"quorum":         fmt.Sprint(validators.QuorumSize(n)),
		"f_plus_one":     fmt.Sprint(validators.FPlusOneThreshold(n)),
	}, nil
}

func proposer(in map[string]any) (map[string]any, error) {
	list, ok := in["validators"].([]any)
	if !ok {
		return nil, fmt.Errorf("validators: not a list")
	}
	var vs []string
	for i, v := range list {
		a, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("validators[%d]: not a string", i)
		}
		vs = append(vs, strings.ToLower(a))
	}
	last, err := str(in, "last_proposer")
	if err != nil {
		return nil, err
	}
	policy, err := u64(in, "policy")
	if err != nil {
		return nil, err
	}
	round, err := u64(in, "round")
	if err != nil {
		return nil, err
	}
	k := validators.CalcProposer(vs, strings.ToLower(last), round, policy)
	if k < 0 {
		return map[string]any{"index": nil, "address": nil}, nil
	}
	return map[string]any{"index": fmt.Sprint(k), "address": list[k]}, nil
}

func isJustified(in map[string]any) (map[string]any, error) {
	proposal, err := hash32(in, "proposal")
	if err != nil {
		return nil, err
	}
	tv, ok := in["target_view"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("target_view: not an object")
	}
	target, err := view(tv)
	if err != nil {
		return nil, fmt.Errorf("target_view: %w", err)
	}
	q, err := u64(in, "quorum")
	if err != nil {
		return nil, err
	}
	rcList, _ := in["round_changes"].([]any)
	var rcs []justify.RoundChange
	for i, x := range rcList {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("round_changes[%d]: not an object", i)
		}
		rc := justify.RoundChange{}
		if rc.Source, err = address(m, "source"); err == nil {
			if rc.View, err = view(m); err == nil {
				if rc.PreparedRound, err = optBig(m, "prepared_round"); err == nil {
					rc.PreparedDigest, err = hash32(m, "prepared_digest")
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("round_changes[%d]: %w", i, err)
		}
		rcs = append(rcs, rc)
	}
	pList, _ := in["prepares"].([]any)
	var ps []justify.Prepare
	for i, x := range pList {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("prepares[%d]: not an object", i)
		}
		p := justify.Prepare{}
		if p.Source, err = address(m, "source"); err == nil {
			if p.View, err = view(m); err == nil {
				p.Digest, err = hash32(m, "digest")
			}
		}
		if err != nil {
			return nil, fmt.Errorf("prepares[%d]: %w", i, err)
		}
		ps = append(ps, p)
	}
	return map[string]any{"justified": justify.IsJustified(proposal, target, rcs, ps, q)}, nil
}

func hashWithRound(in map[string]any) (map[string]any, error) {
	h, round, err := headerRound(in)
	if err != nil {
		return nil, err
	}
	hr := h.HashWithRound(round)
	return map[string]any{"hash": "0x" + hex.EncodeToString(hr[:])}, nil
}

func sealData(in map[string]any) (map[string]any, error) {
	h, round, err := headerRound(in)
	if err != nil {
		return nil, err
	}
	t, err := u64(in, "seal_type")
	if err != nil {
		return nil, err
	}
	if t > math.MaxUint8 {
		return nil, fmt.Errorf("seal_type: not one byte: %d", t)
	}
	sd := h.SealData(round, byte(t))
	return map[string]any{"seal_data": "0x" + hex.EncodeToString(sd[:])}, nil
}

func headerRound(in map[string]any) (*header.Header, uint32, error) {
	raw, err := hexBytes(in, "header")
	if err != nil {
		return nil, 0, err
	}
	h, err := header.Decode(raw)
	if err != nil {
		return nil, 0, err
	}
	r, err := u64(in, "round")
	if err != nil {
		return nil, 0, err
	}
	if r > math.MaxUint32 {
		return nil, 0, fmt.Errorf("round: not a uint32: %d", r)
	}
	return h, uint32(r), nil
}

func hexBytes(m map[string]any, k string) ([]byte, error) {
	s, err := str(m, k)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k, err)
	}
	return b, nil
}

func hash32(m map[string]any, k string) ([32]byte, error) {
	var h [32]byte
	b, err := hexBytes(m, k)
	if err == nil && len(b) != len(h) {
		err = fmt.Errorf("%s: %d bytes, want 32", k, len(b))
	}
	copy(h[:], b)
	return h, err
}

func address(m map[string]any, k string) ([20]byte, error) {
	var a [20]byte
	b, err := hexBytes(m, k)
	if err == nil && len(b) != len(a) {
		err = fmt.Errorf("%s: %d bytes, want 20", k, len(b))
	}
	copy(a[:], b)
	return a, err
}

func bigOf(m map[string]any, k string) (*big.Int, error) {
	s, err := str(m, k)
	if err != nil {
		return nil, err
	}
	b, ok := new(big.Int).SetString(s, 10)
	if !ok || b.Sign() < 0 {
		return nil, fmt.Errorf("%s: not a non-negative integer: %s", k, s)
	}
	return b, nil
}

func optBig(m map[string]any, k string) (*big.Int, error) {
	if v, ok := m[k]; !ok || v == nil {
		return nil, nil
	}
	return bigOf(m, k)
}

func view(m map[string]any) (justify.View, error) {
	seq, err := bigOf(m, "sequence")
	if err != nil {
		return justify.View{}, err
	}
	round, err := bigOf(m, "round")
	return justify.View{Sequence: seq, Round: round}, err
}
