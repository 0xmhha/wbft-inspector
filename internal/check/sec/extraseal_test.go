package sec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/frames"
)

// block5 is the hash of block 5 of testdata/simulator/proposer_stop, the
// digest of the votes of testdata/vote-seals.txt.
const block5 = "0x68c1d7418d08a9bf2f4eabfcc6ab9ac5e793193a00a64431a3cc5ea037b8dfaa"

// extraSeals is a node's run in which it accepts the PRE-PREPARE of
// accepted for (5, 1) (and, with next, enters (6, 0) in AcceptRequest) and
// then processes received votes of testdata/vote-seals.txt as extra seals.
type extraSeals struct {
	t      *testing.T
	dir    string
	frs    []*frames.Record
	recs   []map[string]any
	step   int
	source string
}

func newExtraSeals(t *testing.T, accepted string, next bool) *extraSeals {
	x := &extraSeals{t: t, dir: t.TempDir(), source: "0x6ec929eceadbb91ee11394270ea90d60d11c70fe"}
	x.add("NODE_START", nil, map[string]any{"impl": "wbft"})
	x.add("ROUND_ENTER", vw(5, 1), map[string]any{"branch": "ROUND_CHANGE", "cause": "f_plus_one", "requested_round": "1"})
	x.add("STATE", vw(5, 1), map[string]any{"from": "AcceptRequest", "to": "AcceptRequest"})
	x.add("PREPREPARE_ACCEPT", vw(5, 1), map[string]any{"digest": accepted, "block_time": 1700000005, "proposer": x.source})
	x.add("STATE", vw(5, 1), map[string]any{"from": "AcceptRequest", "to": "Preprepared"})
	if next {
		x.add("ROUND_ENTER", vw(6, 0), map[string]any{"branch": "CATCH_UP", "cause": "new_head", "requested_round": "0"})
		x.add("STATE", vw(6, 0), map[string]any{"from": "Committed", "to": "AcceptRequest"})
	}
	return x
}

func vw(seq, round int) map[string]any {
	return map[string]any{"seq": strconv.Itoa(seq), "round": strconv.Itoa(round)}
}

func (x *extraSeals) add(kind string, v map[string]any, more map[string]any) {
	x.step++
	r := map[string]any{"v": 1, "node": "0x24667eecdc879d40c9396d604ef787f341fff494", "run": "r1", "t_wall": "2023-11-14T22:13:25Z", "t_mono_ns": 0, "kind": kind}
	if kind != "NODE_START" {
		r["step"], r["engine_run"] = x.step, 1
	}
	if v != nil {
		r["view"] = v
	}
	for k, val := range more {
		r[k] = val
	}
	x.recs = append(x.recs, r)
}

// vote adds the received vote name, its EXTRA_SEAL record with target
// (none when empty) and op, and its outcome with code and row.
func (x *extraSeals) vote(name string, code, row int, op, target string) {
	b, err := hex.DecodeString(testPayloads(x.t, "vote-seals.txt")[name])
	if err != nil || len(b) == 0 {
		x.t.Fatal(name, err)
	}
	s := sha256.Sum256(b)
	sum := hex.EncodeToString(s[:])
	if err := os.MkdirAll(filepath.Join(x.dir, "payloads", sum[:2]), 0o755); err != nil {
		x.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(x.dir, "payloads", sum[:2], sum), b, 0o644); err != nil {
		x.t.Fatal(err)
	}
	key := "0x" + sum
	x.frs = append(x.frs, &frames.Record{Type: "frame", Node: "0x24667eecdc879d40c9396d604ef787f341fff494", Run: "r1", File: "frames-r1.jsonl", Dir: "in",
		Code: "0x" + hex.EncodeToString([]byte{byte(code)}), Payload: sum, DedupKey: key, Seq: uint64(len(x.frs) + 1)})
	v := vw(5, 1)
	if target != "" {
		x.add("EXTRA_SEAL", v, map[string]any{"op": op, "seal_type": map[int]string{19: "PREPARE", 20: "COMMIT"}[code], "source": x.source, "target": target})
		x.step--
	}
	x.add("MSG_OUTCOME", v, map[string]any{"check": "EXTRA_SEAL", "code": code, "row": row, "source": x.source, "dedup_key": key, "via": "direct", "outcome": "ACCEPT"})
}

func (x *extraSeals) run() []string {
	x.t.Helper()
	var got sink
	in := &check.Inputs{Events: loadEvents(x.t, x.recs), Frames: []*frames.Dump{{Input: "in-1", Dir: x.dir, Records: x.frs}}}
	if err := (extraSealCheck{check.Base{ID: "sm.extra_seal_check"}}).Run(context.Background(), in, &got); err != nil {
		x.t.Fatal(err)
	}
	var out []string
	for _, i := range got {
		out = append(out, i.Key+" "+string(i.Verdict)+" "+string(i.Reason)+" "+i.Message)
	}
	return out
}

// TestExtraSealCheck decides WBFT-SM-064 on votes for (5, 1) signed with
// wbft by the test key 0x11..11 (testdata/vote-seals.txt) that a node
// processes as extra seals; the node's records are written by the test.
//
// With block 5 accepted for the current view: a PREPARE stored and a COMMIT
// ignored pass their digest and give an OBSERVER_SCOPE seal instance each;
// a PREPARE of the target's digest rejected is OBSERVER_SCOPE (the node
// found its seal invalid); an outcome of another code passes rejected (row
// 12) and fails stored; a recorded target other than block 5 is
// INCONSISTENT_INPUT. With another block accepted, the PREPARE of block 5
// passes rejected and fails stored. In AcceptRequest of (6, 0), the target
// is the proposal accepted in sequence 5.
func TestExtraSealCheck(t *testing.T) {
	other := "0x" + strings.Repeat("cd", 32)
	x := newExtraSeals(t, block5, false)
	x.vote("pGood", 19, rowExtraSealStored, "store", block5)
	x.vote("cGood", 20, rowExtraSealNotNewer, "ignore", block5)
	x.vote("pGood", 19, rowExtraSealInvalid, "reject", block5)
	x.vote("pGood", 21, rowExtraSealOtherCode, "", "")
	x.vote("pGood", 21, rowExtraSealStored, "", "")
	x.vote("pGood", 19, rowExtraSealStored, "store", other)
	wantInstances(t, x.run(), []string{
		"event:r1:6 PASS  extra seal of code 0x13 from 0x6ec929eceadbb91ee11394270ea90d60d11c70fe, outcome row 10 for (5, 1), target " + block5 + ": the digest is the target's, kept",
		"event:r1:6:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
		"event:r1:8 PASS  outcome row 11 for (5, 1)",
		"event:r1:8:seal CANNOT_DECIDE OBSERVER_SCOPE  the seal's BLS signature is not verified",
		"event:r1:10 CANNOT_DECIDE OBSERVER_SCOPE  the digest is the target's and the node rejected the seal",
		"event:r1:11 PASS  another code than PREPARE and COMMIT, rejected",
		"event:r1:12 FAIL  another code than PREPARE and COMMIT must be rejected",
		"event:r1:14 CANNOT_DECIDE INCONSISTENT_INPUT  the node's target is " + other,
	})

	x = newExtraSeals(t, other, false)
	x.vote("pGood", 19, rowExtraSealInvalid, "reject", other)
	x.vote("pGood", 19, rowExtraSealStored, "store", other)
	wantInstances(t, x.run(), []string{
		"event:r1:6 PASS  is not the target's, rejected",
		"event:r1:8 FAIL  is not the target's, but it was not rejected",
	})

	x = newExtraSeals(t, block5, true)
	x.vote("pGood", 19, rowExtraSealStored, "store", block5)
	wantInstances(t, x.run()[:1], []string{"event:r1:8 PASS  target " + block5 + ": the digest is the target's, kept"})
}
