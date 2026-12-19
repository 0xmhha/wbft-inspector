package net

import (
	"context"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// TestNoDisconnectForIgnore fails an IGNORE frame a close by the node
// names, cannot decide one whose final outcome is followed by a close for
// another reason before the next outcome for the peer (even when the peer's
// next frame came in between), and passes the others; closes by the peer or not
// attributed, and frames that did not end in IGNORE, do not count.
func TestNoDisconnectForIgnore(t *testing.T) {
	var b recentRun
	frame := func(peer, key, outcome string) *frames.Record {
		r := b.add("frame", "in", peer, key, nil)
		r.Code, r.Outcome = "0x13", outcome
		return r
	}
	outcome := func(of *frames.Record, class string) {
		r := b.add("outcome", "", "", "", nil)
		r.Peer, r.DedupKey, r.Of, r.Outcome = nil, "", &of.Seq, class
	}
	closed := func(peer, by, cause string, of *frames.Record) {
		r := b.add("conn", "", peer, "", nil)
		r.Event, r.By, r.Cause = "closed", by, cause
		if of != nil {
			r.Of = &of.Seq
		}
	}
	ig := frame("pa", "k1", "PENDING") // 1 FAIL: the node closed the stream for it
	outcome(ig, "IGNORE")              // 2
	closed("pa", "self", "engine_stopped", ig)
	frame("pb", "k2", "IGNORE")        // 4 CANNOT_DECIDE: closed for another reason before pb's next frame
	closed("pb", "self", "other", nil) // 5
	frame("pc", "k3", "IGNORE")        // 6 PASS: the peer closed
	closed("pc", "peer", "", nil)      // 7
	frame("pd", "k4", "IGNORE")        // 8 PASS: not attributed
	closed("pd", "unknown", "", nil)   // 9
	frame("pe", "k5", "IGNORE")        // 10 PASS: the peer's next frame comes first
	frame("pe", "k6", "ACCEPT")        // 11 not IGNORE: no instance
	closed("pe", "self", "other", nil) // 12
	frame("pf", "k7", "IGNORE")        // 13 PASS: closed for queue overflow
	closed("pf", "self", "queue_overflow", nil)
	dc := frame("pg", "k8", "DISCONNECT") // 15 not IGNORE: no instance
	closed("pg", "self", "frame", dc)
	late := frame("ph", "k9", "PENDING") // 17 CANNOT_DECIDE: the peer's next frame came before its outcome
	frame("ph", "k10", "PENDING")        // 18 no outcome: no instance
	outcome(late, "IGNORE")              // 19
	closed("ph", "self", "other", nil)   // 20
	var got sink
	c := noDisconnectForIgnore{check.Base{ID: "net.no_disconnect_for_ignore"}}
	if err := c.Run(context.Background(), &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Records: b.recs}}}, &got); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range got {
		lines = append(lines, i.Key+" "+string(i.Verdict))
	}
	want := []string{"frame:r:1 FAIL", "frame:r:4 CANNOT_DECIDE", "frame:r:6 PASS", "frame:r:8 PASS", "frame:r:10 PASS", "frame:r:13 PASS", "frame:r:17 CANNOT_DECIDE"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("instances\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// invalidSignerRun is a run in which the node closes the streams of two
// peers with cause invalid_signatures (disconnect_invalid_signers), each
// after frames whose signature could not be recovered (IGNORE on the
// receive path). Peer pa's close follows the outcome of the frame that
// crossed the limit; peer pb's close is journaled before that frame (the
// close comes from the receive worker, the frame record from the read
// loop), so it follows the outcome of the previous one.
func invalidSignerRun() []*frames.Record {
	var b recentRun
	frame := func(peer, key string) *frames.Record {
		r := b.add("frame", "in", peer, key, nil)
		r.Code, r.Outcome = "0x13", "PENDING"
		return r
	}
	outcome := func(of *frames.Record) {
		r := b.add("outcome", "", "", "", nil)
		r.Peer, r.DedupKey, r.Of, r.Outcome, r.Check, r.Reason = nil, "", &of.Seq, "IGNORE", "prefilter", "signature"
	}
	closed := func(peer string) {
		r := b.add("conn", "", peer, "", nil)
		r.Event, r.By, r.Cause, r.Reason = "closed", "self", "invalid_signatures", "invalid_signatures"
	}
	outcome(frame("pa", "k1")) // 1 PASS: the peer's next frame is decided first
	outcome(frame("pa", "k2")) // 3 FAIL: the node closed the stream for invalid signatures
	closed("pa")               // 5
	outcome(frame("pb", "k3")) // 6 FAIL: the close comes before the next frame is decided
	closed("pb")               // 8
	outcome(frame("pb", "k4")) // 9 PASS
	return b.recs
}

// TestNoDisconnectForIgnoreInvalidSignatures fails an IGNORE frame after
// whose final outcome the node closes the peer's stream with cause
// invalid_signatures before the next outcome for the peer: the node
// disconnected the peer for messages that ended in IGNORE.
func TestNoDisconnectForIgnoreInvalidSignatures(t *testing.T) {
	var got sink
	c := noDisconnectForIgnore{check.Base{ID: "net.no_disconnect_for_ignore"}}
	if err := c.Run(context.Background(), &check.Inputs{Frames: []*frames.Dump{{Input: "in-1", Records: invalidSignerRun()}}}, &got); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range got {
		lines = append(lines, i.Key+" "+string(i.Verdict))
	}
	want := []string{"frame:r:1 PASS", "frame:r:3 FAIL", "frame:r:6 FAIL", "frame:r:9 PASS"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("instances\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// TestInvalidSignaturesCloseVerdict: WBFT-NET-044 is never PASS on a node
// that closed a stream with cause invalid_signatures. It is undecided
// (NOT_IN_BUILD) on a node that declares disconnect_invalid_signers, and a
// failure on a node that does not.
func TestInvalidSignaturesCloseVerdict(t *testing.T) {
	defaults := []string{"one_round0_proposal", "bad_block_release_mark"}
	for _, c := range []struct {
		behaviours []string
		want       verdict.Verdict
	}{
		{append(defaults, "disconnect_invalid_signers"), verdict.CannotDecide},
		{defaults, verdict.Fail},
	} {
		in := &check.Inputs{
			Frames: []*frames.Dump{{Input: "in-1", Records: invalidSignerRun()}},
			Events: &events.Set{Nodes: map[string]*events.NodeInfo{"0x01": {Address: "0x01", Optional: true, Behaviours: c.behaviours}}},
			Given:  map[check.Kind]bool{check.Frames: true},
		}
		out := check.Run(context.Background(), in, map[string]bool{reqNoKick: true})
		res := verdict.Aggregate(out.Instances[reqNoKick])
		if res.Verdict != c.want || c.want == verdict.CannotDecide && res.Reasons[verdict.NotInBuild] != 2 {
			t.Errorf("%v: %s, reasons %v; want %s", c.behaviours, res.Verdict, res.Reasons, c.want)
		}
	}
}
