package timer

import (
	"testing"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
)

// TestHostRecordsLost: a run that lost records does not show that its node
// was silent.
func TestHostRecordsLost(t *testing.T) {
	run := func(node string, lost ...events.Span) *events.Run {
		r := &events.Run{Node: node, ID: node, Lost: lost}
		for _, s := range []int64{1, 9} {
			r.Events = append(r.Events, &events.Event{TWall: time.Unix(s, 0).UTC().Format(time.RFC3339Nano)})
		}
		return r
	}
	for _, tt := range []struct {
		runs []*events.Run
		want bool
	}{
		{[]*events.Run{run("a"), run("b")}, true},
		{[]*events.Run{run("a"), run("b", events.Span{From: 1, To: 2})}, false},
		{[]*events.Run{run("a"), run("b", events.Span{From: 1, To: 2}), run("c")}, true},
	} {
		h := newHostRecords(&check.Inputs{Clock: check.Clock{Model: "shared-host"}, Events: &events.Set{Runs: tt.runs}})
		if got := h.silent(time.Unix(2, 0).UnixNano(), time.Unix(8, 0).UnixNano()); got != tt.want {
			t.Errorf("%d runs: silent %v, want %v", len(tt.runs), got, tt.want)
		}
	}
}
