package check

import (
	"context"
	"reflect"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/evidence"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

type observerGateModel struct{ Base }

func (observerGateModel) Run(context.Context, *Inputs, Emitter) error { return nil }

// The gate is tested with unsigned verdict metadata, not consensus messages.
func TestObserverCollectorOnlyAcceptsRawCannot(t *testing.T) {
	out := &Outcome{Instances: map[string][]verdict.Instance{}}
	var errs []string
	c := &collector{c: observerGateModel{Base{ID: "model", Reqs: []string{"WBFT-SEC-041"}}},
		want: map[string]bool{"WBFT-SEC-041": true}, out: out, errs: &errs, observationOnly: true}
	for _, v := range []verdict.Verdict{verdict.Pass, verdict.Fail, verdict.NotRun, ""} {
		c.Emit(verdict.Instance{Requirement: "WBFT-SEC-041", Verdict: v})
	}
	c.Emit(verdict.Instance{Requirement: "WBFT-SEC-040", Verdict: verdict.CannotDecide})
	if len(errs) != 5 || len(out.Instances) != 0 {
		t.Fatalf("observer escaped: %+v %v", out, errs)
	}
	c.Emit(verdict.Instance{Requirement: "WBFT-SEC-041", Verdict: verdict.CannotDecide, Reason: verdict.ObserverScope})
	if len(errs) != 5 || len(out.Instances["WBFT-SEC-041"]) != 1 {
		t.Fatalf("CANNOT observation lost: %+v %v", out, errs)
	}
}

func TestOptionalObserverFiltersLogsWithoutDroppingFrames(t *testing.T) {
	dump := &frames.Dump{Input: "unsigned-frame-model"}
	in := &Inputs{Frames: []*frames.Dump{dump}, Events: &events.Set{Runs: []*events.Run{
		{ID: "complete", FromLog: true, Complete: true},
		{ID: "incomplete", FromLog: true, Complete: false},
	}}}
	c := observerGateModel{Base{ID: "model", Kinds: []Kind{Frames}, ReadsLogs: true}}
	filtered, skipped := executionInputs(in, c, true)
	if len(filtered.Frames) != 1 || filtered.Frames[0] != dump || len(filtered.Events.Runs) != 1 ||
		filtered.Events.Runs[0].ID != "complete" || len(skipped) != 0 {
		t.Fatalf("optional filtering restored logs or lost frames: %+v %v", filtered, skipped)
	}
	_, skipped = executionInputs(in, c, false)
	if len(skipped) != 1 || skipped[0].ID != "incomplete" || len(in.Events.Runs) != 2 {
		t.Fatal("primary filtering or original input changed")
	}
	c.Kinds = []Kind{Frames, Events}
	_, skipped = executionInputs(in, c, true)
	if len(skipped) != 1 {
		t.Fatal("mandatory event input became optional")
	}
}

// TestCountPassed: with Inputs.CountPassed a passed instance keeps what a
// report counts (requirement, node, key, input), and the others keep all.
func TestCountPassed(t *testing.T) {
	full := func(v verdict.Verdict) verdict.Instance {
		return verdict.Instance{Requirement: "WBFT-SM-001", Node: "0xaa", Key: "event:r:1", Verdict: v, Message: "m", Step: "s", Expected: 1, Actual: 2, Source: "in-1",
			Evidence: []evidence.Pointer{{Kind: evidence.KindComputed}}}
	}
	passed := verdict.Instance{Requirement: "WBFT-SM-001", Node: "0xaa", Key: "event:r:1", Verdict: verdict.Pass, Source: "in-1"}
	for _, tt := range []struct {
		count bool
		v     verdict.Verdict
		want  verdict.Instance
	}{
		{true, verdict.Pass, passed}, {true, verdict.Fail, full(verdict.Fail)}, {true, verdict.CannotDecide, full(verdict.CannotDecide)}, {false, verdict.Pass, full(verdict.Pass)},
	} {
		out := &Outcome{Instances: map[string][]verdict.Instance{}}
		k := &collector{want: map[string]bool{"WBFT-SM-001": true}, out: out, errs: &out.Errors, countPassed: tt.count}
		k.Emit(full(tt.v))
		if got := out.Instances["WBFT-SM-001"]; len(got) != 1 || !reflect.DeepEqual(got[0], tt.want) {
			t.Errorf("CountPassed %v, %s: %+v", tt.count, tt.v, got)
		}
	}
}
