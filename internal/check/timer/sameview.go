package timer

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

func init() {
	check.Register(noTouchSameView{check.Base{ID: "timer.no_touch_same_view", Reqs: []string{reqNoTouchSameView},
		Kinds: []check.Kind{check.Events, check.Frames}}})
}

const reqNoTouchSameView = "WBFT-TIMER-011"

// noTouchSameView decides WBFT-TIMER-011: when start_new_round returns
// without changing the view, the node touches no timer; the round, retry
// and future timers keep running.
//
// The event stream alone does not show such a call: the core writes no
// record for a NewHead it ignores. The scheduler trace of the frame dump
// does: a scheduler_step records each step's input_kind, and the
// timer_operation records the timer changes a core output made, with its
// step and output. A NewHead step only calls start_new_round(0), so one
// instance per scheduler_step with input_kind new_head whose step (same
// node, run, engine run and step) has no ROUND_ENTER in the event stream.
//
// It passes when the step has no timer operation of the core (source core,
// arm, replace or cancel, output > 0) and no TIMER_ARM or TIMER_CANCEL
// record, and fails otherwise. It is undecided (MISSING_DATA) when the dump's
// scheduler trace is damaged or incomplete (its declared counts differ, a
// record is missing), when the run has no event stream, and when the event
// run lost records.
type noTouchSameView struct{ check.Base }

func (c noTouchSameView) Run(_ context.Context, in *check.Inputs, out check.Emitter) error {
	const req = reqNoTouchSameView
	runs := map[[2]string]*events.Run{}
	if in.Events != nil {
		for _, r := range in.Events.Runs {
			runs[[2]string{r.Node, r.ID}] = r
		}
	}
	for _, d := range in.Frames {
		sources, problems := frames.SchedulerSources(d)
		for _, s := range sources {
			type stepKey struct{ engine, step uint64 }
			ops := map[stepKey][]*frames.Record{}
			for _, op := range s.Operations {
				t := op.TimerOperation
				if op.EngineRun == nil || op.Step == nil || t == nil || t.Source != "core" || t.Output == "0" ||
					!slices.Contains([]string{"arm", "replace", "cancel"}, t.Action) {
					continue
				}
				k := stepKey{*op.EngineRun, *op.Step}
				ops[k] = append(ops[k], op)
			}
			er := runs[[2]string{s.Declaration.Node, s.Declaration.Run}]
			stepEvents := map[stepKey][]*events.Event{}
			if er != nil {
				for _, e := range er.Events {
					if eng, ok := e.Int("engine_run"); ok && eng > 0 && e.Step != nil {
						k := stepKey{uint64(eng), *e.Step}
						stepEvents[k] = append(stepEvents[k], e)
					}
				}
			}
			for _, st := range s.Steps {
				if st.Type != "scheduler_step" || st.InputKind != "new_head" || st.EngineRun == nil || st.Step == nil {
					continue
				}
				k := stepKey{*st.EngineRun, *st.Step}
				evs := stepEvents[k]
				if slices.ContainsFunc(evs, func(e *events.Event) bool { return e.Kind == "ROUND_ENTER" }) {
					continue // the view changed
				}
				what := fmt.Sprintf("NewHead step %d of engine run %d that entered no view", *st.Step, *st.EngineRun)
				switch {
				case len(problems) > 0:
					out.Emit(check.FrameInstance(req, st, verdict.CannotDecide, verdict.MissingData, what+": the scheduler trace is damaged or incomplete: "+problems[0]))
					continue
				case er == nil:
					out.Emit(check.FrameInstance(req, st, verdict.CannotDecide, verdict.MissingData, what+": no event stream of the run"))
					continue
				case len(er.Lost) > 0:
					out.Emit(check.FrameInstance(req, st, verdict.CannotDecide, verdict.MissingData, what+": the event run lost records"))
					continue
				}
				var touched []string
				for _, op := range ops[k] {
					t := op.TimerOperation
					touched = append(touched, fmt.Sprintf("%s of the %s timer (output %s)", t.Action, t.Timer, t.Output))
				}
				for _, e := range evs {
					if e.Kind == "TIMER_ARM" || e.Kind == "TIMER_CANCEL" {
						touched = append(touched, fmt.Sprintf("%s of the %s timer", e.Kind, e.Str("timer")))
					}
				}
				if len(touched) > 0 {
					inst := check.FrameInstance(req, st, verdict.Fail, "", what+": "+strings.Join(touched, ", "))
					for _, op := range ops[k] {
						inst.Evidence = append(inst.Evidence, check.FramePointer(op))
					}
					out.Emit(inst)
					continue
				}
				out.Emit(check.FrameInstance(req, st, verdict.Pass, "", what+": no timer operation"))
			}
		}
	}
	return nil
}
