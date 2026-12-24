package synccontrol

import (
	"fmt"
	"math/big"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/evidence"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// contradictions returns a failure for each control call that the
// requirement forbids whatever the other handlings did, for a source that
// cannot prove a pass (matchHandlings):
//
//   - a start in the handling of a start notification before the first
//     successful synchronisation, when the record shows that it came before
//     the end of that synchronisation (startedDuring): the core has to stay
//     stopped until then;
//   - a stop in the handling of a start notification after the first
//     successful synchronisation. The handling comes after its notification
//     and that one after the success, so nothing else has to show the order.
//
// The notifications give the order: neither the recorded guard of the node
// nor the position of a request record plays a part. A call counts only with
// its exact request and with the one canonical lifecycle change its range
// holds.
func (v *contextView) contradictions() []verdict.Instance {
	var out []verdict.Instance
	succeeded := false
	synced := make([]bool, len(v.typed.Notifications)) // a synchronisation succeeded before notification i
	for i, n := range v.typed.Notifications {
		synced[i] = succeeded
		succeeded = succeeded || n.Kind == "done"
	}
	for _, operation := range v.operations {
		c := operation.SyncControl
		request, linked := v.source.Request(operation)
		if !linked || *c.Failed || !*c.Syncing {
			continue
		}
		i := int(number(c.Request)) - 1
		var event *events.Event
		var message string
		switch {
		case c.Action == "start" && !synced[i]:
			if event = v.lifecycle(c, "ENGINE_START"); event != nil && !v.startedDuring(i, event) {
				continue
			}
			message = "the core started during the downloader sync of notification %s, before the first successful sync (handling %s)"
		case c.Action == "stop" && synced[i]:
			event = v.lifecycle(c, "ENGINE_STOP")
			message = "the core stopped for the downloader sync of notification %s, after the first successful sync (handling %s)"
		}
		if event == nil {
			continue
		}
		out = append(out, verdict.Instance{Requirement: requirement, Node: v.run.Node, Key: fmt.Sprintf("sync:%s:%s.%s", v.run.ID, c.Request, c.Operation),
			Verdict: verdict.Fail, Message: fmt.Sprintf(message, c.Request, c.Operation), Source: operation.Input,
			Evidence: []evidence.Pointer{v.typed.Pointer(v.typed.Notifications[i].Line), check.FramePointer(request), check.FramePointer(operation), check.Pointer(event)}})
	}
	return out
}

// startedDuring reports whether the record shows that the engine start came
// before the end of the synchronisation of start notification i. A request
// can be recorded any time after its notification, so the position of the
// request of the end shows nothing. What does show it:
//
//   - the complete source holds no end, or
//   - the synchronisation succeeded with a head that the core did not have
//     yet: a starting core begins at the height after the head it reads
//     (WBFT-SM-004, WBFT-SM-008), and the engine run entered a height that is
//     not above the head of the completion, which no earlier record of the
//     process announced. The heights of a run only grow, so its first
//     ROUND_ENTER counts whatever caused it: a start that replays the
//     write-ahead log records none of its own.
//
// The end of a failed synchronisation names no head, so a start before it
// cannot be told from one after it.
func (v *contextView) startedDuring(i int, start *events.Event) bool {
	if i+1 == len(v.typed.Notifications) {
		return true
	}
	end := v.typed.Notifications[i+1]
	head, ok := new(big.Int).SetString(end.Number, 10)
	if end.Kind != "done" || !ok {
		return false
	}
	for _, e := range v.run.Events[:start.Seq] {
		if e.Kind != "NEW_HEAD" {
			continue
		}
		if n := e.Big("number"); n == nil || n.Cmp(head) >= 0 {
			return false
		}
	}
	engineRun, ok := start.Int("engine_run")
	if !ok {
		return false
	}
	for _, e := range v.run.Events[start.Seq+1:] {
		if r, given := e.Int("engine_run"); e.Kind != "ROUND_ENTER" || !given || r != engineRun || e.View == nil {
			continue
		}
		entered := e.View.SeqBig()
		return entered != nil && entered.Cmp(head) <= 0
	}
	return false
}

// lifecycle returns the only canonical engine record in the range of a
// control call, when it is of the kind and the recorded core states are
// those around it.
func (v *contextView) lifecycle(c *frames.SyncControl, kind string) *events.Event {
	before, after := number(c.EventBefore), number(c.EventAfter)
	if !*c.EventsAvailable || before == 0 || after < before || after >= uint64(len(v.run.Events)) ||
		v.running[before] != *c.RunningBefore || v.running[after] != *c.RunningAfter {
		return nil
	}
	var found *events.Event
	for _, e := range v.run.Events[before:after] {
		if e.Kind != "ENGINE_START" && e.Kind != "ENGINE_STOP" {
			continue
		}
		if found != nil || e.Kind != kind {
			return nil
		}
		found = e
	}
	return found
}
