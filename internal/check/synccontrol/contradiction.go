package synccontrol

import (
	"fmt"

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
//     successful synchronisation: the core has to stay stopped until that
//     synchronisation ends. When the end was requested before the handling
//     was recorded, the start may have come after it and decides nothing;
//   - a stop in the handling of a start notification after the first
//     successful synchronisation.
//
// The notification gives the order: the recorded guard of the node plays no
// part. A call counts only with its exact request and with the one canonical
// lifecycle change its range holds.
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
		case c.Action == "start" && !synced[i] && !v.endRequested(i, operation):
			event = v.lifecycle(c, "ENGINE_START")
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

// endRequested reports whether the notification after i was requested before
// the handling was recorded. A request can be recorded late, so its position
// proves only that it came before.
func (v *contextView) endRequested(i int, operation *frames.Record) bool {
	return i+1 < len(v.requests) && v.requests[i+1].Seq < operation.Seq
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
