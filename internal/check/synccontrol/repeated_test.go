package synccontrol

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/syncobs"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// handled is one recorded handling of a notification: its control call with
// the range of canonical events, and the core and guard states around it.
type handled struct {
	request                     int
	action                      string
	before, after               int
	runningBefore, runningAfter bool
	firstBefore, firstAfter     bool
}

// recorded builds the three sources of one process from its canonical event
// kinds, its notifications and their handlings. A NEW_HEAD or ROUND_ENTER can
// name its height ("NEW_HEAD:4"); the default and the head of a completion is
// 3. A ROUND_ENTER belongs to the current engine run. Every request is
// recorded directly before the first handling with its number or a higher
// one. Like controlled, it is a synthetic source of the reader's contract.
func recorded(kinds, notifications []string, handlings []handled) controlledSource {
	s := controlledSource{}
	engineRun := 0
	for i, kind := range kinds {
		kind, height, named := strings.Cut(kind, ":")
		if !named {
			height = "3"
		}
		e := row{"v": 1, "node": testNode, "run": testRun, "seq": i, "kind": kind, "t_wall": "2026-01-01T00:00:00Z", "t_mono_ns": i}
		switch kind {
		case "NODE_START":
			e["validator"] = true
		case "NEW_HEAD":
			e["number"], e["hash"] = height, testHash
		case "ENGINE_START":
			engineRun++
			e["engine_run"] = engineRun
		case "ROUND_ENTER":
			e["engine_run"], e["view"] = engineRun, row{"seq": height, "round": "0"}
		}
		s.events = append(s.events, e)
	}
	s.typed = append(s.typed, row{"format": syncobs.Format, "type": "header", "node": testNode, "run": testRun, "validator": true, "core_start_seq": "0"})
	count := strconv.Itoa(len(notifications))
	s.frames = append(s.frames, row{"v": 1, "node": testNode, "run": testRun, "type": "sync_trace", "seq": 1, "journal_segment": 0, "journal_offset": 0, "t_mono_ns": 0,
		"t_wall": "1970-01-01T00:00:00Z", "clock_source": "unavailable",
		"sync_trace": row{"version": "1", "requests": count, "operations": strconv.Itoa(len(handlings)), "complete": true, "event_cursor": "next_sequence"}})
	control := func(c row) int {
		seq := len(s.frames) + 1
		s.frames = append(s.frames, row{"v": 1, "node": testNode, "run": testRun, "type": "sync_control", "seq": seq, "journal_segment": 0, "journal_offset": seq * 64,
			"t_mono_ns": seq, "t_wall": "2026-01-01T00:00:00Z", "sync_control": c})
		return seq
	}
	state := func(request int) (syncing, success bool) {
		return notifications[request-1] == "start", notifications[request-1] == "done"
	}
	var requests []int // the source sequence of each request
	for i, h := range handlings {
		for len(requests) < h.request {
			id := len(requests) + 1
			n := row{"type": "notification", "sequence": strconv.Itoa(id), "kind": notifications[id-1], "posted_at_available": false}
			syncing, success := state(id)
			if success {
				n["number"], n["hash"] = "3", testHash
			}
			s.typed = append(s.typed, n)
			requests = append(requests, control(row{"stage": "requested", "request": strconv.Itoa(id), "operation": "0", "syncing": syncing, "success": success,
				"first_before": false, "first_after": false, "running_before": false, "running_after": false, "action": "", "failed": false,
				"events_available": false, "event_before": "0", "event_after": "0", "sequence_exhausted": false}))
		}
		syncing, success := state(h.request)
		source := requests[h.request-1]
		control(row{"stage": "processed", "request": strconv.Itoa(h.request), "operation": strconv.Itoa(i + 1), "syncing": syncing, "success": success,
			"first_before": h.firstBefore, "first_after": h.firstAfter, "running_before": h.runningBefore, "running_after": h.runningAfter,
			"action": h.action, "failed": false, "events_available": h.action != "none", "event_before": strconv.Itoa(h.before), "event_after": strconv.Itoa(h.after),
			"sequence_exhausted": false, "request_source": row{"source_available": true, "source_seq": strconv.Itoa(source), "source_segment": "0", "source_offset": strconv.Itoa(source * 64)}})
	}
	s.typed = append(s.typed, row{"type": "footer", "observed": count, "written": count, "dropped": "0", "invalid": "0", "sequence_exhausted": false,
		"core_complete": true, "core_stop_seq": strconv.Itoa(len(kinds) - 1), "closed_normally": true, "complete": true})
	return s
}

// startDuringFirstSync is the source of a node that starts its core while
// the first synchronisation still runs: a second handling of its start
// notification makes the call. The core enters height 3, the synchronisation
// then succeeds with head 3, and a later one leaves the core running.
func startDuringFirstSync() controlledSource {
	return recorded([]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "ENGINE_START", "ROUND_ENTER", "NEW_HEAD", "ENGINE_STOP", "NODE_STOP"},
		[]string{"start", "done", "start", "done"},
		[]handled{
			{1, "stop", 2, 3, true, false, false, false},
			{1, "start", 3, 4, false, true, false, false},
			{2, "none", 0, 0, true, true, false, true},
			{3, "none", 0, 0, true, true, true, true},
			{4, "none", 0, 0, true, true, true, true},
		})
}

// startDuringOpenSync is startDuringFirstSync with a synchronisation that
// does not end before the process does.
func startDuringOpenSync() controlledSource {
	return recorded([]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "ENGINE_START", "ENGINE_STOP", "NODE_STOP"}, []string{"start"},
		[]handled{{1, "stop", 2, 3, true, false, false, false}, {1, "start", 3, 4, false, true, false, false}})
}

// requestsLast records every request after all handlings. The reader allows
// that, and it changes nothing about the notifications.
func requestsLast(s controlledSource) controlledSource {
	ordered := []row{s.frames[0]}
	for _, stage := range []string{"processed", "requested"} {
		for _, f := range s.frames[1:] {
			if f["sync_control"].(row)["stage"] == stage {
				ordered = append(ordered, f)
			}
		}
	}
	requested := map[any]int{}
	for i, f := range ordered[1:] {
		f["seq"], f["journal_offset"], f["t_mono_ns"] = i+2, (i+2)*64, i+2
		if c := f["sync_control"].(row); c["stage"] == "requested" {
			requested[c["request"]] = i + 2
		}
	}
	for _, f := range ordered[1:] {
		if c := f["sync_control"].(row); c["stage"] == "processed" {
			seq := requested[c["request"]]
			c["request_source"] = row{"source_available": true, "source_seq": strconv.Itoa(seq), "source_segment": "0", "source_offset": strconv.Itoa(seq * 64)}
		}
	}
	s.frames = ordered
	return s
}

// laterStopWithRepeatedHandling is the source of a node that stops its core
// for a synchronisation after the first successful one and starts it in a
// second handling of the same notification.
func laterStopWithRepeatedHandling() controlledSource {
	return recorded([]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NEW_HEAD", "ENGINE_START", "ENGINE_STOP", "ENGINE_START", "ENGINE_STOP", "NODE_STOP"},
		[]string{"start", "done", "start", "done"},
		[]handled{
			{1, "stop", 2, 3, true, false, false, false},
			{2, "start", 4, 5, false, true, false, true},
			{3, "stop", 5, 6, true, false, true, true},
			{3, "start", 6, 7, false, true, true, true},
			{4, "none", 0, 0, true, true, true, true},
		})
}

// laterStopInOpenSync is the source of a node that stops its core for a
// synchronisation after the first successful one, which does not end before
// the process does. Every notification has one handling.
func laterStopInOpenSync() controlledSource {
	return recorded([]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NEW_HEAD", "ENGINE_START", "ENGINE_STOP", "NODE_STOP"},
		[]string{"start", "done", "start"},
		[]handled{
			{1, "stop", 2, 3, true, false, false, false},
			{2, "start", 4, 5, false, true, false, true},
			{3, "stop", 5, 6, true, false, true, true},
		})
}

// judgeAll runs the checker as the check command does, with the improvements
// declared by the node.
func judgeAll(t *testing.T, s controlledSource, improvements ...string) []verdict.Instance {
	t.Helper()
	var list []row
	for _, name := range improvements {
		list = append(list, row{"name": name, "source": "node"})
	}
	if list != nil {
		s.events[0]["improvements"] = list
	}
	in := inputs(t, s)
	in.Given = map[check.Kind]bool{check.Events: true, check.Frames: true, check.SyncObservations: true}
	return check.Run(context.Background(), in, map[string]bool{requirement: true}).Instances[requirement]
}

// A control call that contradicts SNET-SYNC-030 fails also when a repeated
// handling or an open synchronisation keeps the source from proving a pass:
// a start while the first synchronisation still runs, and a stop after the
// first successful one. The rest of the source stays undecided. On a node
// that declares the option which makes the call, the failure is undecided
// too.
func TestContradictingControlCallFails(t *testing.T) {
	for _, tc := range []struct {
		name         string
		source       func() controlledSource
		improvements []string
		event        string
		want         verdict.Verdict
	}{
		{"start during the first sync", startDuringFirstSync, nil, "ENGINE_START", verdict.Fail},
		{"start during the first sync, requests recorded last", func() controlledSource { return requestsLast(startDuringFirstSync()) }, nil, "ENGINE_START", verdict.Fail},
		{"start during a sync that does not end", startDuringOpenSync, nil, "ENGINE_START", verdict.Fail},
		{"start, another option", startDuringFirstSync, []string{"commit_watchdog"}, "ENGINE_START", verdict.Fail},
		{"start, declared", startDuringFirstSync, []string{"limit_first_sync_stop"}, "ENGINE_START", verdict.CannotDecide},
		{"later stop", laterStopWithRepeatedHandling, nil, "ENGINE_STOP", verdict.Fail},
		{"later stop, requests recorded last", func() controlledSource { return requestsLast(laterStopWithRepeatedHandling()) }, nil, "ENGINE_STOP", verdict.Fail},
		{"later stop for a sync that does not end", laterStopInOpenSync, nil, "ENGINE_STOP", verdict.Fail},
		{"later stop, declared", laterStopWithRepeatedHandling, []string{"pause_on_resync"}, "ENGINE_STOP", verdict.CannotDecide},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var found []verdict.Instance
			for _, i := range judgeAll(t, tc.source(), tc.improvements...) {
				if i.Verdict == verdict.Pass {
					t.Errorf("repeated handling proved a pass: %+v", i)
				}
				if i.Verdict == verdict.Fail || i.Reason == verdict.NotInBuild {
					found = append(found, i)
				}
			}
			if len(found) != 1 || found[0].Verdict != tc.want {
				t.Fatalf("contradicting calls %+v, want one %s", found, tc.want)
			}
			events, frames, logs := 0, 0, 0
			for _, e := range found[0].Evidence {
				switch {
				case e.Kind == "event" && e.Msg == tc.event:
					events++
				case e.Kind == "frame":
					frames++
				case e.Kind == "log":
					logs++
				}
			}
			if events != 1 || frames != 2 || logs == 0 {
				t.Errorf("evidence %+v lacks the event, the request, the handling or the notification", found[0].Evidence)
			}
		})
	}
}

// A node lists limit_first_sync_stop with source node, and with source app
// too when its application reports its own part. The start after the limit is
// one undecided failure with both entries and with either of them alone.
func TestOptionDeclaredByNodeAndApplicationCountsOnce(t *testing.T) {
	for _, sources := range [][]string{{"node", "app"}, {"node"}, {"app"}} {
		s := startDuringFirstSync()
		var list []row
		for _, source := range sources {
			list = append(list, row{"name": "limit_first_sync_stop", "source": source})
		}
		s.events[0]["improvements"] = list
		undecided := 0
		for _, i := range judgeAll(t, s) {
			if i.Verdict != verdict.CannotDecide {
				t.Errorf("sources %q: %+v", sources, i)
			}
			if i.Reason == verdict.NotInBuild {
				undecided++
			}
		}
		if undecided != 1 {
			t.Errorf("sources %q: %d failures undecided for the option, want 1", sources, undecided)
		}
	}
}

// A request can be recorded after the handling of an earlier one although its
// notification came before, so the position of the record of an end does not
// show that a start came before the end. These nodes follow the requirement:
// they act on the state the application reported last, and the handling they
// record names an earlier notification.
func TestLateRequestRecordDoesNotFailAnHonestNode(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source controlledSource
	}{
		// The sync ended with head 3, so the core starts at height 4.
		{"start after the sync succeeded, repeated handling", recorded(
			[]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NEW_HEAD", "ENGINE_START", "ROUND_ENTER:4", "ENGINE_STOP", "NODE_STOP"},
			[]string{"start", "done"},
			[]handled{
				{1, "stop", 2, 3, true, false, false, false},
				{1, "start", 4, 5, false, true, false, false},
				{2, "none", 0, 0, true, true, false, true},
			})},
		{"start after the sync failed, repeated handling", recorded(
			[]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "ENGINE_START", "ROUND_ENTER", "ENGINE_STOP", "NODE_STOP"},
			[]string{"start", "failed"},
			[]handled{
				{1, "stop", 2, 3, true, false, false, false},
				{1, "start", 3, 4, false, true, false, false},
				{2, "none", 0, 0, true, true, false, false},
			})},
		{"start after the sync succeeded, one handling each", recorded(
			[]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NEW_HEAD", "ENGINE_START", "ROUND_ENTER:4", "ENGINE_STOP", "NODE_STOP"},
			[]string{"start", "failed", "start", "done"},
			[]handled{
				{1, "stop", 2, 3, true, false, false, false},
				{2, "none", 0, 0, false, false, false, false},
				{3, "start", 4, 5, false, true, false, false},
				{4, "none", 0, 0, true, true, false, true},
			})},
		{"stop after the next sync began, one handling each", recorded(
			[]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NEW_HEAD", "ENGINE_START", "ROUND_ENTER:4", "ENGINE_STOP", "NODE_STOP"},
			[]string{"start", "failed", "start", "done"},
			[]handled{
				{1, "none", 0, 0, true, true, false, false},
				{2, "stop", 2, 3, true, false, false, false},
				{3, "none", 0, 0, false, false, false, false},
				{4, "start", 4, 5, false, true, false, true},
			})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, source := range []controlledSource{tc.source, requestsLast(tc.source)} {
				for _, i := range judgeAll(t, source) {
					if i.Verdict == verdict.Fail {
						t.Errorf("honest node failed: %s: %s", i.Key, i.Message)
					}
				}
			}
		})
	}
}

// With one handling for each notification the two calls that contradict the
// requirement before the first success fail when the record shows their
// order, wherever the requests are recorded.
func TestOppositeCallBeforeTheFirstSuccessFails(t *testing.T) {
	for _, tc := range []struct {
		name          string
		kinds         []string
		notifications []string
		handlings     []handled
		key           string
	}{
		{"start before the end, which names the entered height",
			[]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "ENGINE_START", "ROUND_ENTER", "NEW_HEAD", "ENGINE_STOP", "NODE_STOP"},
			[]string{"start", "failed", "start", "done"},
			[]handled{
				{1, "stop", 2, 3, true, false, false, false},
				{2, "none", 0, 0, false, false, false, false},
				{3, "start", 3, 4, false, true, false, false},
				{4, "none", 0, 0, true, true, false, true},
			}, "3"},
		{"stop after the success",
			[]string{"NODE_START", "ENGINE_START", "NEW_HEAD", "ENGINE_STOP", "NODE_STOP"},
			[]string{"start", "done", "start", "done"},
			[]handled{
				{1, "none", 0, 0, true, true, false, false},
				{2, "stop", 3, 4, true, false, false, true},
				{3, "none", 0, 0, false, false, true, true},
				{4, "none", 0, 0, false, false, true, true},
			}, "2"},
		{"stop after a failed sync that no other follows",
			[]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NODE_STOP"},
			[]string{"start", "failed"},
			[]handled{
				{1, "none", 0, 0, true, true, false, false},
				{2, "stop", 2, 3, true, false, false, false},
			}, "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := recorded(tc.kinds, tc.notifications, tc.handlings)
			for _, s := range []controlledSource{source, requestsLast(source)} {
				var failed []string
				for _, i := range judgeAll(t, s) {
					if i.Verdict == verdict.Fail {
						failed = append(failed, i.Key)
					}
				}
				if len(failed) != 1 || failed[0] != "sync:"+testRun+":"+tc.key {
					t.Errorf("failures %q, want the handling of notification %s", failed, tc.key)
				}
			}
		})
	}
}

// Without a call that contradicts the requirement a repeated handling
// decides nothing.
func TestRepeatedHandlingWithoutContradictionStaysUndecided(t *testing.T) {
	control := func(s controlledSource, frame int) row { return s.frames[frame]["sync_control"].(row) }
	for _, tc := range []struct {
		name string
		edit func(controlledSource) controlledSource
	}{
		{"the call failed", func(s controlledSource) controlledSource { control(s, 3)["failed"] = true; return s }},
		{"the range holds no start", func(s controlledSource) controlledSource {
			c := control(s, 3)
			c["event_before"], c["event_after"] = "4", "5"
			return s
		}},
		{"the recorded core state differs", func(s controlledSource) controlledSource { control(s, 3)["running_before"] = true; return s }},
		{"the notification differs", func(s controlledSource) controlledSource { s.typed[1]["kind"] = "failed"; return s }},
		// Each part of the proof that the start came before the end.
		{"the start records no height", func(s controlledSource) controlledSource { s.events[4]["kind"] = "STATE"; return s }},
		{"the height is of another engine run", func(s controlledSource) controlledSource { s.events[4]["engine_run"] = 1; return s }},
		{"the height has no engine run", func(s controlledSource) controlledSource { delete(s.events[4], "engine_run"); return s }},
		{"the height is of a message", func(s controlledSource) controlledSource { s.events[4]["kind"] = "MSG_OUTCOME"; return s }},
		{"the core entered the height after the completion", func(s controlledSource) controlledSource {
			s.events[4]["view"] = row{"seq": "4", "round": "0"}
			return s
		}},
		{"the head was announced before the start", func(s controlledSource) controlledSource {
			return recorded([]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NEW_HEAD", "ENGINE_START", "ROUND_ENTER", "ENGINE_STOP", "NODE_STOP"},
				[]string{"start", "done"},
				[]handled{
					{1, "stop", 2, 3, true, false, false, false},
					{1, "start", 4, 5, false, true, false, false},
					{2, "none", 0, 0, true, true, false, true},
				})
		}},
		{"the end was requested before the handling", func(controlledSource) controlledSource {
			// Requests 1 and 2 precede the handlings 2 and 3.
			return recorded([]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "ENGINE_START", "NEW_HEAD", "ENGINE_STOP", "NODE_STOP"},
				[]string{"start", "failed"},
				[]handled{
					{1, "stop", 2, 3, true, false, false, false},
					{2, "none", 0, 0, false, false, false, false},
					{1, "start", 3, 4, false, true, false, false},
				})
		}},
		{"a no-call handling repeats", func(controlledSource) controlledSource {
			return recorded([]string{"NODE_START", "ENGINE_START", "ENGINE_STOP", "NEW_HEAD", "ENGINE_START", "ENGINE_STOP", "NODE_STOP"},
				[]string{"start", "done", "start", "done"},
				[]handled{
					{1, "stop", 2, 3, true, false, false, false},
					{2, "start", 4, 5, false, true, false, true},
					{3, "none", 0, 0, true, true, true, true},
					{3, "none", 0, 0, true, true, true, true},
					{4, "none", 0, 0, true, true, true, true},
				})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { requireNoDecision(t, judge(t, inputs(t, tc.edit(startDuringFirstSync())))) })
	}
}

// A node's declarations count only for the run that made them: an option
// declared in one run does not hide the failure of another run, whichever
// comes first.
func TestSyncFailureCountsTheDeclarationsOfItsRun(t *testing.T) {
	for _, declaredFirst := range []bool{true, false} {
		in := &check.Inputs{Given: map[check.Kind]bool{check.Events: true, check.Frames: true, check.SyncObservations: true}}
		root := t.TempDir()
		var paths []string
		for i, declared := range []bool{declaredFirst, !declaredFirst} {
			s, run := startDuringFirstSync(), "run:"+strconv.Itoa(i)
			if declared {
				s.events[0]["improvements"] = []row{{"name": "limit_first_sync_stop", "source": "node"}}
			}
			for _, rows := range [][]row{s.events, s.frames, s.typed[:1]} {
				for _, r := range rows {
					r["run"] = run
				}
			}
			one := inputs(t, s)
			in.Frames = append(in.Frames, one.Frames...)
			in.SyncObservations = append(in.SyncObservations, one.SyncObservations...)
			paths = append(paths, filepath.Join(root, strconv.Itoa(i)+".jsonl"))
			writeRows(t, paths[i], s.events)
		}
		var err error
		if in.Events, err = events.Load(paths); err != nil {
			t.Fatal(err)
		}
		undeclared := "sync:run:1:"
		if !declaredFirst {
			undeclared = "sync:run:0:"
		}
		failed, undecided := 0, 0
		for _, i := range check.Run(context.Background(), in, map[string]bool{requirement: true}).Instances[requirement] {
			switch {
			case i.Verdict == verdict.Fail && strings.HasPrefix(i.Key, undeclared):
				failed++
			case i.Reason == verdict.NotInBuild && !strings.HasPrefix(i.Key, undeclared):
				undecided++
			case i.Verdict != verdict.CannotDecide || i.Reason == verdict.NotInBuild:
				t.Errorf("declared first %v: %+v", declaredFirst, i)
			}
		}
		if failed != 1 || undecided != 1 {
			t.Errorf("declared first %v: %d failures of the run without the option and %d undecided of the run with it, want 1 and 1", declaredFirst, failed, undecided)
		}
	}
}
