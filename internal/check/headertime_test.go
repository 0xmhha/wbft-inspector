package check_test

import (
	"encoding/json"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// insertNew inserts a new record of the fixture's node and run after the
// record after.
func insertNew(t *testing.T, recs []rec, after string, r rec) []rec {
	t.Helper()
	base := recs[index(t, recs, after)]
	// A seq of its own until outcomeOfFiles numbers the records.
	n := rec{"v": json.Number("1"), "node": base["node"], "run": base["run"], "seq": json.Number(jsonInt(900000 + len(recs)))}
	for k, v := range r {
		n[k] = v
	}
	i := index(t, recs, after) + 1
	return append(recs[:i:i], append([]rec{n}, recs[i:]...)...)
}

// Wall-clock and monotonic times of the fixture: second 1700000000 is
// 22:13:20 and monotonic time 0.
const (
	block4Hash = "0xba2c4303e69069e57b7c6578f71ef18484286d2d67fd2717fe1ceae6732ac430"
	block5Hash = "0x23d9b14244a004672a9909430d4eba97ab14bae77451c8effffa0dcfb5f888b6"
)

// withBuild adds to the fixture the build records a node writes for its
// own proposal of block 5 (time 1700000017, parent block 4 of time
// 1700000016, block period 1 s): the handover of the round-0 build request
// and the build's start and submission at the given wall-clock times
// (seconds after 22:13:36, as "37.000").
func withBuild(t *testing.T, recs []rec, start, finish string, startMono, finishMono string) []rec {
	t.Helper()
	view := map[string]any{"seq": "5", "round": "0"}
	recs = insertNew(t, recs, "97", rec{"t_wall": "2023-11-14T22:13:36.157Z", "t_mono_ns": json.Number("16157000000"),
		"kind": "BUILD_HANDOVER", "view": view, "build_id": "build-1", "number": "5", "wait_ns": "843000000", "parent": block4Hash})
	recs = insertNew(t, recs, "102", rec{"t_wall": "2023-11-14T22:13:" + finish + "Z", "t_mono_ns": json.Number(finishMono),
		"kind": "BUILD_FINISHED", "view": view, "build_id": "build-1", "number": "5", "status": "submitted", "hash": block5Hash})
	return insertNew(t, recs, "102", rec{"t_wall": "2023-11-14T22:13:" + start + "Z", "t_mono_ns": json.Number(startMono),
		"kind": "BUILD_STARTED", "view": view, "build_id": "build-1", "number": "5"})
}

// TestHeaderTime decides WBFT-TIMER-042 from a node's build records and the
// header times of the proposals the nodes accepted.
func TestHeaderTime(t *testing.T) {
	const req = "WBFT-TIMER-042"
	t.Run("a build at second Time(parent) + BP", func(t *testing.T) {
		res := decide(t, withBuild(t, loadRecs(t, "round-changes.jsonl"), "37.000", "37.002", "17000000000", "17002000000"))
		wantVerdict(t, res, verdict.Pass, req)
		if res[req].Instances != 1 {
			t.Errorf("%d instances, want the one build", res[req].Instances)
		}
	})
	t.Run("without build records there is no instance", func(t *testing.T) {
		res := decide(t, loadRecs(t, "round-changes.jsonl"))
		if res[req].Instances != 0 {
			t.Errorf("%d instances, want none", res[req].Instances)
		}
	})
	t.Run("a build two seconds late keeps Time(parent) + BP", func(t *testing.T) {
		// Prepared in second 1700000019, the header must carry that second.
		r := withBuild(t, loadRecs(t, "round-changes.jsonl"), "39.000", "39.002", "19000000000", "19002000000")
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("a header time below Time(parent) + BP", func(t *testing.T) {
		r := withBuild(t, loadRecs(t, "round-changes.jsonl"), "37.000", "37.002", "17000000000", "17002000000")
		for _, x := range r {
			if x["kind"] == "PREPREPARE_ACCEPT" && x["digest"] == block5Hash {
				x["block_time"] = json.Number("1700000016")
			}
		}
		wantVerdict(t, decide(t, r), verdict.Fail, req)
	})
	t.Run("a build start within the margin of the next second", func(t *testing.T) {
		// The fixture's margin is 100 ms: a start 50 ms into the next
		// second cannot be told from one before it.
		r := withBuild(t, loadRecs(t, "round-changes.jsonl"), "38.050", "38.060", "18050000000", "18060000000")
		wantVerdict(t, decide(t, r), verdict.CannotDecide, req)
	})
	t.Run("no accepted proposal of the parent", func(t *testing.T) {
		r := withBuild(t, loadRecs(t, "round-changes.jsonl"), "37.000", "37.002", "17000000000", "17002000000")
		for _, x := range r {
			if x["kind"] == "PREPREPARE_ACCEPT" && x["digest"] == block4Hash {
				x["digest"] = "0x" + "11" + block4Hash[4:]
			}
		}
		res := decide(t, r)
		if res[req].Verdict != verdict.CannotDecide || res[req].Reason != verdict.MissingData {
			t.Errorf("verdict %s %s, want CANNOT_DECIDE MISSING_DATA", res[req].Verdict, res[req].Reason)
		}
	})
}
