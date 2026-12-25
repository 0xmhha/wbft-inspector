package check_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// setClock sets the node's wall clock by the given milliseconds before the
// record from: that record and all after it carry the new clock.
func setClock(t *testing.T, recs []rec, from string, ms int) []rec {
	t.Helper()
	for _, r := range recs[index(t, recs, from):] {
		at, err := time.Parse(time.RFC3339Nano, r["t_wall"].(string))
		if err != nil {
			t.Fatal(err)
		}
		r["t_wall"] = at.Add(time.Duration(ms) * time.Millisecond).Format(time.RFC3339Nano)
	}
	return recs
}

// buildRecord returns the seq of the node's build record of the given kind.
func buildRecord(t *testing.T, recs []rec, kind string) string {
	t.Helper()
	for _, r := range recs {
		if r["kind"] == kind {
			return seqOf(r)
		}
	}
	t.Fatalf("no %s record", kind)
	return ""
}

// TestWallClockSet: the wall clock of a node is set while the node waits or
// works. A record that contradicts the clock is a failure only when it
// contradicts what the clock showed before it was set and after.
func TestWallClockSet(t *testing.T) {
	fixture := func(t *testing.T) []rec { return loadRecs(t, "round-changes.jsonl") }
	// The node enters (5, 0) in step 36 at 22:13:36.157, waits 843 ms and
	// proposes block 5 (record 104) at 22:13:37.002, not before 22:13:37. The
	// builds for rounds 2 and 3 of height 4 are left out (WBFT-TIMER-043).
	proposal := func(t *testing.T) []rec { return remove(t, fixture(t), "14", "35") }
	// A build of block 5 whose header has the given time.
	build := func(t *testing.T, start, finish, startMono, finishMono, headerTime string) []rec {
		r := withBuild(t, fixture(t), start, finish, startMono, finishMono)
		for _, x := range r {
			if x["kind"] == "PREPREPARE_ACCEPT" && x["digest"] == block5Hash {
				x["block_time"] = json.Number(headerTime)
			}
		}
		return r
	}
	const (
		pass  = "PASS"
		fail  = "FAIL"
		clock = "CANNOT_DECIDE CLOCK_UNCERTAINTY"
	)
	for _, tt := range []struct {
		name string
		req  string
		is   string // part of the message of the instance
		recs func(t *testing.T) []rec
		want string
	}{
		{"set back while the proposer waits", "WBFT-TIMER-043", "PRE-PREPARE of (5, 0)", func(t *testing.T) []rec {
			return setClock(t, proposal(t), "103", -2000)
		}, clock},
		{"set back before the proposer began to wait", "WBFT-TIMER-043", "PRE-PREPARE of (5, 0)", func(t *testing.T) []rec {
			return setClock(t, proposal(t), "95", -2000)
		}, fail},
		{"set back while the proposer waits, but the proposal is early on both clocks", "WBFT-TIMER-043", "PRE-PREPARE of (5, 0)", func(t *testing.T) []rec {
			r := setClock(t, proposal(t), "103", -2000)
			return set(t, set(t, r, "104", "t_wall", "2023-11-14T22:13:34.500Z"), "104", "t_mono_ns", json.Number("16500000000"))
		}, fail},
		{"set forward while the proposer waits, but the proposal is early on both clocks", "WBFT-TIMER-043", "PRE-PREPARE of (5, 0)", func(t *testing.T) []rec {
			r := setClock(t, proposal(t), "103", 150)
			return set(t, set(t, r, "104", "t_wall", "2023-11-14T22:13:36.450Z"), "104", "t_mono_ns", json.Number("16300000000"))
		}, fail},
		{"moved by no more than the margin", "WBFT-TIMER-043", "PRE-PREPARE of (5, 0)", func(t *testing.T) []rec {
			r := setClock(t, proposal(t), "103", -100)
			return set(t, set(t, r, "104", "t_wall", "2023-11-14T22:13:36.750Z"), "104", "t_mono_ns", json.Number("16850000000"))
		}, fail},

		{"set back during a build, header time of the clock before", "WBFT-TIMER-042", "block 5:", func(t *testing.T) []rec {
			r := build(t, "39.000", "39.002", "19000000000", "19002000000", "1700000019")
			return setClock(t, r, buildRecord(t, r, "BUILD_FINISHED"), -2000)
		}, pass},
		{"set back during a build, header time of the clock after", "WBFT-TIMER-042", "block 5:", func(t *testing.T) []rec {
			r := build(t, "40.000", "40.002", "20000000000", "20002000000", "1700000018")
			return setClock(t, r, buildRecord(t, r, "BUILD_FINISHED"), -2000)
		}, pass},
		{"set forward during a build, header time of neither clock", "WBFT-TIMER-042", "block 5:", func(t *testing.T) []rec {
			r := build(t, "37.200", "37.202", "17200000000", "17202000000", "1700000018")
			return setClock(t, r, buildRecord(t, r, "BUILD_FINISHED"), 2000)
		}, fail},
		{"set back during a build, header time near a second of the clock before", "WBFT-TIMER-042", "block 5:", func(t *testing.T) []rec {
			r := build(t, "38.050", "38.052", "18050000000", "18052000000", "1700000017")
			return setClock(t, r, buildRecord(t, r, "BUILD_FINISHED"), -1000)
		}, pass},
		{"set back during a build, header time near a second of the clock after", "WBFT-TIMER-042", "block 5:", func(t *testing.T) []rec {
			r := build(t, "41.950", "41.952", "21950000000", "21952000000", "1700000020")
			return setClock(t, r, buildRecord(t, r, "BUILD_FINISHED"), -2000)
		}, clock},

		{"set back before the wait is computed", "WBFT-TIMER-040", "entered (5, 0)", func(t *testing.T) []rec {
			return setClock(t, set(t, fixture(t), roundZeroBuild(t, fixture(t), "5"), "wait_ms", json.Number("2843")), "100", -2000)
		}, clock},
		{"set back after the wait was computed", "WBFT-TIMER-040", "entered (5, 0)", func(t *testing.T) []rec {
			return setClock(t, fixture(t), "100", -2000)
		}, pass},
		{"a wait of neither clock", "WBFT-TIMER-040", "entered (5, 0)", func(t *testing.T) []rec {
			return setClock(t, set(t, fixture(t), roundZeroBuild(t, fixture(t), "5"), "wait_ms", json.Number("1843")), "100", -2000)
		}, fail},

		{"set forward before an acceptance reads it", "WBFT-TIMER-030", "PRE-PREPARE of (6, 0)", func(t *testing.T) []rec {
			r := set(t, fixture(t), "151", "block_time", json.Number("1700000020"))
			return setClock(t, r, nextStep(t, r, "151"), 2000)
		}, clock},
		{"accepted a proposal that is in the future on both clocks", "WBFT-TIMER-030", "PRE-PREPARE of (6, 0)", func(t *testing.T) []rec {
			r := set(t, fixture(t), "151", "block_time", json.Number("1700000021"))
			return setClock(t, r, nextStep(t, r, "151"), 2000)
		}, fail},
		{"set back before a deferral reads it", "WBFT-TIMER-030", "deferred the proposal", func(t *testing.T) []rec {
			r := deferral(t, "38.005", "18005000000", 1995, block6Hash)
			return setClock(t, r, "148", -2000)
		}, clock},
		{"deferred a proposal that is in the future on neither clock", "WBFT-TIMER-030", "deferred the proposal", func(t *testing.T) []rec {
			r := deferral(t, "38.005", "18005000000", 0, block6Hash)
			return setClock(t, r, "148", 2000)
		}, fail},
		{"a deferral of a duration of neither clock", "WBFT-TIMER-030", "deferred the proposal", func(t *testing.T) []rec {
			r := deferral(t, "37.500", "17500000000", 1500, block6Hash)
			return setClock(t, r, "148", -2000)
		}, fail},
	} {
		t.Run(tt.req+" "+tt.name, func(t *testing.T) {
			var got []string
			for _, i := range outcome(t, tt.recs(t)).Instances[tt.req] {
				if strings.Contains(i.Message, tt.is) {
					got = append(got, strings.TrimSpace(string(i.Verdict)+" "+string(i.Reason)))
					if named := strings.Contains(i.Message, "clock was set"); named != (tt.want == clock) {
						t.Errorf("the message says that the clock was set: %v: %s", named, i.Message)
					}
				}
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Errorf("%v, want one %s", got, tt.want)
			}
		})
	}
}

// nextStep returns the seq of the first record after the step of record seq.
func nextStep(t *testing.T, recs []rec, seq string) string {
	t.Helper()
	i := index(t, recs, seq)
	for _, r := range recs[i:] {
		if r["t_mono_ns"] != recs[i]["t_mono_ns"] {
			return seqOf(r)
		}
	}
	t.Fatalf("no record after the step of record %s", seq)
	return ""
}
