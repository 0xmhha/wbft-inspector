package validators

import (
	"math"
	"testing"
)

// TestQuorumTable is the table of wbft-spec A-04 §2.2.
func TestQuorumTable(t *testing.T) {
	q := []uint64{1, 1, 2, 3, 3, 4, 5, 5, 6, 7, 7, 8, 9, 9, 10, 11, 11, 12, 13, 13, 14, 15, 15}
	f1 := []uint64{0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 6, 6, 6, 7, 7, 7, 8}
	for n := range q {
		if got := QuorumSize(uint64(n)); got != q[n] {
			t.Errorf("quorum_size(%d) = %d, want %d", n, got, q[n])
		}
		if got := FPlusOneThreshold(uint64(n)); got != f1[n] {
			t.Errorf("f_plus_one_threshold(%d) = %d, want %d", n, got, f1[n])
		}
	}
	if got := math.Float64bits(FValue(0)); got != 0xbfd5555555555555 {
		t.Errorf("f_value(0) bits %#x, want 0xbfd5555555555555", got)
	}
}

// TestQuorumIntegerForm: WBFT-VAL-002 says quorum_size(n) = 2n/3 + 1 below
// 3·2^50 + 3 and is one smaller at that size.
func TestQuorumIntegerForm(t *testing.T) {
	for n := uint64(1); n < 200_000; n++ {
		if QuorumSize(n) != 2*n/3+1 {
			t.Fatalf("quorum_size(%d) = %d, want %d", n, QuorumSize(n), 2*n/3+1)
		}
	}
	n := uint64(3)<<50 + 3
	if QuorumSize(n) != 2*n/3 {
		t.Errorf("quorum_size(3·2^50 + 3) = %d, want %d", QuorumSize(n), 2*n/3)
	}
	if QuorumSize(n-1) != 2*(n-1)/3+1 {
		t.Errorf("quorum_size(3·2^50 + 2) = %d, want %d", QuorumSize(n-1), 2*(n-1)/3+1)
	}
}

func TestCalcProposer(t *testing.T) {
	four := []string{
		"0x0000000000000000000000000000000000001000", "0x0000000000000000000000000000000000001001",
		"0x0000000000000000000000000000000000001002", "0x0000000000000000000000000000000000001003",
	}
	other := "0x0000000000000000000000000000000000001009"
	cases := []struct {
		name   string
		set    []string
		last   string
		round  uint64
		policy uint64
		want   int
	}{
		{"empty set", nil, four[1], 0, 0, -1},
		{"round robin, last at 1, round 0", four, four[1], 0, 0, 2},
		{"round robin, last at 3, round 5", four, four[3], 5, 0, 1},
		{"sticky, last at 1, round 0", four, four[1], 0, Sticky, 1},
		{"sticky, last not a member, round 2", four, other, 2, Sticky, 2},
		{"round robin, last not a member, round 2", four, other, 2, 0, 3},
		{"policy 7 rotates as round robin", four, four[3], 5, 7, 1},
		{"zero last proposer, round 5", four, ZeroAddress, 5, 0, 1},
		{"zero last proposer, sticky, round 5", four, ZeroAddress, 5, Sticky, 1},
		{"seed wraps modulo 2^64", four[:3], four[2], math.MaxUint64, 0, 2},
	}
	for _, c := range cases {
		if got := CalcProposer(c.set, c.last, c.round, c.policy); got != c.want {
			t.Errorf("%s: index %d, want %d", c.name, got, c.want)
		}
	}
}
