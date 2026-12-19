package justify

import (
	"math/big"
	"testing"
)

func TestIsJustified(t *testing.T) {
	b, b2 := [32]byte{1}, [32]byte{2}
	src := func(i byte) [20]byte { return [20]byte{i} }
	v := func(seq, round int64) View { return View{big.NewInt(seq), big.NewInt(round)} }
	nilRC := func(i byte, view View) RoundChange { return RoundChange{Source: src(i), View: view} }
	prepRC := func(i byte, view View, pr int64, d [32]byte) RoundChange {
		return RoundChange{Source: src(i), View: view, PreparedRound: big.NewInt(pr), PreparedDigest: d}
	}
	prep := func(i byte, view View, d [32]byte) Prepare { return Prepare{Source: src(i), View: view, Digest: d} }
	t10, t20 := v(10, 1), v(10, 2)
	cases := []struct {
		name     string
		target   View
		proposal [32]byte
		rcs      []RoundChange
		ps       []Prepare
		q        uint64
		want     bool
	}{
		{"three nil ROUND-CHANGEs", t10, b, []RoundChange{nilRC(0, t10), nilRC(1, t10), nilRC(2, t10)}, nil, 3, true},
		{"too few ROUND-CHANGEs", t10, b, []RoundChange{nilRC(0, t10), nilRC(1, t10)}, nil, 3, false},
		{"duplicate source counted once", t10, b, []RoundChange{nilRC(0, t10), nilRC(0, t10), nilRC(1, t10)}, nil, 3, false},
		{"first of a source kept", t10, b, []RoundChange{nilRC(0, t10), nilRC(0, v(10, 2)), nilRC(1, t10), nilRC(2, t10)}, nil, 3, true},
		{"stale round", t10, b, []RoundChange{nilRC(0, t10), nilRC(1, t10), nilRC(2, v(10, 0))}, nil, 3, false},
		{"prepared round 0 with the zero digest is nil", t10, b, []RoundChange{prepRC(0, t10, 0, [32]byte{}), nilRC(1, t10), nilRC(2, t10)}, nil, 3, true},
		{"nil round with a digest is not nil", t10, b, []RoundChange{{Source: src(0), View: t10, PreparedDigest: b}, nilRC(1, t10), nilRC(2, t10)}, nil, 3, false},
		{"prepared and matching", t10, b, []RoundChange{prepRC(0, t10, 0, b), nilRC(1, t10), nilRC(2, t10)},
			[]Prepare{prep(0, v(10, 0), b), prep(1, v(10, 0), b), prep(2, v(10, 0), b)}, 3, true},
		{"no ROUND-CHANGE carries the prepared pair", t10, b, []RoundChange{nilRC(0, t10), nilRC(1, t10), nilRC(2, t10)},
			[]Prepare{prep(0, v(10, 0), b), prep(1, v(10, 0), b), prep(2, v(10, 0), b)}, 3, false},
		{"PREPAREs below quorum", t10, b, []RoundChange{prepRC(0, t10, 0, b), nilRC(1, t10), nilRC(2, t10)},
			[]Prepare{prep(0, v(10, 0), b), prep(1, v(10, 0), b)}, 3, false},
		{"PREPAREs of mixed rounds", t10, b, []RoundChange{prepRC(0, t10, 0, b), nilRC(1, t10), nilRC(2, t10)},
			[]Prepare{prep(0, v(10, 0), b), prep(1, v(10, 0), b), prep(2, v(10, 1), b)}, 3, false},
		{"PREPAREs for another block", t10, b, []RoundChange{prepRC(0, t10, 0, b), nilRC(1, t10), nilRC(2, t10)},
			[]Prepare{prep(0, v(10, 0), b2), prep(1, v(10, 0), b2), prep(2, v(10, 0), b2)}, 3, false},
		{"a higher prepared round is not counted", t20, b, []RoundChange{prepRC(0, t20, 0, b), prepRC(1, t20, 1, b2), nilRC(2, v(10, 2))},
			[]Prepare{prep(0, v(10, 0), b), prep(1, v(10, 0), b), prep(2, v(10, 0), b)}, 3, false},
		{"the highest prepared round", t20, b2, []RoundChange{prepRC(0, t20, 0, b), prepRC(1, t20, 1, b2), nilRC(2, v(10, 2))},
			[]Prepare{prep(0, v(10, 1), b2), prep(1, v(10, 1), b2), prep(2, v(10, 1), b2)}, 3, true},
	}
	for _, c := range cases {
		if got := IsJustified(c.proposal, c.target, c.rcs, c.ps, c.q); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
