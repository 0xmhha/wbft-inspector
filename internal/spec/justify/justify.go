// Package justify implements is_justified of wbft-spec A-05 §11.6
// (WBFT-SM-061): whether the ROUND-CHANGEs and PREPAREs a PRE-PREPARE of
// round > 0 carries justify its proposal for a view. It reads decoded
// message fields; recovering their sources is the caller's.
package justify

import "math/big"

// View is a (sequence, round) pair.
type View struct {
	Sequence, Round *big.Int
}

// RoundChange is the part of a ROUND-CHANGE that is_justified reads.
// PreparedRound is nil for a ROUND-CHANGE without a prepared round.
type RoundChange struct {
	Source         [20]byte
	View           View
	PreparedRound  *big.Int
	PreparedDigest [32]byte
}

// Prepare is the part of a PREPARE that is_justified reads.
type Prepare struct {
	Source [20]byte
	View   View
	Digest [32]byte
}

// IsJustified is is_justified(proposal, target, round_changes, prepares, Q)
// with the steps of WBFT-SM-061 in their order. proposal is
// block_hash(proposal).
func IsJustified(proposal [32]byte, target View, roundChanges []RoundChange, prepares []Prepare, q uint64) bool {
	rcs := dedup(roundChanges, func(rc RoundChange) [20]byte { return rc.Source }) // 1
	ps := dedup(prepares, func(p Prepare) [20]byte { return p.Source })
	if uint64(len(rcs)) < q { // 2
		return false
	}
	for _, rc := range rcs { // 3
		if rc.View.Sequence.Cmp(target.Sequence) != 0 || rc.View.Round.Cmp(target.Round) != 0 {
			return false
		}
	}
	if len(ps) != 0 && uint64(len(ps)) < q { // 4
		return false
	}
	var preparedRound *big.Int
	if len(ps) > 0 { // 5
		preparedRound = ps[0].View.Round
		for _, p := range ps {
			if p.View.Round.Cmp(preparedRound) != 0 || p.Digest != proposal {
				return false
			}
		}
	}
	if preparedRound == nil { // 6
		nilCount := uint64(0)
		for _, rc := range rcs {
			if (rc.PreparedRound == nil || rc.PreparedRound.Sign() == 0) && rc.PreparedDigest == [32]byte{} {
				nilCount++
				if nilCount == q {
					return true
				}
			}
		}
		return false
	}
	lowerOrEqual, hasMatch := uint64(0), false // 7
	for _, rc := range rcs {
		if rc.PreparedRound == nil || rc.PreparedRound.Cmp(preparedRound) <= 0 {
			lowerOrEqual++
			if rc.PreparedRound != nil && rc.PreparedRound.Cmp(preparedRound) == 0 && rc.PreparedDigest == proposal {
				hasMatch = true
			}
			if lowerOrEqual >= q && hasMatch {
				return true
			}
		}
	}
	return false
}

// dedup keeps the first message of each source (step 1).
func dedup[M any](ms []M, source func(M) [20]byte) []M {
	seen := map[[20]byte]bool{}
	var out []M
	for _, m := range ms {
		if s := source(m); !seen[s] {
			seen[s] = true
			out = append(out, m)
		}
	}
	return out
}
