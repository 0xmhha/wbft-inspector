// Package validators implements the validator-set arithmetic of wbft-spec
// A-04 that the checkers recompute: the fault threshold and quorum of a set
// of n validators (§2) and the proposer of a view (§5). A set is the
// ordered list of its addresses, lowercase 0x-prefixed hex, in the order of
// the epoch info that records it.
package validators

import (
	"math"
	"strings"
)

// Sticky is the id of the Sticky proposer policy (A-04 §5); RoundRobin and
// every other id rotate one further.
const Sticky = 1

// ZeroAddress is the last proposer of sequence 1 (WBFT-PROP-002).
var ZeroAddress = "0x" + strings.Repeat("0", 40)

// FValue is f_value(n) of A-04 §2.1 (WBFT-VAL-001): float64(n - 1) / 3 in
// binary64, where n - 1 is a signed integer, so n = 0 gives -1/3.
func FValue(n uint64) float64 {
	if n == 0 {
		return float64(-1) / float64(3)
	}
	return float64(n-1) / float64(3)
}

// QuorumSize is quorum_size(n) of A-04 §2.1 (WBFT-VAL-002): the ceiling of
// the binary64 difference float64(n) - f_value(n). For every n below
// 3·2^50 + 3 it equals (2n) / 3 + 1.
func QuorumSize(n uint64) uint64 {
	return uint64(math.Ceil(float64(n) - FValue(n)))
}

// FPlusOneThreshold is f_plus_one_threshold(n) of A-04 §2.1 (WBFT-VAL-003):
// (n - 1) // 3 + 1 with floor division, 0 for n = 0.
func FPlusOneThreshold(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	return (n-1)/3 + 1
}

// IndexOf is index_of of A-04 §5.1: the position of the first entry with
// address a, or -1.
func IndexOf(addresses []string, a string) int {
	for k, v := range addresses {
		if v == a {
			return k
		}
	}
	return -1
}

// CalcProposer is calc_proposer(vs, last, round, policy) of A-04 §5.1
// (WBFT-PROP-003, WBFT-PROP-004): the index of the proposer in addresses,
// or -1 for an empty set. A last proposer that is not a member counts as
// offset 0 (WBFT-PROP-006); the seed wraps modulo 2^64.
func CalcProposer(addresses []string, last string, round, policy uint64) int {
	size := uint64(len(addresses))
	if size == 0 {
		return -1
	}
	seed := round
	if last != ZeroAddress {
		seed += uint64(max(IndexOf(addresses, last), 0))
		if policy != Sticky {
			seed++
		}
	}
	return int(seed % size)
}
