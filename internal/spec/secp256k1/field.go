package secp256k1

import (
	"encoding/binary"
	"math/big"
	"math/bits"
)

// field is an element of the base field: an integer below p in four 64-bit
// words, least significant first. A recovery needs thousands of
// multiplications, and these take no memory from the heap.
type field [4]uint64

// p is 2^256 - pc.
const pc = 1<<32 + 977

// newField returns v, which is below p.
func newField(v *big.Int) field {
	var b [32]byte
	v.FillBytes(b[:])
	return field{binary.BigEndian.Uint64(b[24:]), binary.BigEndian.Uint64(b[16:]), binary.BigEndian.Uint64(b[8:]), binary.BigEndian.Uint64(b[:])}
}

func (a field) big() *big.Int {
	var b [32]byte
	for i, w := range a {
		binary.BigEndian.PutUint64(b[24-8*i:], w)
	}
	return new(big.Int).SetBytes(b[:])
}

func (a field) isZero() bool { return a == field{} }

// reduce returns the element of the value carry·2^256 + a, which is below
// 2p.
func (a field) reduce(carry uint64) field {
	// a - p is a + pc modulo 2^256.
	var r field
	var c uint64
	r[0], c = bits.Add64(a[0], pc, 0)
	r[1], c = bits.Add64(a[1], 0, c)
	r[2], c = bits.Add64(a[2], 0, c)
	r[3], c = bits.Add64(a[3], 0, c)
	if carry|c != 0 {
		return r
	}
	return a
}

func add(a, b field) field {
	var r field
	var c uint64
	r[0], c = bits.Add64(a[0], b[0], 0)
	r[1], c = bits.Add64(a[1], b[1], c)
	r[2], c = bits.Add64(a[2], b[2], c)
	r[3], c = bits.Add64(a[3], b[3], c)
	return r.reduce(c)
}

func sub(a, b field) field {
	var r field
	var c uint64
	r[0], c = bits.Sub64(a[0], b[0], 0)
	r[1], c = bits.Sub64(a[1], b[1], c)
	r[2], c = bits.Sub64(a[2], b[2], c)
	r[3], c = bits.Sub64(a[3], b[3], c)
	if c != 0 { // add p, which is to subtract pc modulo 2^256
		r[0], c = bits.Sub64(r[0], pc, 0)
		r[1], c = bits.Sub64(r[1], 0, c)
		r[2], c = bits.Sub64(r[2], 0, c)
		r[3], _ = bits.Sub64(r[3], 0, c)
	}
	return r
}

func mul(a, b field) field {
	// The product has eight words.
	var t [8]uint64
	for i, x := range a {
		var carry uint64
		for j, y := range b {
			hi, lo := bits.Mul64(x, y)
			var c uint64
			lo, c = bits.Add64(lo, t[i+j], 0)
			hi += c
			lo, c = bits.Add64(lo, carry, 0)
			hi += c
			t[i+j], carry = lo, hi
		}
		t[i+4] = carry
	}
	// 2^256 is pc modulo p: the upper half times pc goes to the lower half,
	// and the rest above 2^256 (below 2^34) once more.
	var r field
	var carry uint64
	for i := range r {
		hi, lo := bits.Mul64(t[i+4], pc)
		var c uint64
		lo, c = bits.Add64(lo, t[i], 0)
		hi += c
		lo, c = bits.Add64(lo, carry, 0)
		hi += c
		r[i], carry = lo, hi
	}
	hi, lo := bits.Mul64(carry, pc)
	var c uint64
	r[0], c = bits.Add64(r[0], lo, 0)
	r[1], c = bits.Add64(r[1], hi, c)
	r[2], c = bits.Add64(r[2], 0, c)
	r[3], c = bits.Add64(r[3], 0, c)
	return r.reduce(c)
}
