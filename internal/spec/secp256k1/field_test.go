package secp256k1

import (
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/0xmhha/wbft-inspector/internal/spec/keccak"
)

// TestField compares the arithmetic of field with math/big, for values with
// long carries and for random ones.
func TestField(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var vs []*big.Int
	for _, s := range []string{"0", "1", "7", "1000003d0", "1000003d1", "1000003d2", "ffffffffffffffff", "10000000000000000", "ffffffffffffffffffffffffffffffff",
		"ffffffffffffffffffffffffffffffff00000000000000000000000000000000", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff",
		"8000000000000000000000000000000000000000000000000000000000000000", "7fffffffffffffffffffffffffffffffffffffffffffffffffffffff7ffffe17",
		"7fffffffffffffffffffffffffffffffffffffffffffffffffffffff7ffffe18", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2d",
		"fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"} {
		vs = append(vs, new(big.Int).Mod(hexInt(s), p))
	}
	for range 60 {
		vs = append(vs, randomInt(rng, p))
	}
	// A product that is a small number modulo p leaves a carry in the last
	// step of the reduction.
	for _, w := range []int64{1, pc - 1, pc, pc + 1, 5 * pc} {
		for range 4 {
			a := randomInt(rng, p)
			b := new(big.Int).ModInverse(a, p)
			b.Mul(b, big.NewInt(w)).Mod(b, p)
			if got := mul(newField(a), newField(b)); got.big().Cmp(big.NewInt(w)) != 0 {
				t.Fatalf("%x * %x = %x, want %x", a, b, got.big(), w)
			}
		}
	}
	for _, a := range vs {
		if newField(a).big().Cmp(a) != 0 || newField(a).isZero() != (a.Sign() == 0) {
			t.Fatalf("%x: %x", a, newField(a).big())
		}
		for _, b := range vs {
			for name, op := range map[string]struct {
				got  field
				want *big.Int
			}{
				"+": {add(newField(a), newField(b)), new(big.Int).Add(a, b)},
				"-": {sub(newField(a), newField(b)), new(big.Int).Sub(a, b)},
				"*": {mul(newField(a), newField(b)), new(big.Int).Mul(a, b)},
			} {
				if want := op.want.Mod(op.want, p); op.got.big().Cmp(want) != 0 {
					t.Fatalf("%x %s %x = %x, want %x", a, name, b, op.got.big(), want)
				}
			}
		}
	}
}

// randomInt returns a number in [1, below).
func randomInt(rng *rand.Rand, below *big.Int) *big.Int {
	var b [40]byte
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	v := new(big.Int).SetBytes(b[:])
	return v.Add(v.Mod(v, new(big.Int).Sub(below, big.NewInt(1))), big.NewInt(1))
}

// affinePoint is a point of the textbook formulas; nil is infinity.
type affinePoint struct{ x, y *big.Int }

func (a *affinePoint) plus(b *affinePoint) *affinePoint {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	num, den := new(big.Int).Sub(b.y, a.y), new(big.Int).Sub(b.x, a.x)
	if den.Mod(den, p).Sign() == 0 {
		if num.Mod(num, p).Sign() != 0 || a.y.Sign() == 0 {
			return nil
		}
		num, den = new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(a.x, a.x)), new(big.Int).Lsh(a.y, 1)
	}
	l := new(big.Int).Mul(num, new(big.Int).ModInverse(den.Mod(den, p), p))
	x := new(big.Int).Mul(l, l)
	x.Sub(x, a.x).Sub(x, b.x).Mod(x, p)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(y, l).Sub(y, a.y).Mod(y, p)
	return &affinePoint{x, y}
}

func (a *affinePoint) times(k *big.Int) (r *affinePoint) {
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = r.plus(r)
		if k.Bit(i) == 1 {
			r = r.plus(a)
		}
	}
	return r
}

func (a *affinePoint) equal(b point) bool {
	if a == nil || b.isInfinity() {
		return a == nil && b.isInfinity()
	}
	x, y := b.affine()
	return x.Cmp(a.x) == 0 && y.Cmp(a.y) == 0
}

// TestPoints compares the group law with the textbook formulas in affine
// coordinates.
func TestPoints(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	g, bg := point{newField(gx), newField(gy), field{1}}, &affinePoint{gx, gy}
	ks := []*big.Int{new(big.Int), big.NewInt(1), big.NewInt(2), big.NewInt(3), new(big.Int).Sub(n, big.NewInt(1)), n, new(big.Int).Add(n, big.NewInt(1))}
	for range 8 {
		ks = append(ks, randomInt(rng, n))
	}
	for _, k := range ks {
		a, ba := g.times(k), bg.times(k)
		if !ba.equal(a) {
			t.Fatalf("%x·G differs", k)
		}
		for _, l := range ks { // equal, opposite and infinite points among them
			if b, bb := g.times(l), bg.times(l); !ba.plus(bb).equal(a.plus(b)) {
				t.Fatalf("%x·G + %x·G differs", k, l)
			}
		}
	}
}

// TestRecoverSigned recovers the signer of signatures made here.
func TestRecoverSigned(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	g := &affinePoint{gx, gy}
	for i := range 20 {
		key, k := randomInt(rng, n), randomInt(rng, n)
		hash := keccak.Sum256([]byte{byte(i)})
		R, q := g.times(k), g.times(key)
		r := new(big.Int).Mod(R.x, n)
		s := new(big.Int).Mul(r, key)
		s.Add(s, new(big.Int).SetBytes(hash[:])).Mul(s, new(big.Int).ModInverse(k, n)).Mod(s, n)
		var sig [65]byte
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:64])
		sig[64] = byte(R.y.Bit(0))
		var pub [64]byte
		q.x.FillBytes(pub[:32])
		q.y.FillBytes(pub[32:])
		want := keccak.Sum256(pub[:])
		if got, err := Recover(hash, sig[:]); err != nil || got != [20]byte(want[12:]) {
			t.Fatalf("signature %d: %x %v, want %x", i, got, err, want[12:])
		}
	}
}
