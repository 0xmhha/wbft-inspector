package header

import (
	"encoding/hex"
	"testing"
)

// TestHashWithRoundAndSealData: the worked example H of wbft-spec A-02
// §8.4 (the vector header), and H with an undecodable extra
// (WBFT-CRYPTO-044).
func TestHashWithRoundAndSealData(t *testing.T) {
	f := vectorHeader(t)
	h, err := Decode(encode(f, nil))
	if err != nil {
		t.Fatal(err)
	}
	hexOf := func(b [32]byte) string { return hex.EncodeToString(b[:]) }
	if got, want := h.Hash(), "0x6284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1e"; got != want {
		t.Errorf("block_hash(H) = %s, want %s", got, want)
	}
	for _, c := range []struct {
		round uint32
		want  string
	}{
		{0, "6284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1e"},
		{1, "12fbf50df755a39e84a982f2cee1ad16ca800ee1e7a74f980cc7948b6d515752"},
		{2, "9493c5c1781d9d10df8b95545bc4272ad33a6c30b0b5319eade35b513dcf2d4e"},
	} {
		if got := hexOf(h.HashWithRound(c.round)); got != c.want {
			t.Errorf("hash_with_round(H, %d) = %s, want %s", c.round, got, c.want)
		}
	}
	for _, c := range []struct {
		round uint32
		typ   byte
		want  string
	}{
		{0, PrepareSeal, "9634606e7f65a734cd97a24d8a6458383e38f5e5c9b679864b15d0db09b94391"},
		{0, CommitSeal, "087eccbdf4ac7846d8255e2d0ef5e6e5f0b344fef86c625e12b9ba123eb3ee50"},
		{2, PrepareSeal, "5e2e30b10f096d24641da9829661c6df27738aab23b7071206bcb845c2691152"},
		{2, CommitSeal, "364771f56f2ddcf3f80b9f9fdc5085a3d3f8cbc23c80578e5be1543c2aab2e17"},
	} {
		if got := hexOf(h.SealData(c.round, c.typ)); got != c.want {
			t.Errorf("seal_data(H, %d, %d) = %s, want %s", c.round, c.typ, got, c.want)
		}
	}

	// A trailing byte makes the extra undecodable: hash_with_round is
	// keccak256(0xc0) whatever the round.
	bad, err := Decode(encode(f, map[int][]byte{fExtra: bytesItem(append(append([]byte{}, f[fExtra].Content...), 0))}))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []uint32{0, 7} {
		if got, want := hexOf(bad.HashWithRound(r)), "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"; got != want {
			t.Errorf("hash_with_round(undecodable, %d) = %s, want keccak256(0xc0) %s", r, got, want)
		}
	}
	if got, want := hexOf(bad.SealData(0, PrepareSeal)), "f3aac67c5fc8b34464e4fe705b4570279ead9d482adf0d2c875a970920027699"; got != want {
		t.Errorf("seal_data(undecodable, 0, PREPARE_SEAL) = %s, want %s", got, want)
	}
}
