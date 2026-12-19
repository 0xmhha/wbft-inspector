package message

import (
	"errors"
	"fmt"

	"github.com/0xmhha/wbft-inspector/internal/spec/keccak"
	"github.com/0xmhha/wbft-inspector/internal/spec/rlp"
	"github.com/0xmhha/wbft-inspector/internal/spec/secp256k1"
)

// HasPreparedPair reports whether a ROUND-CHANGE carries a prepared pair:
// a prepared round and a prepared digest that is not 32 zero bytes
// (WBFT-MSG-030; an encoder writes prepared = [] otherwise). A decoded
// prepared = [0, 0x00..00] has a prepared round but no pair.
func (m *Message) HasPreparedPair() bool {
	return m.Code == CodeRoundChange && m.PreparedRound != nil && m.Digest != [32]byte{}
}

// RoundChangeBody is what a ROUND-CHANGE carries after its signed payload
// (A-03 §8.4): the prepared block and the justification PREPAREs, as sent.
// It is read without any check of their content: whether they match the
// prepared pair is what the checkers decide.
type RoundChangeBody struct {
	// PreparedBlock is the RLP of the prepared block ([header,
	// transactions, uncles, ...]) and PreparedHeader the RLP of its
	// header; both are nil when the block is absent (WBFT-MSG-032 step 4:
	// the empty string, the empty list or a single byte 0x00 .. 0x7f).
	PreparedBlock, PreparedHeader []byte
	// Justification is the RLP of each justification PREPARE, nil when the
	// justification is absent (step 5).
	Justification [][]byte
}

// DecodeRoundChangeBody reads the prepared block and the justification of
// a ROUND-CHANGE payload. It fails when the payload is not a three-item
// list, when a present block is not a list whose first item is a header
// list, and when a present justification is not a list.
func DecodeRoundChangeBody(payload []byte) (*RoundChangeBody, error) {
	outer, err := rlp.Items(payload)
	if err != nil {
		return nil, err
	}
	if len(outer) != 3 {
		return nil, fmt.Errorf("message: round change of %d items, want 3", len(outer))
	}
	b := &RoundChangeBody{}
	if !absent(outer[1]) {
		block, err := outer[1].Items()
		if err != nil || len(block) == 0 || !block[0].List {
			return nil, errors.New("message: prepared block is not a block")
		}
		b.PreparedBlock, b.PreparedHeader = outer[1].Raw, block[0].Raw
	}
	if !absent(outer[2]) {
		items, err := outer[2].Items()
		if err != nil {
			return nil, fmt.Errorf("message: justification: %w", err)
		}
		for _, it := range items {
			b.Justification = append(b.Justification, it.Raw)
		}
	}
	return b, nil
}

// absent is the empty item of WBFT-MSG-032 steps 4 and 5.
func absent(it rlp.Item) bool {
	return len(it.Content) == 0 || !it.List && len(it.Raw) == 1
}

// RoundChangeItem is one ROUND-CHANGE of a PRE-PREPARE's justification, a
// SignedRoundChangePayload [rc_payload, signature] (WBFT-MSG-034).
type RoundChangeItem struct {
	// Raw is the RLP of the item as sent.
	Raw []byte
	// Message holds the view and the prepared pair of the item and, when
	// Err is nil, its signer, recovered from the legacy signing payload
	// rlp([0x15, rc_payload]). It is nil when the item does not decode.
	Message *Message
	// Err says why the item does not decode or its signer does not
	// recover (an item of a chain-bound signing domain has another
	// signing payload).
	Err error
}

// PreprepareJustification is the justification of a PRE-PREPARE (A-03
// §8.5): its ROUND-CHANGE items and the RLP of its PREPARE items, in the
// order sent.
type PreprepareJustification struct {
	RoundChanges []RoundChangeItem
	Prepares     [][]byte
}

// DecodePreprepareJustification reads the justification of a PRE-PREPARE
// payload. It fails when the payload or its justification does not have
// the shape of A-03 §8.5; an item that does not decode is reported in its
// RoundChangeItem.
func DecodePreprepareJustification(payload []byte) (*PreprepareJustification, error) {
	outer, err := rlp.Items(payload)
	if err != nil {
		return nil, err
	}
	if len(outer) != 2 {
		return nil, fmt.Errorf("message: pre-prepare of %d items, want 2", len(outer))
	}
	j, err := outer[1].Items()
	if err != nil || len(j) != 2 || !j[0].List || !j[1].List {
		return nil, errors.New("message: pre-prepare justification is not two lists")
	}
	rcs, err := j[0].Items()
	if err != nil {
		return nil, err
	}
	ps, err := j[1].Items()
	if err != nil {
		return nil, err
	}
	out := &PreprepareJustification{}
	for _, it := range rcs {
		item := RoundChangeItem{Raw: it.Raw}
		m, signed, sig, err := roundChangeSigned(it)
		if err == nil {
			item.Message = m
			var a [20]byte
			if a, err = secp256k1.Recover(keccak.Sum256(rlp.EncodeList(rlp.EncodeUint(CodeRoundChange), signed.Raw)), sig); err == nil {
				m.Signer = a
			}
		}
		item.Err = err
		out.RoundChanges = append(out.RoundChanges, item)
	}
	for _, it := range ps {
		out.Prepares = append(out.Prepares, it.Raw)
	}
	return out, nil
}

// roundChangeSigned decodes a SignedRoundChangePayload [rc_payload,
// signature] (WBFT-MSG-032 steps 1 - 3): the message without its signer,
// rc_payload and the signature.
func roundChangeSigned(item rlp.Item) (*Message, rlp.Item, []byte, error) {
	sp, err := item.Items()
	if err != nil || len(sp) != 2 {
		return nil, rlp.Item{}, nil, fmt.Errorf("message: signed round change of %d items: %v", len(sp), err)
	}
	f, err := sp[0].Items()
	if err != nil || len(f) != 3 {
		return nil, rlp.Item{}, nil, fmt.Errorf("message: round change payload of %d items: %v", len(f), err)
	}
	m := &Message{Code: CodeRoundChange}
	if err := m.view(f[0], f[1]); err != nil {
		return nil, rlp.Item{}, nil, err
	}
	prepared, err := f[2].Items()
	if err != nil {
		return nil, rlp.Item{}, nil, err
	}
	if len(prepared) == 2 && !prepared[1].List && len(prepared[1].Content) == 32 {
		copy(m.Digest[:], prepared[1].Content)
		m.HasDigest = true
		if r, err := prepared[0].Uint(); err == nil {
			m.PreparedRound = r
		}
	}
	return m, sp[0], sp[1].Content, nil
}
