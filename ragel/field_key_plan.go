package ragel

import (
	"encoding/binary"
	"errors"
)

// FieldKeyPlan recognizes an ASCII key followed immediately by a literal
// delimiter. IDs are one-based positions in the caller's declaration.
// The immutable plan owns no input slices. Unknown keys retain ID zero.
type FieldKeyPlan struct {
	at    [32]uint8
	first [32][32]uint16
	keys  []fieldKey
}

type fieldKey struct {
	word, fold [4]uint64
	n          uint8
	next       uint16
}

// CompileFieldKeyPlan accepts up to 256 distinct ASCII keys of 1..31 bytes.
// Only A-Z fold to lowercase. The delimiter is matched literally.
func CompileFieldKeyPlan(delim byte, names []string) (*FieldKeyPlan, error) {
	if len(names) == 0 || len(names) > 256 {
		return nil, errors.New("ragel: invalid field key count")
	}
	p := &FieldKeyPlan{keys: make([]fieldKey, len(names)+1)}
	var groups [32][]int
	seen := make(map[string]bool, len(names))
	for i, name := range names {
		if len(name) == 0 || len(name) > 31 {
			return nil, errors.New("ragel: invalid field key length")
		}
		k := &p.keys[i+1]
		k.n = uint8(len(name) + 1)
		var data, fold [32]byte
		for j := 0; j < len(name); j++ {
			c := name[j]
			if c >= 128 || c == delim || c|32 >= 'a' && c|32 <= 'z' && c|32 == delim|32 {
				return nil, errors.New("ragel: invalid field key byte")
			}
			if c|32 >= 'a' && c|32 <= 'z' {
				fold[j] = 32
				c |= 32
			}
			data[j] = c
		}
		if seen[string(data[:len(name)])] {
			return nil, errors.New("ragel: duplicate field key")
		}
		seen[string(data[:len(name)])] = true
		data[len(name)] = delim
		// Unused lanes match any byte. Only letters admit the case bit.
		for j := int(k.n); j < 32; j++ {
			data[j], fold[j] = 255, 255
		}
		// Align the final word to the delimiter. An overlapping load
		// handles an incomplete last word without reading past the field.
		for j := range k.word {
			off := max(0, min(8*j, int(k.n)-8))
			k.word[j] = binary.LittleEndian.Uint64(data[off:])
			k.fold[j] = binary.LittleEndian.Uint64(fold[off:])
		}
		groups[data[0]&31] = append(groups[data[0]&31], i+1)
	}
	// Pick a second dispatch position shared by every key in this
	// first-byte bucket. Hash collisions always require full equality.
	lane := func(id, j int) byte {
		name := names[id-1]
		if j == len(name) {
			return delim
		}
		return name[j]
	}
	for g, ids := range groups {
		if len(ids) == 0 {
			continue
		}
		shortest := 32
		for _, id := range ids {
			shortest = min(shortest, int(p.keys[id].n))
		}
		best := len(ids)*len(ids) + 1
		for j := 0; j < shortest; j++ {
			var counts [32]int
			cost := 0
			for _, id := range ids {
				b := lane(id, j) & 31
				cost += counts[b]*2 + 1
				counts[b]++
			}
			if cost < best {
				p.at[g] = uint8(j)
				best = cost
			}
		}
		for _, id := range ids {
			k := &p.keys[id]
			c := lane(id, int(p.at[g])) & 31
			k.next = p.first[g][c]
			p.first[g][c] = uint16(id)
		}
	}
	return p, nil
}

// Prefix returns the declared ID and number of bytes consumed, including
// the delimiter. A miss consumes nothing. The value is never interpreted.
func (p *FieldKeyPlan) Prefix(b []byte) (uint16, int) {
	if len(b) == 0 {
		return 0, 0
	}
	g := b[0] & 31
	at := p.at[g]
	if len(b) <= int(at) {
		return 0, 0
	}
	for id := p.first[g][b[at]&31]; id != 0; {
		k := &p.keys[id]
		n := int(k.n)
		if n > len(b) {
			id = k.next
			continue
		}
		if len(b) >= 8 {
			if binary.LittleEndian.Uint64(b)|k.fold[0] == k.word[0] &&
				(n <= 8 || binary.LittleEndian.Uint64(b[min(8, n-8):])|k.fold[1] == k.word[1]) &&
				(n <= 16 || binary.LittleEndian.Uint64(b[min(16, n-8):])|k.fold[2] == k.word[2]) &&
				(n <= 24 || binary.LittleEndian.Uint64(b[min(24, n-8):])|k.fold[3] == k.word[3]) {
				return id, n
			}
		} else if k.shortMatch(b[:n]) {
			return id, n
		}
		id = k.next
	}
	return 0, 0
}

func (k *fieldKey) shortMatch(b []byte) bool {
	for i, c := range b {
		if c|byte(k.fold[0]>>uint(i*8)) != byte(k.word[0]>>uint(i*8)) {
			return false
		}
	}
	return true
}

// FoldedTokenPlan projects an unknown key into caller-owned scratch while
// computing its FNV-1a sketch. The hash is never used to classify a key.
type FoldedTokenPlan struct {
	fold  [256]byte
	delim byte
	seed  uint64
}

// CompileFoldedTokenPlan snapshots the caller's alphabet. A zero mapping
// rejects the input byte. The delimiter is consumed, but never hashed.
func CompileFoldedTokenPlan(delim byte, alphabet [256]byte, prefix string) *FoldedTokenPlan {
	p := &FoldedTokenPlan{fold: alphabet, delim: delim, seed: 0xcbf29ce484222325}
	p.fold[delim] = 0
	for i := 0; i < len(prefix); i++ {
		p.seed = (p.seed ^ uint64(prefix[i])) * 0x100000001b3
	}
	return p
}

// Prefix returns a nonempty key's length including its delimiter and the
// hash of the configured prefix and folded key. Invalid, oversized or
// unterminated keys return (0,0). Ignore scratch on a miss.
func (p *FoldedTokenPlan) Prefix(b, dst []byte) (int, uint64) {
	h := p.seed
	for i, c := range b[:min(len(b), len(dst))] {
		lower := p.fold[c]
		if lower == 0 {
			if c == p.delim && i > 0 {
				return i + 1, h
			}
			return 0, 0
		}
		dst[i] = lower
		h = (h ^ uint64(lower)) * 0x100000001b3
	}
	if len(dst) > 0 && len(b) > len(dst) && b[len(dst)] == p.delim {
		return len(dst) + 1, h
	}
	return 0, 0
}
