package ragel

import "math/bits"

// On entry the next token can inspect the three state predicates below,
// but it cannot inspect the previous token's output. Move that output
// onto the incoming edge before folding equivalent rows. A restart (e.g.
// after a closing bracket) always returns to row zero without emitting.
type activationRow [32]uint16

type activationDFA struct {
	next                 []activationRow
	emit                 [65]uint32 // slot zero has no effect
	calls                uint64
	qualified, doubleDot uint8
}

func compileActivationDFA(s *ActivationSpec) activationDFA {
	// The declaration was validated in full, including unused cells.
	// Symbol folding can also synthesize the generic word/number/space.
	classes := uint32(1)<<s.Word | 1<<s.Number | 1<<s.Space
	for _, c := range s.ByteClass {
		classes |= 1 << c
	}
	for _, c := range s.WordClasses {
		classes |= 1 << c
	}
	var reachable uint64
	for todo := uint64(1); todo != 0; {
		i := bits.TrailingZeros64(todo)
		reachable |= 1 << i
		for set := classes; set != 0; set &= set - 1 {
			todo |= 1 << s.Next[i][bits.TrailingZeros32(set)]
		}
		todo &^= reachable
	}

	var a activationDFA
	var output, groups [64]uint8
	var colors [8]uint8
	// Keep observable roles even if they do not produce an immediate
	// output. Assign partitions in first-use order, with start first.
	n, ne := 0, 0
	for set := reachable; set != 0; set &= set - 1 {
		i := bits.TrailingZeros64(set)
		role := s.CallStates >> i & 1
		if i == int(s.QualifiedState) {
			role |= 2
		}
		if i == int(s.DoubleDotState) {
			role |= 4
		}
		if colors[role] == 0 {
			n++
			colors[role] = uint8(n)
		}
		groups[i] = colors[role] - 1
		if mask := s.Emit[i]; mask != 0 {
			j := 1
			for j <= ne && a.emit[j] != mask {
				j++
			}
			if j > ne {
				ne++
				a.emit[j] = mask
			}
			output[i] = uint8(j)
		}
	}
	type signature struct {
		from uint8
		row  activationRow
	}
	var rows [64]activationRow
	seen := make(map[signature]uint8, bits.OnesCount64(reachable))
	for {
		clear(seen)
		var next [64]uint8
		for set := reachable; set != 0; set &= set - 1 {
			i := bits.TrailingZeros64(set)
			k := signature{from: groups[i]}
			for mask := classes; mask != 0; mask &= mask - 1 {
				c := bits.TrailingZeros32(mask)
				to := s.Next[i][c]
				k.row[c] = uint16(groups[to]) | uint16(output[to])<<8
			}
			id, ok := seen[k]
			if !ok {
				id = uint8(len(seen))
				seen[k] = id
				rows[id] = k.row
			}
			next[i] = id
		}
		groups = next
		if len(seen) == n {
			break
		}
		n = len(seen)
	}
	a.next = append([]activationRow(nil), rows[:n]...)
	for mask := s.CallStates & reachable; mask != 0; mask &= mask - 1 {
		a.calls |= 1 << groups[bits.TrailingZeros64(mask)]
	}
	a.qualified, a.doubleDot = 255, 255
	if reachable&(1<<s.QualifiedState) != 0 {
		a.qualified = groups[s.QualifiedState]
	}
	if reachable&(1<<s.DoubleDotState) != 0 {
		a.doubleDot = groups[s.DoubleDotState]
	}
	return a
}

// Compact both ends of the sparse operator relation. A zero base or
// column is an inactive symbol, including NUL unless explicitly declared.
// There may be 256 distinct heads and tails, so form the address as int.
type activationPairs struct {
	base  [256]uint32
	col   [256]uint16
	masks []uint32
}

func compileActivationPairs(spec []ActivationPair) (p activationPairs) {
	n, m := 0, 0
	for _, pair := range spec {
		if pair.Emit == 0 {
			continue
		}
		if p.base[pair.First] == 0 {
			n++
			p.base[pair.First] = uint32(n)
		}
		if p.col[pair.Second] == 0 {
			m++
			p.col[pair.Second] = uint16(m)
		}
	}
	if n == 0 {
		return
	}
	// Each row starts with a zero column. A full alphabet needs a
	// 17-bit address for its last row.
	p.masks = make([]uint32, n*(m+1)+1)
	for i, row := range p.base {
		if row != 0 {
			p.base[i] = uint32(1 + (int(row)-1)*(m+1))
		}
	}
	for _, pair := range spec {
		if pair.Emit != 0 {
			p.masks[int(p.base[pair.First])+int(p.col[pair.Second])] |= pair.Emit
		}
	}
	return
}
