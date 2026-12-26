package ragel

// For an anchored vocabulary only trie edges are live. Reuse the compiled
// lexicon's alphabet and row numbers, omitting failure transitions. Once a
// byte misses, no suffix of that segment can restart an exact/prefix word.
// Single-byte suffixes depend only on the segment's final byte.
type pathWords struct {
	alpha  [256]byte
	shift  uint8
	next   []uint16
	end    []pathWordEnd
	suffix [256]uint64
}

type pathWordEnd struct{ prefix, exact uint64 }

func compilePathWords(l *grammarLexicon, words []Word) *pathWords {
	if l.ids == 0 || l.modes[WordContains]|l.modes[WordBoundary] != 0 {
		return nil
	}
	m := l.ac[0]
	if m == nil {
		m = l.ac[1]
	} else if l.ac[1] != nil {
		return nil // two independent alphabets
	}
	if m.rowShift != 0 {
		return nil // only compact pre-shifted rows
	}
	for _, w := range words {
		if w.Match == WordSuffix && len(w.Text) != 1 {
			return nil
		}
	}
	p := &pathWords{alpha: m.alpha, shift: m.outputShift, next: make([]uint16, len(m.trans)), end: make([]pathWordEnd, len(m.output))}
	for _, w := range words {
		bit := idBit(uint64(w.ID))
		if w.Match == WordSuffix {
			p.suffix[p.alpha[w.Text[0]]] |= bit
			continue
		}
		var state uint16
		for i := 0; i < len(w.Text); i++ {
			k := state | uint16(p.alpha[w.Text[i]])
			state = m.trans[k]
			p.next[k] = state
		}
		end := &p.end[state>>p.shift]
		if w.Match == WordPrefix {
			end.prefix |= bit
		} else {
			end.exact |= bit
		}
	}
	return p
}
