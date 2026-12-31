package ragel

import "math/bits"

// identifierColumn joins an anchored classifier, the lexicon and the
// numeric fold on the plain identifier alphabet. It is only selected at
// a proven field boundary. A prefix that can still fork needs the full
// incremental accumulators, including histogram positions and lookbehind.
type identifierColumn struct {
	sym     [128]identifierSymbol
	delta   [16][16]uint32
	counted [2]uint64
	totals  byte
}

type identifierSymbol struct {
	word                     wordFastOp
	counts, split            uint64
	tags                     uint32
	class, form, lex, folded byte
}

func compileIdentifierColumn(g *GrammarPlan) *identifierColumn {
	t, f := g.surface, g.terminal
	if t == nil || f == nil || f.word == nil || f.rollup == nil ||
		!f.rollup.sketch || f.forms == nil || f.forms.flat == nil || g.lex.combined == nil {
		return nil
	}
	// Quotient by rollup class only if all symbols in each class also
	// have identical morphology, counted and window contributions.
	var rep [16]byte
	p := &identifierColumn{totals: t.Totals['a']}
	for i := 0; i < 128; i++ {
		b := byte(i)
		if !t.plain[b] || b == t.Escape {
			continue
		}
		op := f.rollup.symbols[b]
		w := f.word.fast[b]
		if op.class == 0 || w.code == 0 {
			continue
		}
		if t.Totals[b] != p.totals || op.alternate ||
			syntaxWindowTable[b]&^(uint64(255)<<56) != 0 {
			return nil
		}
		if a := rep[op.class]; a != 0 && (morphASCIIKind[a] != morphASCIIKind[b] ||
			t.Counted[a] != t.Counted[b] || syntaxWindowTable[a] != syntaxWindowTable[b]) {
			return nil
		}
		rep[op.class] = b
		if t.Counted[b] {
			p.counted[b>>6] |= uint64(1) << (b & 63)
		}
		// Six partition counters and the two independent split lanes.
		split := uint64(op.splitA) | uint64(op.splitB)<<8
		if f.rollup.partitioned {
			split |= 1 << ((2 + op.group) * 8)
		}
		p.sym[b] = identifierSymbol{
			word: w, counts: op.counts, split: split,
			tags:  uint32(t.Flags[b]) | uint32(op.tags)<<16 | uint32(w.tags)<<24,
			class: op.class, form: f.forms.alpha[b], lex: g.lex.combined.alpha[b], folded: op.folded,
		}
	}
	for i, a := range rep {
		for j, b := range rep {
			if b == 0 {
				continue
			}
			prev := byte(0)
			if i != 0 {
				prev = morphASCIIKind[a]
			}
			d := shapeStep[prev][b]
			// At most 64 contributions in each unsigned byte lane.
			u := uint32(d.add) | uint32(syntaxWindowTable[b]>>56)<<16
			if d.bound&MorphBoundNumIdent != 0 {
				u |= 1 << 8
			}
			if t.Counted[b] {
				u |= 1 << 24
			}
			p.delta[i][j] = u
		}
	}
	return p
}

type identifierSummary struct {
	mask                   [2]uint64
	words                  uint64
	flags                  uint16
	prior                  bool
	window                 SyntaxWindow
	count, distinct, atoms int
	bound                  uint32
}

// reduce writes the same admitted symbols to the deferred action column
// and the optional assigned-name ledger. The split point is already known;
// no per-position bitmaps or late traversal are needed for these fields.
func (p *identifierColumn) reduce(g *GrammarPlan, term *flowFold, roll *rollupState, key *probeKey, src, actions []byte, islands bool) identifierSummary {
	n := len(src)
	lex := g.lex.combined
	t := g.surface
	rp := roll.plan
	word := term.word
	fm := term.forms.flat
	fs := term.state
	var v identifierSummary
	var sum Rollup
	var freq [128]uint8
	var repeated [2]uint64
	var split, head, counts, channels uint64
	var tags, shapes, hist, gram, bound uint32
	var prev, hit, first byte
	var base, last int
	var ac uint16
	var ws wordState
	phrase := term.phrase
	if phrase != nil && phrase.stopped {
		phrase = nil
	}
	for i, b := range src {
		op := &p.sym[b&127]
		if phrase != nil && !phrase.Put(b) {
			phrase.stopped = true
			phrase = nil
		}
		if actions != nil {
			actions[i] = b
		}
		if key != nil {
			key.step(i, b)
		}
		// Start, interior and final matches share a single AC transition.
		q := lex.next[int(ac)+int(op.lex)]
		ac = q & 32767
		if q >= 32768 {
			ws.prevIdent = ^(^uint64(0) << uint(i))
			ws.right = 0
			seen := v.words
			if islands {
				seen = 0
			}
			direct := ws.matchOutputs(&g.lex, i, true, seen, lex.hits[ac>>(lex.shift&15)])
			v.words |= direct
			if i+1 == n {
				v.words |= ws.right | ws.suffix
			} else if direct != 0 && v.words&t.Interior != 0 {
				v.prior = true
			}
		}
		fs = fm[int(fs)+int(op.form)]
		w := op.word
		h := word.out[base+int(w.code)]
		hit |= h
		if i == 2 {
			first = h
		}
		base, last = last+int(w.s1), int(w.s2)
		tags |= op.tags
		bound |= morphASCIIBound[b&127]
		e := rp.edges[prev&15][op.class&15]
		counts += op.counts + e.counts
		channels += e.channels
		shapes += p.delta[prev&15][op.class&15]
		prev = op.class
		split += op.split
		if i+1 == n/2 {
			head = split
		}
		// Zero cannot occur in an ASCII identifier. The unfilled
		// history therefore cannot produce an adjacency or lag match.
		if byte(hist) == b {
			sum.Adjacent++
		}
		if byte(hist>>16) == b {
			sum.Lag3++
		}
		hist = hist<<8 | uint32(b)
		g4 := gram<<8 | uint32(op.folded)
		gram = g4 & 0xffffff
		if i >= 3 {
			h := sketchHash4(uint64(g4))
			sum.Sketch[h%12] += 3 - int16(h>>6&1)*6
		}
		if i >= 2 {
			h := sketchHash3(uint64(gram))
			sum.Sketch[h%12] += 4 - int16(h>>5&1)*8
		}
		bit := uint64(1) << (b & 63)
		hi := (b >> 6) & 1
		repeated[hi] |= v.mask[hi] & bit
		v.mask[hi] |= bit
		freq[b&127]++
	}
	term.state = fs
	term.run.base, term.run.prev = base, last
	term.run.span.Tags, term.run.span.Hits = byte(tags>>24), hit
	term.at, term.initial = byte(min(n, 3)), first
	sum.Width = n
	sum.Counts, sum.Channels = counts, channels
	sum.Tags = byte(tags >> 16)
	sum.Partitioned = rp.partitioned
	for i := range sum.Split {
		sum.Split[i] = RollupSplit{Head: byte(head), Total: byte(split)}
		head, split = head>>8, split>>8
	}
	if rp.partitioned {
		for i := range sum.Groups {
			sum.Groups[i] = RollupSplit{Head: byte(head), Total: byte(split)}
			head, split = head>>8, split>>8
		}
	}
	if n < 3 {
		endShortGram(&sum.Sketch, n, gram)
	}
	var weight float64
	for j, m := range repeated {
		for ; m != 0; m &= m - 1 {
			k := j*64 + bits.TrailingZeros64(m)
			weight += rollupWeight[freq[k]]
		}
	}
	sum.Entropy = max(0., fieldLog2[n]-weight/float64(n))
	sum.Complete, sum.EntropyKnown = true, true
	roll.out = sum
	v.bound = bound
	v.atoms = int(byte(shapes))
	if v.atoms > 1 {
		v.bound |= MorphBoundTypeChange
	}
	if byte(shapes>>8) != 0 {
		v.bound |= MorphBoundNumIdent
	}
	if t.Syntax {
		v.window = SyntaxWindow{End: n, Punctuation: byte(shapes >> 16)}
	}
	v.count = int(shapes >> 24)
	if v.count > 0 {
		v.distinct = bits.OnesCount64(v.mask[0]&p.counted[0]) + bits.OnesCount64(v.mask[1]&p.counted[1])
	}
	v.flags = uint16(tags)
	return v
}
