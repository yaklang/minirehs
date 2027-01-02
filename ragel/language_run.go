package ragel

import (
	"math/bits"
	"unicode/utf8"
)

// A transition that wakes an observer is consumed by emitStarts. It must
// not cause a second dictionary or DFA transition on the same symbol.
type languageTransition struct {
	word, form, prefix uint16
	ready              bool
}

// A languageRun compiles the three independent recognizers and byte
// predicates used while no subordinate reduction owns the current symbol.
// Transitions stay factored; no product of the automata is materialized.
type languageRun struct {
	literal             [256]*[256]uint16
	col                 [256]runSymbol
	records, octetViews uint16
	inline              uint16
	words, forms        []uint16
	prefix              [][256]uint16
	fout, pout          []uint64
	wordShift           uint8
	fs                  int
	lead, leadMask      uint64
	radix               *radixSeriesPlan
	start               uint64
	alwaysFirst         uint64
	octets, lookbehind  int
}

type runSymbol struct {
	word, form, look, flags byte
	changed                 uint16
}

const (
	runInline byte = 1 << iota
	runBefore
	runAfter
	runOpen
	runClose
	runHex
	runHi
)

func compileLanguageRun(p *LanguagePlan) *languageRun {
	if p.terms == nil || len(p.terms.fastTrans) == 0 || len(p.formsNext) == 0 || p.prefix == nil || p.prefix.Capture != nil || p.records == nil || p.records.Views&1 == 0 {
		return nil
	}
	m := p.terms
	t := &languageRun{
		records: p.records.Views, words: m.fastTrans, wordShift: m.rowShift,
		forms: p.formsNext, fs: p.formsStride, fout: p.formsOut,
		prefix: p.prefix.Starts.next, pout: p.prefix.Starts.output, lead: 1,
	}
	for _, w := range p.records.Widths {
		t.lookbehind = max(t.lookbehind, int(w)-1)
	}
	if p.radix != nil {
		t.lead, t.leadMask = p.radix.lead, p.radix.leadMask
		t.radix = p.radix
	}
	if p.inline != nil {
		t.inline = p.inline.Views
	}
	if p.octets != nil {
		t.octets = p.octets.Search
		t.octetViews = p.octets.Views
	}
	for _, o := range p.orders {
		t.start |= o.First
		if o.FirstThrough == 0 && o.Reset == [4]uint64{} {
			t.alwaysFirst |= o.First
		}
	}
	for i := range t.col {
		c := &t.col[i]
		c.word = m.alpha[i]
		if i < 128 {
			c.form = p.formsAlpha[i]
		}
		for j := 1; j < len(p.nodes); j++ {
			n := &p.nodes[j]
			if !n.transforms(i) {
				continue
			}
			c.changed |= 1 << j
			for next := range 256 {
				// A predecessor could rewrite the next symbol into a
				// delimiter. Never prove a literal across that boundary.
				if p.nodes[0].forks[next]&p.nodes[n.Parent].ancestors != 0 || !n.literalPair(byte(i), byte(next)) {
					continue
				}
				if t.literal[i] == nil {
					t.literal[i] = new([256]uint16)
				}
				t.literal[i][next] |= 1 << j
			}
		}
		w, bit := i>>6, uint64(1)<<(i&63)
		if p.inline != nil && p.inline.Start[w]&bit != 0 {
			c.flags |= runInline
		}
		if b := p.records.Boundary; b != nil {
			if b.Before[w]&bit != 0 {
				c.flags |= runBefore
			}
			if b.After[w]&bit != 0 {
				c.flags |= runAfter
			}
		}
		if p.records.interior != nil {
			c.look = p.records.interior.classes[i]
		}
		if p.counted != nil && p.counted.Boundary[w]&bit != 0 {
			c.look |= 64
		}
		if p.span.Values != nil && p.span.Values.Before[w]&bit != 0 {
			c.look |= 128
		}
		if sc := p.scope; sc != nil {
			if sc.Begin[w]&bit != 0 {
				c.flags |= runOpen
			}
			if sc.End[w]&bit != 0 {
				c.flags |= runClose
			}
		}
		if p.octets != nil {
			v := ASCIIHexValue(byte(i))
			if v >= 0 {
				c.flags |= runHex
			}
			if v == int(p.octets.Prefix[0]>>4) {
				c.flags |= runHi
			}
		}
	}
	return t
}

// literalPair proves that the transform passes its first symbol
// unchanged and has no pending state when the next symbol arrives.
func (n *languageNode) literalPair(b, next byte) bool {
	switch {
	case n.fold != nil:
		q := n.fold
		if b == '\\' {
			return next != '\\' && q.Escape.action[next] == escapeLiteral && (q.OctalDigits == 0 || next < '0' || next > '7')
		}
		return next != ' ' && !q.matches(q.operator, next)
	case n.Escape != nil:
		return next != '\\' && n.Escape.action[next] == escapeLiteral
	case n.Percent != nil:
		return b == '%' && syntaxBytes[next].hex >= 16
	case len(n.DropOpen) > 1:
		return next != n.DropOpen[1]
	}
	return false
}

func (r *languageCursor) passiveRoot(src []byte, forks uint16) int {
	p, z := r.plan, &r.cells[0]
	q := p.run
	f := &z.facts
	k := f.Bytes
	if p.clipLeaves&r.forkAllow != 0 {
		if n := p.clipAt - k - 1; n >= 0 && n < len(src) {
			src = src[:n]
		}
	}
	var shared uint16
	earliest := k
	if z.links != 0 {
		if z.series.phase != seekPart && z.series.phase != donePart {
			return 0
		}
		n := len(src)
		shared, earliest, n = r.companions(z, n)
		if shared == 0 || n == 0 {
			return 0
		}
		src = src[:n]
	}
	if len(src) >= 16 && p.native.canPassiveRoot() && (z.series.phase == seekPart || z.series.phase == donePart) {
		return r.runPassiveRootNative(src, shared, forks, earliest)
	}
	prev := z.octet.prev
	word, form, prefix := z.word, z.form, z.prefix
	var forms uint64
	hist := z.series.history
	lead := q.lead
	if z.series.phase != seekPart {
		lead = ^uint64(0)
	}
	var scope byte
	ia, ie, iu := z.records.interior.allowed, z.records.interior.ends, z.records.interior.unique
	e0, e1, e2 := z.records.interior.required[0], z.records.interior.required[1], z.records.interior.required[2]
	ct, sv := z.counted.preceding, z.reject
	var fb, la int
	var mask [4]uint64
	i := 0
	var runeStart, runeEnd int
	for ; i < len(src); i++ {
		b := src[i]
		c := q.col[b]
		fl := c.flags
		if fl&runHi != 0 && !prev && earliest+i < q.octets {
			break
		}
		if active := c.changed & (shared | forks); active != 0 {
			// An unchanged decoder may have descendants of its own.
			// Check the entire path, including still dormant children.
			proof := q.literal[b]
			if proof == nil || i+1 == len(src) || active&^proof[src[i+1]] != 0 {
				break
			}
			r.identity |= active & forks
		}
		h := hist<<8 | uint64(b)
		u, v := uint16(0), uint16(1)
		if b < 128 {
			if fl&runInline != 0 {
				break
			}
			u = q.forms[int(form)*q.fs+int(c.form)]
			v = q.prefix[prefix][b]
		} else if q.inline != 0 && i >= runeEnd {
			// A valid rune does not contain a standalone start. Keep a
			// bounded pending prefix if another reducer stops inside it.
			w := 1
			if b >= 0xc2 && b <= 0xf4 {
				_, w = utf8.DecodeRune(src[i:])
				if w == 1 && len(src)-i < utf8.UTFMax && !utf8.FullRune(src[i:]) {
					break
				}
			}
			if w == 1 && fl&runInline != 0 {
				break
			}
			runeStart, runeEnd = i, i+w
		}
		t := q.words[(int(word)<<(q.wordShift&15))|int(c.word)]
		out := q.fout[u]
		if h&q.leadMask == lead || t&0x8000 != 0 || out&q.start != 0 || q.pout[v] != 0 {
			z.event = languageTransition{t & 0x7fff, u, v, true}
			break
		}
		word, form, prefix = t, DFAState(u), v
		hist = h
		forms |= out
		if z.series.phase != seekPart && z.series.phase != donePart {
			z.series.put(q.radix, &f.Radix, b, k+i)
		}
		mask[b>>6] |= uint64(1) << (b & 63)
		prev = fl&runHex != 0
		if fl&(runOpen|runClose|runBefore|runAfter) != 0 {
			if fl&runBefore != 0 && fb == 0 {
				fb = i + 1
			}
			if fl&runAfter != 0 {
				la = i + 1
			}
			if fl&(runOpen|runClose) != 0 {
				scope = fl & (runOpen | runClose)
			}
		}
		x := uint64(c.look)
		ia, ie, iu = ia<<1|x&1, ie<<1|x>>1&1, iu<<1|x>>2&1
		e0, e1, e2 = e0<<1|x>>3&1, e1<<1|x>>4&1, e2<<1|x>>5&1
		ct, sv = ct<<1|x>>6&1, sv<<1|x>>7
		z.records.prefix[(k+i)&31] = b
	}
	f.Bytes = k + i
	z.word, z.form, z.prefix = word, form, prefix
	if i == 0 {
		return 0
	}
	addRun(z, &mask, forms, fb, la, k)
	z.records.interior.allowed, z.records.interior.ends, z.records.interior.unique = ia, ie, iu
	z.records.interior.required[0], z.records.interior.required[1], z.records.interior.required[2] = e0, e1, e2
	z.counted.preceding, z.reject = ct, sv
	if scope != 0 {
		z.inScope = scope&runOpen != 0
	}
	z.octet.prev = prev
	z.series.history = hist
	if shared != 0 {
		r.distribute(shared, z, i, &mask, forms, fb, la, scope)
	}
	if i < runeEnd && i > runeStart {
		for m := (shared | 1) & q.inline; m != 0; m &= m - 1 {
			d := &r.cells[bits.TrailingZeros16(m)]
			if d.instructions.run == nil {
				for j := runeStart; j < i; j++ {
					d.instructions.pending[j-runeStart] = z.records.prefix[(k+j)&31]
				}
				d.instructions.width = uint8(i - runeStart)
				d.idle = false
			}
		}
	}
	return i
}

func (p *LanguagePlan) canRun(z *languageFork) bool {
	q := p.run
	if q == nil || z.facts.Bytes < 2 || z.activeAfter != 0 || z.binding != nil || z.inSpan || z.anchor != 0 || z.remain != 0 || z.prior != 0 || z.facts.Forms&q.alwaysFirst != 0 ||
		z.octet.matched != nil || z.octet.count != 0 || z.octet.high ||
		z.records.direct != nil ||
		z.instructions.run != nil && !z.facts.Inline.Operands.End && z.facts.Inline.Status&Truncated == 0 || z.instructions.width != 0 || z.counted.begin != 0 || z.counted.body.phase != 0 {
		return false
	}

	// Completed captures remain readable until delivery. They no longer
	// observe ordinary symbols once all tails and prefix snapshots are closed.
	if w := &z.records; w.scan != nil && (w.scan.live != 0 || w.scan.active) || w.alias != nil && (w.alias.live != 0 || w.alias.active) {
		return false
	}
	if w := z.values; w != nil && (w.count == 0 || w.rows[w.count-1].End == 0 || p.span.Values.Prefix >= z.facts.Bytes) {
		return false
	}
	return true
}

// one applies the same projections to a single symbol after a transform
// has diverged. Only the reducer that owns the symbol can consume it.
func (q *languageRun) one(z *languageFork, i int, b byte) bool {
	f := &z.facts
	c := q.col[b]
	fl := c.flags
	k := f.Bytes
	if (b >= 128 || fl&runInline != 0) && q.inline&(1<<i) != 0 && z.instructions.run == nil || fl&runHi != 0 && !z.octet.prev && k < q.octets && q.octetViews&(1<<i) != 0 {
		return false
	}
	h := z.series.history<<8 | uint64(b)
	t := q.words[(int(z.word)<<(q.wordShift&15))|int(c.word)]
	u, v := uint16(0), uint16(1)
	if b < 128 {
		u = q.forms[int(z.form)*q.fs+int(c.form)]
		v = q.prefix[z.prefix][b]
	}
	out := q.fout[u]
	if (h&q.leadMask == q.lead && z.series.phase == seekPart) || t&0x8000 != 0 || out&q.start != 0 || q.pout[v] != 0 {
		z.event = languageTransition{t & 0x7fff, u, v, true}
		return false
	}
	z.word, z.form, z.prefix = t, DFAState(u), v
	if z.series.phase != seekPart && z.series.phase != donePart {
		z.series.put(q.radix, &f.Radix, b, k)
	} else {
		z.series.history = h
	}
	f.Forms |= out
	f.Mask[b>>6] |= uint64(1) << (b & 63)
	f.Bytes++
	z.octet.prev = fl&runHex != 0
	if fl&(runOpen|runClose) != 0 {
		z.inScope = fl&runOpen != 0
	}
	x := uint64(c.look)
	z.counted.preceding = z.counted.preceding<<1 | x>>6&1
	z.reject = z.reject<<1 | x>>7
	if q.records&(1<<i) != 0 {
		w := &z.records
		if fl&runBefore != 0 && w.firstBefore == 0 {
			w.firstBefore = k + 1
		}
		if fl&runAfter != 0 {
			w.lastAfter = k + 1
		}
		d := &w.interior
		d.allowed = d.allowed<<1 | x&1
		d.ends = d.ends<<1 | x>>1&1
		d.unique = d.unique<<1 | x>>2&1
		d.required[0] = d.required[0]<<1 | x>>3&1
		d.required[1] = d.required[1]<<1 | x>>4&1
		d.required[2] = d.required[2]<<1 | x>>5&1
		w.prefix[k&31] = b
	}
	return true
}

func (p *termFoldPlan) couldJoin(src []byte) bool {
	if src[0] == '\\' {
		if len(src) == 1 || src[1] == '\\' {
			return true
		}
		b := src[1]
		return p.Escape.action[b] != escapeLiteral || p.OctalDigits > 0 && b >= '0' && b <= '7'
	}
	// A single operator between matching quotes, with spaces on each
	// side. Longer gaps stay with the normal incremental fold.
	operator := false
	for i := 1; i < len(src) && i < 8; i++ {
		b := src[i]
		if b == ' ' {
			continue
		}
		if !operator && p.operator[b>>6]&(1<<(b&63)) != 0 {
			operator = true
			continue
		}
		return operator && b == src[0]
	}
	return true
}

// A descendant can share a subsequent run only once its streaming
// automata agree again. Its earlier matches, lengths, decoder events and
// position-dependent history are independent. A pending event vetoes a
// join before the next byte is inspected.
func (r *languageCursor) companions(root *languageFork, limit int) (uint16, int, int) {
	p := r.plan
	var shared uint16
	earliest := root.facts.Bytes
	for m := root.links; m != 0; {
		k := bits.TrailingZeros16(m)
		m &= m - 1
		z := &r.cells[k]
		if z.n != 0 || z.inside {
			return 0, 0, 0
		}
		if q := p.nodes[k].fold; q != nil {
			if z.fold.quote != 0 || z.fold.Status != 0 || z.fold.word != root.word {
				return 0, 0, 0
			}
			limit = min(limit, q.OutputLimit-z.fold.output)
			if q.InputLimit != 0 {
				limit = min(limit, q.InputLimit-z.fold.input)
			}
		} else {
			if !z.idle || z.word != root.word || z.form != root.form || z.prefix != root.prefix ||
				z.series.phase != root.series.phase || (z.series.history^root.series.history)&(p.run.leadMask>>8) != 0 {
				return 0, 0, 0
			}
			if p.run.octetViews&(1<<k) != 0 && z.facts.Bytes < p.run.octets {
				if z.octet.prev != root.octet.prev {
					return 0, 0, 0
				}
				earliest = min(earliest, z.facts.Bytes)
			}
			m |= z.links
		}
		shared |= 1 << k
	}
	return shared, earliest, limit
}

func addRun(z *languageFork, mask *[4]uint64, forms uint64, fb, la, at int) {
	z.facts.Mask[0] |= mask[0]
	z.facts.Mask[1] |= mask[1]
	z.facts.Mask[2] |= mask[2]
	z.facts.Mask[3] |= mask[3]
	z.facts.Forms |= forms
	if z.records.firstBefore == 0 && fb != 0 {
		z.records.firstBefore = at + fb
	}
	if la != 0 {
		z.records.lastAfter = at + la
	}
}

// No subscribed event was crossed by the common transition. Shift only
// the new predicate bits and retain each spelling's own older history.
func (r *languageCursor) distribute(shared uint16, z *languageFork, n int, mask *[4]uint64, forms uint64, fb, la int, scope byte) {
	r.distributeWithTerms(shared, z, n, mask, forms, 0, 0, 0, 0, 0, fb, la, scope)
}

func (r *languageCursor) distributeWithTerms(shared uint16, z *languageFork, n int, mask *[4]uint64, forms, terms0, terms1, repeated, scoped0, scoped1 uint64, fb, la int, scope byte) {
	tail := (uint64(1) << uint(n)) - 1
	hasTerms := terms0|terms1 != 0
	hasScoped := scoped0|scoped1 != 0
	for m := shared; m != 0; m &= m - 1 {
		k := bits.TrailingZeros16(m)
		d := &r.cells[k]
		if r.plan.nodes[k].fold != nil {
			d.fold.word = z.word
			d.fold.input += n
			d.fold.output += n
			if hasTerms {
				d.fold.Terms[0] |= terms0
				d.fold.Terms[1] |= terms1
			}
			continue
		}
		addRun(d, mask, forms, fb, la, d.facts.Bytes)
		if hasTerms {
			d.facts.Repeated |= (d.facts.Terms[0] & terms0) | repeated
			d.facts.Terms[0] |= terms0
			d.facts.Terms[1] |= terms1
		}
		if hasScoped {
			d.facts.Scoped[0] |= scoped0
			d.facts.Scoped[1] |= scoped1
		}
		d.facts.Bytes += n
		d.word, d.form, d.prefix = z.word, z.form, z.prefix
		d.series.history = z.series.history
		// A run cannot contain a term output. Preserve differing scopes
		// until a delimiter actually overwrites both.
		if scope != 0 {
			d.inScope = z.inScope
		}
		d.octet.prev = z.octet.prev
		d.counted.preceding = d.counted.preceding<<uint(n) | z.counted.preceding&tail
		d.reject = d.reject<<uint(n) | z.reject&tail
		if r.plan.run.records&(1<<k) == 0 {
			continue
		}
		a, b := &d.records.interior, &z.records.interior
		a.allowed = a.allowed<<uint(n) | b.allowed&tail
		a.ends = a.ends<<uint(n) | b.ends&tail
		a.unique = a.unique<<uint(n) | b.unique&tail
		for j := range a.required {
			a.required[j] = a.required[j]<<uint(n) | b.required[j]&tail
		}
		for j := 1; j <= min(n, r.plan.run.lookbehind); j++ {
			d.records.prefix[(d.facts.Bytes-j)&31] = z.records.prefix[(z.facts.Bytes-j)&31]
		}
	}
}
