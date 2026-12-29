package ragel

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// WithObjectForms returns a new grammar which also publishes Value and
// ExtraForms for complete ASCII values with a single encoded object opener.
// The extra classifier sees one strict percent layer, preserving both
// kinds of plus. Malformed escapes leave ExtraKnown false. These are
// lexical facts, independent of the assignment hint. The original grammar,
// other openers, fragments and name-selected pairs retain their contracts.
// The object limit must fit both value budgets. No input is retained.
func (g *CookieGrammar) WithObjectForms(extra *ASCIIClassifier) (*CookieGrammar, error) {
	if g == nil || g.fields == nil || g.extra != nil || extra == nil || len(extra.next) < 2 {
		return nil, errors.New("ragel: invalid Cookie object projection")
	}
	p := g.fields
	if p.objects == nil || p.forms == nil || p.limit < 6 || p.limit < p.objects.limit ||
		(p.formLimit != 0 && p.formLimit < p.limit) {
		return nil, errors.New("ragel: incompatible Cookie object budgets")
	}
	d, err := compileCookieObject(p, cookiePercentForms(extra))
	if err != nil {
		return nil, err
	}
	out := *g
	out.object = d
	out.rebuildNative()
	return &out, nil
}

type cookieObjectPlan struct {
	class             [256]byte
	shift             uint8
	blocks, lexBlocks []cookieBlockStep
	initial, begin    [2]uint16
	next, lex         []uint16
	rows, outputs     []cookieObjectRow
}

type cookieObjectRow struct {
	form uint64
	flag bool // assignment hint in the wire DFA, completeness in the lexical DFA
}

// Compose the hint and anchored value forms only after the opener. Keep
// the auxiliary classifier factored: it may distinguish arbitrary suffixes
// even when both of the other machines have already reached a sink.
func compileCookieObject(p *CookiePlan, extra *cookiePercentDFA) (*cookieObjectPlan, error) {
	type state struct {
		hint objectSingle
		form uint16
	}
	advance := func(st state, b byte) state {
		st.hint.step(p.objects, b)
		if st.hint.invalid {
			st.hint = objectSingle{invalid: true}
		}
		if st.hint.hint {
			st.hint.word = 0
		}
		st.form = p.forms.next[st.form][b]
		return st
	}
	var states []state
	ids := make(map[state]uint16)
	intern := func(st state) uint16 {
		if id, ok := ids[st]; ok {
			return id
		}
		id := uint16(len(states))
		states = append(states, st)
		ids[st] = id
		return id
	}
	d := new(cookieObjectPlan)
	var matrix [][256]uint16
	for k, opener := range [...]string{"%7B%22", "%7b%22"} {
		st := state{form: 1}
		d.begin[k] = 1
		for i := 0; i < len(opener); i++ {
			st = advance(st, opener[i])
			d.begin[k] = extra.next[d.begin[k]][opener[i]]
		}
		d.initial[k] = intern(st)
	}
	for i := 0; i < len(states); i++ {
		st := states[i]
		hint := st.hint
		hint.flush(p.objects)
		d.rows = append(d.rows, cookieObjectRow{p.forms.output[st.form], hint.hint && !hint.invalid})
		var row [256]uint16
		for j := range row {
			row[j] = intern(advance(st, byte(j)))
		}
		if len(states) > 4096 {
			return nil, errors.New("ragel: Cookie object product exceeds state limit")
		}
		matrix = append(matrix, row)
	}
	d.pack(matrix, extra)
	return d, nil
}

// Both machines use the same alphabet, but only the lexical machine
// has an absorbing zero. Always follow all eight edges on a mask miss.
func (d *cookieObjectPlan) advanceBlock(table []uint16, state uint16, word uint64) uint16 {
	class, shift := &d.class, d.shift&15
	state = table[int(state)<<shift|int(class[byte(word)])]
	state = table[int(state)<<shift|int(class[byte(word>>8)])]
	state = table[int(state)<<shift|int(class[byte(word>>16)])]
	state = table[int(state)<<shift|int(class[byte(word>>24)])]
	state = table[int(state)<<shift|int(class[byte(word>>32)])]
	state = table[int(state)<<shift|int(class[byte(word>>40)])]
	state = table[int(state)<<shift|int(class[byte(word>>48)])]
	state = table[int(state)<<shift|int(class[byte(word>>56)])]
	return state
}

// The fixed prefix has already been consumed by objectHead. Continue
// directly after it, retaining just the state before pending physical OWS.
func (d *cookieObjectPlan) read(b []byte, p *CookiePlan, e *CookieEvent, wire *cookieWire) int {
	k := (b[2] >> 5) & 1
	state, extra := d.initial[k], d.begin[k]
	marks := p.windowHead[k]
	if p.windows == nil {
		marks.next = noWindow
	}
	var words cookieWordState
	if p.contains != nil {
		words = p.contains.head[k]
	}
	const opening = uint64(1)<<'%' | 1<<'7' | 1<<'2'
	lo, hi := opening, uint64(1)<<(b[2]&63)
	i := 6
	var high byte
	space := -1
	var prev, aux uint16
	var left, right, flags uint64
	terms, windows := p.contains, p.windows
	stop := min(len(b), p.limit)
	shift := d.shift & 15
	for i < len(b) {
		if stop-i >= 8 {
			word := binary.LittleEndian.Uint64(b[i:])
			bad := cookieBreaks(word)
			if bad == 0 {
				a, z := cookieBlockMasks(word)
				if marks.next < i+8 {
					marks.packed(windows, i, 8, word)
				}
				if terms != nil && words.seen&terms.end == 0 && words.startBlock(terms, word, a, z) {
					words.block(terms, word)
				}
				if step := &d.blocks[state]; a&^step.mask[0]|z&^step.mask[1] == 0 {
					state = step.next
				} else {
					state = d.advanceBlock(d.next, state, word)
				}
				if step := &d.lexBlocks[extra]; a&^step.mask[0]|z&^step.mask[1] == 0 {
					extra = step.next
				} else {
					extra = d.advanceBlock(d.lex, extra, word)
				}
				lo, hi = lo|a, hi|z
				i, space = i+8, -1
				continue
			}
			// Preserve an earlier whitespace checkpoint if the first
			// byte itself is a delimiter or another space.
			if n := bits.TrailingZeros64(bad) >> 3; n != 0 {
				space = -1
				if marks.next < i+n {
					marks.packed(windows, i, n, word)
				}
				i += n
				for ; n > 0; n-- {
					c := byte(word) & 127
					if terms != nil && words.seen&terms.end == 0 {
						words.step(terms, c)
					}
					col := int(d.class[c])
					state = d.next[int(state)<<shift|col]
					extra = d.lex[int(extra)<<shift|col]
					lo |= cookieMasks[c][0]
					hi |= cookieMasks[c][1]
					word >>= 8
				}
			}
			if byte(word) == ';' {
				break
			}
		}
		c := b[i]
		if c == ';' || wire != nil && c == '\n' {
			break
		}
		if wire != nil && cookieSpace(c) {
			if space < 0 {
				space, prev, aux, left, right, flags = i, state, extra, lo, hi, marks.bits
			}
			if i >= p.limit {
				// It may still be physical OWS. Keep the saved prefix,
				// without projecting any bytes past the value budget.
				i++
				continue
			}
		} else {
			space = -1
			if wire != nil && c == 0 {
				wire.nul = true
			}
			if i >= p.limit {
				return i + 1 + cookieStop(b[i+1:], wire)
			}
		}
		marks.step(windows, i, c)
		if terms != nil && words.seen&terms.end == 0 {
			words.step(terms, c)
		}
		col := int(d.class[c])
		state = d.next[int(state)<<shift|col]
		extra = d.lex[int(extra)<<shift|col]
		high |= c
		m := &cookieMasks[c&127]
		lo |= m[0]
		hi |= m[1]
		i++
	}
	if space >= 0 && (i == len(b) || b[i] == '\n') {
		wire.skip = i - space
		i, state, extra, lo, hi, marks.bits = space, prev, aux, left, right, flags
	}
	row := d.rows[state]
	if row.flag && i >= p.objects.minSingle && i <= p.objects.limit {
		e.AssignmentDepth = 1
	}
	if high < 128 && i <= p.limit && !cookieSpace(b[i-1]) {
		e.Value = CookieValue{Known: true, FormsKnown: true, Forms: row.form | marks.bits, Mask: [2]uint64{lo, hi}}
		words.publish(p.contains, &e.Value)
		d.publish(e, extra)
	}
	return i
}

type cookiePercentDFA struct {
	next   [][256]uint16
	output []uint64 // complete states only
}

// Reserve zero for an invalid escape. Rows 1..N represent completed
// symbols (including the lexical sink). Intern equivalent pending rows:
// different hex spellings with identical continuations share one state.
// This consumes no decoded storage and does not run a decoder per field.
func cookiePercentForms(q *ASCIIClassifier) *cookiePercentDFA {
	// With at most 1025 source rows and 17 pending rows per source,
	// even the unmerged machine fits uint16.
	n := len(q.next)
	u := &cookiePercentDFA{next: make([][256]uint16, n+1), output: make([]uint64, n+1)}
	pending := make(map[[256]uint16]uint16)
	intern := func(row [256]uint16) uint16 {
		if id, ok := pending[row]; ok {
			return id
		}
		id := uint16(len(u.next))
		pending[row] = id
		u.next = append(u.next, row)
		return id
	}
	// Preserve row 1 as the initial state, moving the lexical sink to N.
	for k := 1; k <= n; k++ {
		src := k % n
		u.output[k] = q.output[src]
		row := q.next[src]
		for i, to := range row {
			if to == 0 {
				row[i] = uint16(n)
			}
		}
		var head [256]uint16
		for hi := 0; hi < 16; hi++ {
			var tail [256]uint16
			for c := 0; c < 128; c++ {
				if lo := syntaxBytes[c].hex; lo < 16 {
					tail[c] = row[hi*16+int(lo)]
				}
			}
			id := intern(tail)
			for c := 0; c < 128; c++ {
				if int(syntaxBytes[c].hex) == hi {
					head[c] = id
				}
			}
		}
		row['%'] = intern(head)
		u.next[k] = row
	}
	return u
}

func (d *cookieObjectPlan) publish(e *CookieEvent, state uint16) {
	out := d.outputs[state]
	e.ExtraKnown, e.ExtraForms = out.flag, out.form
}
