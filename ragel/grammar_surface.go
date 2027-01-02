package ragel

import (
	"fmt"
	mbits "math/bits"
)

// Population binds numerical counters to the alphabet that declares
// them. Independent subscribers can request further structural detail.
type Population struct {
	Counted [256]bool
	Totals  [256]uint8
	Trim    [256]bool
}

func (a *Population) bind(s *SurfaceSpec) (*SurfaceSpec, error) {
	if a == nil || s == nil {
		return s, nil
	}
	x := *s
	if x.Counted != ([256]bool{}) && x.Counted != a.Counted || x.Totals != ([256]uint8{}) && x.Totals != a.Totals || x.Trim != ([256]bool{}) && x.Trim != a.Trim {
		return nil, fmt.Errorf("ragel: conflicting population declarations")
	}
	x.Counted, x.Totals, x.Trim = a.Counted, a.Totals, a.Trim
	return &x, nil
}

// SurfaceSpec collects byte classes and independent delimiter balances over
// the same symbols as the lexicon. Line and block comments have two-byte
// openers. Block comments have a two-byte terminator. An empty delimiter
// disables the corresponding operator.
type SurfaceSpec struct {
	// Counted requests a population count and a distinct count. The
	// presence mask is shared with ViewFacts, so no bitmap is duplicated.
	Counted [256]bool
	// Totals declares eight overlapping symbol classes, one per bit.
	// Trim marks an optional outside alphabet, independent of Totals.
	Totals                          [256]uint8
	Trim                            [256]bool
	CheckUTF8                       bool
	Syntax                          bool
	Flags                           [256]uint16
	Quotes, Pairs                   string
	Escape                          byte
	LineOpen, BlockOpen, BlockClose string
	LineEnd, ExceptBeforeLine       byte
	// An infix quote between letters is literal unless preceded by an
	// isolated prefix letter from Prefixes. Deferred by at most one byte.
	Infix    byte
	Prefixes string
	// Word sets reference the shared AC. Interior markers also require a
	// following symbol and a view at least Minimum bytes long.
	Markers, Interior uint64
	Minimum           int
}

type SurfaceFacts struct {
	Window                 SyntaxWindow
	WindowKnown            bool
	Count, Distinct        int
	Totals                 [8]uint32
	Trimmed                int
	UTF8Checked, ValidUTF8 bool
	// Depth counts independent pairs, including literals. Imbalance
	// follows the quote-aware surface used by local productions.
	Depth, Quotes    int
	Committed        bool
	Imbalance        int
	Flags            uint16
	Unclosed, Marked bool
}

type surfaceTable struct {
	SurfaceSpec
	paren [256]int8
	flags [256]uint8
	plain [256]bool
}

const (
	surfaceQuote uint8 = 1 << iota
	surfacePrefix
)

func compileSurface(spec *SurfaceSpec, lex *grammarLexicon) (*surfaceTable, error) {
	if spec == nil {
		return nil, nil
	}
	if len(spec.Pairs)%2 != 0 || len(spec.Pairs) > 16 || len(spec.LineOpen) != 0 && len(spec.LineOpen) != 2 ||
		len(spec.BlockOpen) != len(spec.BlockClose) || len(spec.BlockOpen) != 0 && len(spec.BlockOpen) != 2 ||
		(spec.Markers|spec.Interior)&^lex.ids != 0 || spec.Minimum < 0 {
		return nil, fmt.Errorf("ragel: invalid surface declaration")
	}
	p := &surfaceTable{SurfaceSpec: *spec}
	for i := 0; i < len(p.Pairs); i++ {
		c := p.Pairs[i]
		if p.paren[c] != 0 {
			return nil, fmt.Errorf("ragel: repeated delimiter")
		}
		sign := int8(i/2 + 1)
		if i%2 == 1 {
			sign = -sign
		}
		p.paren[c] = sign
	}
	for i := 0; i < len(p.Quotes); i++ {
		p.flags[p.Quotes[i]] |= surfaceQuote
	}
	for i := 0; i < len(p.Prefixes); i++ {
		p.flags[p.Prefixes[i]] |= surfacePrefix
	}
	// Compile symbols with no delimiter, quote or trim transitions.
	for i := 0; i < 128; i++ {
		b := byte(i)
		p.plain[b] = grammarIdent(b) && p.paren[b] == 0 && p.flags[b]&surfaceQuote == 0 &&
			!p.Trim[b] && (len(p.LineOpen) == 0 || b != p.LineOpen[0]) &&
			(len(p.BlockOpen) == 0 || b != p.BlockOpen[0])
	}
	return p, nil
}

// The surface projection needs only bounded counters and delimiter
// state. Aggregate consumers share this operator without an island stack,
// identifier matcher, decoding lane or expression evaluator.
type surfaceCursor struct {
	surfaceState surfaceState
	last, quote  byte
	escape       bool
}
type surfaceState struct {
	window                                                                 syntaxWindowAccum
	seen                                                                   bool
	utf8                                                                   uint8
	leading                                                                int
	levels                                                                 [8]int
	counts                                                                 [8]int
	previous                                                               byte
	line, block, pending, maybeLine, tail, infix, priorMarker, dirtyParens bool
}

// surface updates the quote state shared by local groups and counters.
// True means the current symbol belongs to a quote or comment.
func (l *surfaceCursor) surface(t *surfaceTable, v *ViewFacts, b byte) bool {
	st := &l.surfaceState
	prev := st.previous
	st.previous = l.last
	v.Surface.Flags |= t.Flags[b]
	if t.Syntax {
		st.window.push(v.Bytes, b)
	}
	if bits := t.Totals[b]; bits != 0 {
		for ; bits != 0; bits &= bits - 1 {
			i := mbits.TrailingZeros8(bits)
			v.Surface.Totals[i]++
		}
	}
	if t.Trim[b] {
		if v.Surface.Trimmed == 0 {
			st.leading++
		}
	} else {
		v.Surface.Trimmed = v.Bytes + 1 - st.leading
	}
	if t.CheckUTF8 && st.utf8 != 12 && (b >= 128 || st.utf8 != 0) {
		st.utf8 = stepUTF8State(st.utf8, b)
	}
	if t.Counted[b] {
		v.Surface.Count++
		if !l.surfaceState.seen {
			v.Surface.Distinct++
		}
	}
	if q := t.paren[b]; q > 0 {
		st.dirtyParens = true
		st.levels[q-1]++
		v.Surface.Depth = max(v.Surface.Depth, st.levels[q-1])
	} else if q < 0 && st.levels[-q-1] != 0 {
		st.levels[-q-1]--
	}
	if t.flags[b]&surfaceQuote != 0 {
		v.Surface.Quotes++
	}
	if v.Words&t.Interior != 0 {
		st.priorMarker = true
	}
	return l.surfaceTransition(t, v, b, prev)
}

func (l *surfaceCursor) surfaceTransition(t *surfaceTable, v *ViewFacts, b, prev byte) bool {
	st := &l.surfaceState
	if st.line {
		if b == t.LineEnd {
			st.line = false
		}
		return true
	}
	if st.block {
		if st.tail && b == t.BlockClose[1] {
			st.block = false
			st.tail = false
		} else {
			st.tail = b == t.BlockClose[0]
		}
		return true
	}
	if st.infix {
		st.infix = false
		if isAlphaASCII(b) {
			l.quote = 0
		}
	}
	if l.quote != 0 {
		if l.escape {
			l.escape = false
		} else if t.Escape != 0 && b == t.Escape {
			l.escape = true
		} else if b == l.quote {
			l.quote = 0
		}
		return true
	}
	if st.pending {
		st.pending = false
		if st.maybeLine && b == t.LineOpen[1] {
			st.line = true
			return true
		}
		if len(t.BlockOpen) != 0 && l.last == t.BlockOpen[0] && b == t.BlockOpen[1] {
			st.block = true
			return true
		}
	}
	st.maybeLine = len(t.LineOpen) != 0 && b == t.LineOpen[0] && (t.ExceptBeforeLine == 0 || l.last != t.ExceptBeforeLine)
	st.pending = st.maybeLine || len(t.BlockOpen) != 0 && b == t.BlockOpen[0]
	if t.flags[b]&surfaceQuote != 0 {
		l.quote = b
		st.infix = b == t.Infix && isAlphaASCII(l.last) && (t.flags[l.last]&surfacePrefix == 0 || isAlphaASCII(prev))
		return false // the opener terminates an identifier
	}
	k := t.paren[b]
	if k > 0 {
		st.dirtyParens = true
		st.counts[k-1]++
		v.Surface.Imbalance++
	} else if k < 0 {
		if st.counts[-k-1] > 0 {
			st.counts[-k-1]--
			v.Surface.Imbalance--
		} else {
			v.Surface.Imbalance++
		}
	}
	return false
}

func (l *surfaceCursor) finishSurface(t *surfaceTable, v *ViewFacts) {
	v.Surface.Committed = true
	if t.Syntax {
		v.Surface.Window = l.surfaceState.window.finish(v.Bytes)
		v.Surface.WindowKnown = true
	}
	v.Surface.UTF8Checked = t.CheckUTF8
	v.Surface.ValidUTF8 = t.CheckUTF8 && l.surfaceState.utf8 == 0
	v.Surface.Unclosed = l.quote != 0
	v.Surface.Marked = v.Words&t.Markers != 0 || l.surfaceState.priorMarker && v.Bytes >= t.Minimum
}

// All commutative properties are homomorphisms of the terminal histogram.
// They are materialized before yielding the cursor. No input is replayed.
func (h *frequencyTable) aggregateSurface(t *surfaceTable, v *ViewFacts) {
	o := &v.Surface
	o.Count, o.Distinct, o.Quotes = 0, 0, 0
	o.Totals = [8]uint32{}
	for i, n := range h {
		if n == 0 {
			continue
		}
		v.Mask[i>>6] |= 1 << (i & 63)
		o.Flags |= t.Flags[i]
		if t.Counted[i] {
			o.Count += n
			o.Distinct++
		}
		if t.flags[i]&surfaceQuote != 0 {
			o.Quotes += n
		}
		for a := t.Totals[i]; a != 0; a &= a - 1 {
			o.Totals[mbits.TrailingZeros8(a)] += uint32(n)
		}
	}
}
