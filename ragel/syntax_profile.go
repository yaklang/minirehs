package ragel

import "math"

// FieldProfile describes all bytes emitted by one declared field decoder,
// or the input itself for FieldIdentity. Frequencies and ordered class
// pairs include whitespace and zero bytes. The histogram, transitions and
// sketch share a single coordinate space with the corresponding grammar.
// They are not pooled with heuristic normalization or Base64 tracks.
//
// Complete means the byte budget covered the field and the decoder
// finished successfully. A token, depth or source-map limit can coexist
// with a complete byte profile. Check the syntax summary separately.
// ValidUTF8 describes the observed bytes even on a failed conversion.
type FieldProfile struct {
	Encoding            FieldEncoding
	Complete, ValidUTF8 bool
	Bytes               uint32
	Frequency           [256]uint32
	// Transition classes in row and column order are letters (also
	// underscore and non-ASCII bytes), digits, quotes, brackets (including
	// angle brackets), punctuation, and spaces or ASCII controls.
	Transitions                [6][6]uint32
	AdjacentLetters, CaseFlips uint32      // consecutive ASCII letters only
	Repeats                    uint32      // consecutive identical bytes
	Sketch                     [12]float32 // same algorithm as StreamStats.RawSketch12
}

// Cache the logarithm only. Caching n*log2(n) would also round the
// product before adding it, changing answers on targets with FMA.
var fieldLog2 = func() (x [4097]float64) {
	for i := 1; i < len(x); i++ {
		x[i] = math.Log2(float64(i))
	}
	return
}()

// Both wire widths and bounded profile counters share the same weights.
// Check the bound before any narrowing, including on 64-bit platforms.
func fieldCountLog2[T int | uint32](n T) float64 {
	if uint(n) < uint(len(fieldLog2)) {
		return fieldLog2[n]
	}
	return math.Log2(float64(n))
}

// Entropy returns empirical Shannon entropy, in bits per output byte.
func (p *FieldProfile) Entropy() float64 {
	if p.Bytes < 2 {
		return 0
	}
	var sum float64
	for _, n := range p.Frequency[:] {
		if n > 1 {
			sum += float64(n) * fieldCountLog2(n)
		}
	}
	return max(0, fieldCountLog2(p.Bytes)-sum/float64(p.Bytes))
}

type fieldProfileState struct {
	out                    FieldProfile
	sketch                 sketchAccum
	grams                  *fieldGramState
	group                  *gramGroup
	collectGrams, reuseRaw bool
	last, class, utf8      byte
}

func (p *fieldProfileState) reset(grams bool) {
	*p = fieldProfileState{grams: p.grams, collectGrams: grams}
	if grams {
		if p.grams == nil {
			p.grams = new(fieldGramState)
		} else {
			*p.grams = fieldGramState{}
		}
	}
}

// The pending word can straddle the point at which a decoder forks.
// Keep any previously allocated scratch local to the destination lane.
func (p *fieldProfileState) fork(prefix *fieldProfileState) {
	if prefix.out.Bytes == 0 {
		p.reset(prefix.collectGrams)
		return
	}
	grams := p.grams
	*p = *prefix
	p.grams = grams
	if p.collectGrams {
		if p.grams == nil {
			p.grams = new(fieldGramState)
		}
		*p.grams = *prefix.grams
	}
}

// A decoder which never forked only needs the finished outputs. Preserve
// distinct borrowed profiles and gram buffers for each requested encoding.
func (p *fieldProfileState) snapshot(raw *fieldProfileState, mode FieldEncoding, g *gramGroup) {
	p.out, p.collectGrams = raw.out, raw.collectGrams
	p.out.Encoding = mode
	p.group = nil
	if p.collectGrams {
		g.owner = raw
		g.pending |= 1 << mode
		raw.group, p.group = g, g
	}
}

func profileClass(b byte) byte {
	switch {
	case b|32 >= 'a' && b|32 <= 'z' || b == '_' || b >= 128:
		return 0
	case b >= '0' && b <= '9':
		return 1
	case b == '\'' || b == '"' || b == '`':
		return 2
	case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
		return 3
	case b <= 32 || b == 127:
		return 5
	default:
		return 4
	}
}

var profileClasses = func() (t [256]byte) {
	for b := range t {
		t[b] = profileClass(byte(b))
	}
	return
}()

func (p *fieldProfileState) push(b byte) {
	q := &p.out
	if p.collectGrams {
		p.grams.push(q.Bytes, b)
	}
	k := profileClasses[b]
	if p.reuseRaw {
		if q.Bytes > 0 {
			q.Transitions[p.class][k]++
		}
		q.Bytes++
		p.class = k
		return
	}
	if q.Bytes > 0 {
		q.Transitions[p.class][k]++
		if b == p.last {
			q.Repeats++
		}
		if (b|32)-'a' < 26 && (p.last|32)-'a' < 26 {
			q.AdjacentLetters++
			if (p.last^b)&32 != 0 {
				q.CaseFlips++
			}
		}
	}
	q.Bytes++
	q.Frequency[b]++
	p.last, p.class = b, k
	p.utf8 = stepUTF8State(p.utf8, b)
	p.sketch.push(b)
}

// FieldProfile borrows the completed scan's observation until Reset.
// A malformed escape leaves the decoded prefix available with Complete
// false. A prefix shared by both grammars contributes exactly once.
func (s *SyntaxState) FieldProfile() *FieldProfile {
	if s == nil || !s.done || !s.opts.FieldProfile || s.profile == nil {
		return nil
	}
	return &s.profile.out
}

// FieldProfile returns the optional profile for the raw track's declared
// field interpretation. Its lifetime matches TrackSyntax.
func (sc *Scratch) FieldProfile() *FieldProfile {
	if sc == nil || sc.rawTrack.lexer.limit == 0 {
		return nil
	}
	return sc.rawTrack.grammar.FieldProfile()
}

func (s *SyntaxState) finishProfile() {
	v := &s.out
	ok := true
	if s.opts.Field != FieldIdentity {
		v = s.field.view.Summary
		if s.opts.FieldAlternatives != 0 {
			raw := &s.alternatives.raw
			raw.finish(FieldIdentity, &s.out, true)
			if v == &s.out {
				s.profile.snapshot(raw, s.opts.Field, &s.alternatives.rawGrams)
				return
			}
		}
		ok = s.field.view.ErrorAt < 0
	}
	s.profile.finish(s.opts.Field, v, ok)
}

func (state *fieldProfileState) finish(mode FieldEncoding, v *SyntaxSummary, ok bool) {
	q := &state.out
	if state.collectGrams {
		state.grams.finish()
	}
	q.Encoding = mode
	q.Complete = ok && v.Status&(SyntaxByteLimit|SyntaxTruncated) == 0 && uint64(q.Bytes) == v.Bytes
	if state.reuseRaw {
		return // the raw lane already materialized the shared statistics
	}
	q.ValidUTF8 = state.utf8 == 0
	state.sketch.finish(&q.Sketch)
	state.sketch.reset()
	state.last = 0
}
