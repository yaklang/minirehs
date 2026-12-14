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

// Entropy returns empirical Shannon entropy, in bits per output byte.
func (p *FieldProfile) Entropy() float64 {
	if p.Bytes < 2 {
		return 0
	}
	var sum float64
	for _, n := range p.Frequency {
		if n > 1 {
			sum += float64(n) * math.Log2(float64(n))
		}
	}
	return max(0, math.Log2(float64(p.Bytes))-sum/float64(p.Bytes))
}

type fieldProfileState struct {
	out               FieldProfile
	sketch            sketchAccum
	grams             *fieldGramState
	collectGrams      bool
	last, class, utf8 byte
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

func (p *fieldProfileState) push(b byte) {
	q := &p.out
	if p.collectGrams {
		p.grams.push(q.Bytes, b)
	}
	k := profileClass(b)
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
	q.ValidUTF8 = state.utf8 == 0
	state.sketch.finish(&q.Sketch)
	state.sketch.reset()
	state.last = 0
}
