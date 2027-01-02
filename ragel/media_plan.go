package ragel

import (
	"errors"
	"math/bits"
	"strings"
)

// MediaScope defines the anchor for a media word. MediaWhole includes
// parameters and source whitespace. The essence stops at the first ';'.
// The subtype begins after the first slash. The two component views trim
// surrounding ASCII space. Neither changes the original input.
type MediaScope uint8

const (
	MediaWhole MediaScope = iota
	MediaEssence
	MediaSubtype
)

// MediaTerm reuses the grammar's WordID and Class namespaces. Media
// literals fold only ASCII letters. Exact, prefix, suffix and contains
// share a single automaton. Intern declares a canonical lower-case
// spelling for a whole-field exact match.
type MediaTerm struct {
	ID     WordID
	Text   string
	Match  WordMatch
	Scope  MediaScope
	Class  Class
	Intern bool
}

type MediaSpec struct {
	Syntax QualifiedSyntax
	Terms  []MediaTerm
	Tags   [256]uint16
}

type MediaPlan struct {
	syntax      qualifiedTable
	lex         grammarLexicon
	tags        [256]uint16
	scopes      [3]uint64
	anchorWidth [3]uint8
	intern      uint64
	spellings   [64]string
	fast        [65]*mediaLiteral
}

func CompileMediaPlan(s MediaSpec) (*MediaPlan, error) {
	if len(s.Terms) == 0 || len(s.Terms) > 64 {
		return nil, errors.New("ragel: invalid media vocabulary size")
	}
	p := &MediaPlan{tags: s.Tags}
	if err := p.syntax.compile(s.Syntax); err != nil {
		return nil, err
	}
	words := make([]Word, len(s.Terms))
	for i, t := range s.Terms {
		if t.Scope > MediaSubtype || t.Match > WordContains || t.Intern && (t.Scope != MediaWhole || t.Match != WordExact) {
			return nil, errors.New("ragel: invalid media scope, anchor or interning")
		}
		for j := 0; j < len(t.Text); j++ {
			if t.Text[j] >= 128 {
				return nil, errors.New("ragel: media terms require ASCII")
			}
		}
		words[i] = Word{ID: t.ID, Text: t.Text, Match: t.Match, Class: t.Class, FoldASCII: true}
	}
	if err := p.lex.compile(words); err != nil {
		return nil, err
	}
	for _, t := range s.Terms {
		bit := idBit(uint64(t.ID))
		p.scopes[t.Scope] |= bit
		if t.Match != WordContains {
			p.anchorWidth[t.Scope] = max(p.anchorWidth[t.Scope], p.lex.size[t.ID-1])
		}
		if t.Intern {
			p.intern |= bit
			p.spellings[t.ID-1] = asciiLowerString(t.Text)
		}
	}
	p.compileLiterals()
	return p, nil
}

// One representative per declared length is sufficient. A matching
// prefix has exactly the same continuation state as the streaming
// engine, including delayed suffixes. On a mismatch the initial bytes
// are committed once and execution resumes at the unconsumed byte.
type mediaLiteral struct {
	text     string
	prefixes []MediaReader
	full     MediaFacts
}

func (p *MediaPlan) compileLiterals() {
	for i := byte('a'); i <= 'z'; i++ {
		if p.tags[i] != p.tags[i-32] {
			return
		}
	}
	for _, text := range p.spellings {
		n := len(text)
		if n == 0 || p.fast[n] != nil {
			continue
		}
		lit := &mediaLiteral{text: text, prefixes: make([]MediaReader, n)}
		r := MediaReader{plan: p}
		data := []byte(text)
		for j := range data {
			lit.prefixes[j] = r
			r.consume(data[j:j+1], nil)
		}
		r.finish(&lit.full)
		p.fast[n] = lit
	}
}

// MediaFacts holds absolute, half-open source bounds. Empty components
// have zero length. Values are positive lexical observations even when
// a declaration is malformed. Invalid/Recovered never certifies a decoder.
// Canonical is nonempty only for a registered exact wire spelling.
type MediaFacts struct {
	plan                                   *MediaPlan
	Start, End                             int
	EssenceStart, EssenceEnd, SubtypeStart int
	Words                                  uint64
	Classes                                Class
	Canonical                              string
	Tags                                   uint16
	PrefixTags                             uint16 // Tags before the first parameter separator, including padding.
	Status                                 GrammarStatus
	Parameters, NonASCII, Upper            bool
}

func (v *MediaFacts) Has(id WordID) bool { return v.Words&idBit(uint64(id)) != 0 }

// MediaReader is the state of a single header value. Only the optional
// lower-case destination is borrowed. Parameters remain opaque. A caller
// that needs a case-sensitive parameter takes it from the original input.
type MediaReader struct {
	plan                                                 *MediaPlan
	lower                                                []byte
	facts                                                MediaFacts
	ends                                                 uint64
	ac                                                   uint16
	started, slash, subtype, space, quote, escaped, done bool
}

func (r *MediaReader) Reset(p *MediaPlan, start int, lower []byte) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	*r = MediaReader{plan: p, lower: lower}
	f := &r.facts
	f.Start, f.End, f.EssenceStart, f.EssenceEnd, f.SubtypeStart = start, start, start, start, start
	return nil
}

func (r *MediaReader) Status() GrammarStatus {
	st := r.facts.Status
	if !r.done && r.plan != nil {
		st |= Partial
		if r.quote || r.escaped || !r.subtype {
			st |= Pending
		}
	}
	return st
}

// Feed consumes every source byte once. A short output retains facts,
// marks Overflow, and never changes the lexical result.
func (r *MediaReader) Feed(b []byte) error {
	if r.plan == nil || r.done {
		return errGrammarLifecycle
	}
	if len(b) > int(^uint(0)>>1)-r.facts.End {
		return errGrammarOffset
	}
	r.consume(b, r.lower)
	return nil
}

func (r *MediaReader) End(out *MediaFacts) error {
	if r.plan == nil || r.done || out == nil {
		return errGrammarLifecycle
	}
	r.finish(out)
	return nil
}

// ReadInto is the whole-buffer form of Reset, Feed, End at offset zero.
// A nil lower destination requests facts only.
func (p *MediaPlan) ReadInto(b, lower []byte, out *MediaFacts) {
	if len(b) < len(p.fast) {
		if lit := p.fast[len(b)]; lit != nil {
			upper := false
			for i, c := range b {
				low := asciiLowerLUT[c]
				if low != lit.text[i] {
					r := lit.prefixes[i]
					r.facts.Upper = upper
					if lower != nil && copy(lower, lit.text[:i]) < i {
						r.facts.Status |= Overflow
					}
					r.consume(b[i:], lower)
					r.finish(out)
					return
				}
				upper = upper || low != c
			}
			*out = lit.full
			out.Upper = upper
			if lower != nil && copy(lower, lit.text) < len(b) {
				out.Status |= Overflow
			}
			return
		}
	}
	r := MediaReader{plan: p}
	r.consume(b, lower)
	r.finish(out)
}

func (r *MediaReader) finish(out *MediaFacts) {
	r.done = true
	f, p := &r.facts, r.plan
	f.plan = p
	if !r.subtype || r.quote || r.escaped {
		f.Status |= Invalid | Recovered
	}
	if !r.subtype {
		f.SubtypeStart = f.EssenceEnd
	}
	f.Words |= r.ends
	f.Classes = p.lex.classify(f.Words)
	if hit := f.Words & p.intern; hit != 0 {
		f.Canonical = p.spellings[bits.TrailingZeros64(hit)]
	}
	*out = *f
}

func (r *MediaReader) consume(b, lower []byte) {
	for _, c := range b {
		r.put(c, lower)
	}
}

// put also drives the HTTP line cursor. It never retains the destination.
func (r *MediaReader) put(c byte, lower []byte) {
	f, p := &r.facts, r.plan
	pos := f.End
	f.End++
	low := asciiLowerLUT[c]
	if c != low {
		f.Upper = true
	}
	if c >= 128 {
		f.NonASCII = true
	}
	f.Tags |= p.tags[c]
	if !f.Parameters && c != p.syntax.Separator {
		f.PrefixTags |= p.tags[c]
	}
	if lower != nil {
		if k := pos - f.Start; k < len(lower) {
			lower[k] = low
		} else {
			f.Status |= Overflow
		}
	}
	if p.syntax.invalid[c] {
		f.Status |= Invalid | Recovered
	}
	var hits uint64
	r.ac, hits, _ = p.lex.ac[1].Step(r.ac, c)
	// End-anchored matches expire when their own scope advances.
	// Whitespace delays the commit and never moves a trimmed end.
	r.ends &^= p.scopes[MediaWhole]
	if f.Parameters {
		if r.escaped {
			r.escaped = false
		} else if r.quote && c == p.syntax.Escape {
			r.escaped = true
		} else if c == p.syntax.Quote {
			r.quote = !r.quote
		}
		hits &= p.scopes[MediaWhole]
	} else if c == p.syntax.Separator {
		f.Parameters = true
		hits &= p.scopes[MediaWhole]
	} else if p.syntax.trim[c] {
		if r.started {
			r.space = true
		}
		hits &= p.scopes[MediaWhole]
	} else {
		r.ends &= p.scopes[MediaWhole]
		if !r.started {
			r.started = true
			f.EssenceStart = pos
		}
		if r.space {
			f.Status |= Invalid | Recovered
			r.space = false
		}
		if c == p.syntax.Qualifier && !r.slash {
			if pos == f.EssenceStart {
				f.Status |= Invalid | Recovered
			}
			r.slash = true
		} else {
			if !p.syntax.name[c] {
				f.Status |= Invalid | Recovered
			}
			if r.slash && !r.subtype {
				f.SubtypeStart = pos
				r.subtype = true
			}
		}
		f.EssenceEnd = pos + 1
		if !r.subtype {
			hits &^= p.scopes[MediaSubtype]
		}
	}
	for mask := hits; mask != 0; mask &= mask - 1 {
		k := bits.TrailingZeros64(mask)
		bit := uint64(1) << k
		start := f.Start
		if p.scopes[MediaEssence]&bit != 0 {
			start = f.EssenceStart
		}
		if p.scopes[MediaSubtype]&bit != 0 {
			start = f.SubtypeStart
		}
		first := pos + 1 - int(p.lex.size[k])
		if first < start || (first != start && bit&(p.lex.modes[WordPrefix]|p.lex.modes[WordExact]) != 0) {
			continue
		}
		if bit&(p.lex.modes[WordSuffix]|p.lex.modes[WordExact]) != 0 {
			r.ends |= bit
		} else {
			f.Words |= bit
		}
	}
}

// UnicodeAnchors projects exact, prefix and suffix declarations onto the
// Unicode-trimmed component edges of the same spelling. The whole-field and
// contains occurrences are unchanged. No separator is searched again.
// The spelling uses offsets relative to Start, without source padding.
func (f *MediaFacts) UnicodeAnchors(spelling string) (Class, bool) {
	if f == nil || f.plan == nil || len(spelling) != f.End-f.Start {
		return 0, false
	}
	if !f.NonASCII {
		return f.Classes, true
	}
	p := f.plan
	words := f.Words
	end := f.EssenceEnd - f.Start
	if end < 0 || end > len(spelling) {
		return 0, false
	}
	for scope := MediaEssence; scope <= MediaSubtype; scope++ {
		width := int(p.anchorWidth[scope])
		if width == 0 {
			continue
		}
		start := f.EssenceStart - f.Start
		if scope == MediaSubtype {
			start = f.SubtypeStart - f.Start
		}
		if start < 0 || start > end {
			return 0, false
		}
		s := spelling[start:end]
		trimmed := strings.TrimSpace(s)
		if len(s) == len(trimmed) {
			continue
		}
		mask := p.scopes[scope] & (p.lex.modes[WordExact] | p.lex.modes[WordPrefix] | p.lex.modes[WordSuffix])
		words &^= mask
		// An anchor cannot consume bytes outside its compiled maximum length.
		// Intersecting windows use one cursor. Disjoint windows restart exactly
		// once at the suffix and never materialize or visit the interior.
		n := len(trimmed)
		if n <= 2*width {
			words |= p.anchorHits(trimmed, mask, 0, n)
		} else {
			left := mask & p.lex.modes[WordPrefix]
			right := mask & p.lex.modes[WordSuffix]
			if left != 0 {
				words |= p.anchorHits(trimmed, left, 0, width)
			}
			if right != 0 {
				words |= p.anchorHits(trimmed, right, n-width, n)
			}
		}
	}
	if words == f.Words {
		return f.Classes, true
	}
	return p.lex.classify(words), true
}

func (p *MediaPlan) anchorHits(s string, mask uint64, from, to int) (out uint64) {
	var state uint16
	for i := from; i < to; i++ {
		var hits uint64
		state, hits, _ = p.lex.ac[1].Step(state, s[i])
		hits &= mask
		if i+1 != len(s) {
			hits &= p.lex.modes[WordPrefix]
		}
		out |= hits & p.lex.modes[WordSuffix]
		for x := hits &^ p.lex.modes[WordSuffix]; x != 0; x &= x - 1 {
			k := bits.TrailingZeros64(x)
			if i+1 == int(p.lex.size[k]) {
				out |= 1 << k
			}
		}
	}
	return out
}

// MediaReference is a message-level control fact. The first source
// interval survives a conflict, but its classes can no longer select
// work. The original MediaFacts for each occurrence remain independent.
type MediaReference struct {
	Start, End int
	Classes    Class
	Status     GrammarStatus
	Present    bool
}

// BindMedia transfers a completed fact, never the original header bytes.
// The stream and value must share the same compiled vocabulary. Reset
// starts a new message and clears any ambiguity.
func (s *GrammarStream) BindMedia(f *MediaFacts) error {
	if s.plan == nil || s.active || f == nil || f.plan == nil || s.plan.media != f.plan {
		return errGrammarLifecycle
	}
	s.media.commit(f, 0)
	return nil
}

func (m *MediaReference) commit(f *MediaFacts, base int) {
	if m.Present {
		m.Status |= f.Status | Invalid | Recovered
	} else {
		*m = MediaReference{Start: base + f.Start, End: base + f.End, Classes: f.Classes, Status: f.Status, Present: true}
	}
	if m.Status != 0 {
		m.Classes = 0
	}
}

func (s *GrammarStream) Media() MediaReference { return s.media }
