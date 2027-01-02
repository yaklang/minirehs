package ragel

import "errors"

// WordReductionSpec selects side outputs of a WordPlan traversal. Whole
// matches the complete word, Prefix accumulates accepted initial prefixes,
// and Exact preserves the case-sensitive dictionary's declaration index.
// Decimal adds a bounded value for short digit runs. URLPreview uses
// the unpadded URL alphabet and the Base64WordPreview eligibility rules.
// OmitFieldStats disables field-wide masks, pair tracking and counts.
// No input is retained by a compiled plan or by any event.
type WordReductionSpec struct {
	Sections *WordSections
	// Separators labels gaps between maximal words in TextReader.
	// Zero is reserved for the absence of a known delimiter.
	Separators                          [256]uint8
	Exact                               *ExactWords
	Whole, Prefix                       *ASCIIClassifier
	Decimal, URLPreview, OmitFieldStats bool
}

// WordReduction shares the compiled tries and classifiers. Its first
// column combines the live root transitions and per-byte projections.
// Plain WordPlan cursors do not allocate or execute any of these lanes.
type WordReduction struct {
	spec        WordReductionSpec
	first       [256]wordStart
	emptyPrefix uint64
}

type wordStart struct {
	exact, whole, prefix uint16
	sextet, classes      byte
}

// CompileWordReduction snapshots the selection of immutable recognizers.
// State zero is absorbing in each one. Only live transitions advance.
func CompileWordReduction(s WordReductionSpec) (*WordReduction, error) {
	if s.Sections != nil && s.Sections.forms == nil || s.Exact != nil && len(s.Exact.out) < 2 ||
		s.Whole != nil && len(s.Whole.next) < 2 ||
		s.Prefix != nil && len(s.Prefix.next) < 2 {
		return nil, errors.New("ragel: uncompiled word classifier")
	}
	r := &WordReduction{spec: s}
	if s.Prefix != nil {
		r.emptyPrefix = s.Prefix.output[1]
	}
	for b := range r.first {
		c := &r.first[b]
		if s.Exact != nil {
			c.exact = s.Exact.next[s.Exact.width+int(s.Exact.class[b])]
		}
		if s.Whole != nil {
			c.whole = s.Whole.next[1][b]
		}
		if s.Prefix != nil {
			c.prefix = s.Prefix.next[1][b]
		}
		if s.URLPreview {
			c.classes = tokenClass[b]
			v := tokenSextets[b]
			if v >= 256 || v&64 != 0 { // invalid or standard-only punctuation
				c.sextet = 255
			} else {
				c.sextet = byte(v & 63)
			}
		}
	}
	return r, nil
}

// WordFacts is one maximal word, in the coordinates of the supplied view.
// Final is true only at actual EOF with no trailing delimiter. SmallDecimal
// is set for one to three decimal digits. LeadingZero describes the first
// digit, independently of the rest of the word.
type WordFacts struct {
	WordSpan
	// Section is a one-based offset within this word, or zero for no match.
	Section                                   int
	Whole, Prefix                             uint64
	Exact                                     uint16
	Decimal                                   uint16
	SmallDecimal, LeadingZero, Preview, Final bool
}

// WordReader owns one logical field. Read includes any consumed delimiter.
// Mask, Count and Pairs have the same scope as WordCursor. A false callback
// terminates immediately at the committed word boundary and sets Stopped.
type WordReader struct {
	reduction   *WordReduction
	plan        *WordPlan
	Read, Count int
	Mask        [4]uint64
	Pairs       byte
	Stopped     bool
	prev        uint16
	done        bool
	run         wordRun
	wordProjection
}

// wordProjection runs on a word boundary stream. The owner supplies
// transitions and offsets, so attachment never creates a second lexer.
type wordProjection struct {
	section       sectionCursor
	state         wordStart
	prefix        uint64
	decimal       uint16
	small, zero   bool
	preview       wordPreview
	previewActive bool
}

// Start binds a compiled reduction to an existing word alphabet. The
// reduction does not own or duplicate the trigram table.
func (p *WordReduction) Start(w *WordPlan) WordReader {
	return WordReader{reduction: p, plan: w}
}

// Feed may split a word at any byte. No pending word is emitted until the
// delimiter or EOF. A stopped or failed field cannot be resumed.
func (s *WordReader) Feed(chunk []byte, final bool, visit func(WordFacts) bool) GrammarStatus {
	w, p := s.plan, s.reduction
	if s.done || p == nil || w == nil {
		return Invalid
	}
	if len(chunk) > int(^uint(0)>>1)-s.Read {
		s.done = true
		return Overflow
	}
	for i, c := range chunk {
		e := w.alphabet[c]
		if !p.spec.OmitFieldStats {
			s.Mask[c>>6] |= 1 << (c & 63)
			s.Count += e.count()
			if s.prev != 0 {
				s.Pairs |= w.second[s.prev-1][c]
			}
			s.prev = e.row()
		}
		pos := s.Read
		s.Read++
		if !s.run.extend(w, e) {
			if !s.closeWord(pos, false, visit) {
				return Partial
			}
			s.run = wordRun{span: WordSpan{Start: s.Read}}
			continue
		}
		n := pos - s.run.span.Start
		s.wordProjection.advance(p, c, n, !final || len(chunk)-i >= wordPreviewMin)
	}
	if !final {
		if s.Read > s.run.span.Start {
			return Partial | Pending
		}
		return Partial
	}
	s.done = true
	if !s.closeWord(s.Read, true, visit) {
		return Partial
	}
	return 0
}

func (s *WordReader) closeWord(end int, final bool, visit func(WordFacts) bool) bool {
	if end == s.run.span.Start || visit == nil {
		return true
	}
	x := s.wordProjection.result(s.reduction, s.run.span, end, final)
	if visit(x) {
		return true
	}
	s.Stopped, s.done = true, true
	return false
}

const (
	wordPreviewMin   = 16
	wordPreviewLimit = 680
)

// wordPreview reduces the same bounded, unpadded URL alphabet as
// Base64WordPreview. One previous sextet suffices. An exact count of
// decoded classes subsumes the non-printable lower-bound prefilter.
type wordPreview struct {
	counts         uint32
	prev, classes  byte
	invalid, magic bool
}

func (s *wordPreview) step(c wordStart, pos int) {
	if c.sextet == 255 {
		s.invalid = true
		return
	}
	s.classes |= c.classes
	v := c.sextet
	var b byte
	switch pos & 3 {
	case 0:
		s.prev = v
		return
	case 1:
		b = s.prev<<2 | v>>4
		if pos == 1 {
			s.magic = b == 0xac
		}
	case 2:
		b = s.prev<<4 | v>>2
		if pos == 2 {
			s.magic = s.magic && b == 0xed
		}
	case 3:
		b = s.prev<<6 | v
	}
	s.counts += decodedClass[b]
	s.prev = v
}

func (s *wordPreview) accept(n int) bool {
	n = min(n, wordPreviewLimit)
	if n < wordPreviewMin || n%4 == 1 || s.invalid || s.classes&(b64Upper|b64Other) != b64Upper|b64Other ||
		n < 24 && s.classes&b64Punct == 0 {
		return false
	}
	if s.magic {
		return true
	}
	ratio := float64(s.counts&0xffff) / float64(n*3/4)
	if s.classes&b64Punct != 0 {
		return ratio >= 0.72
	}
	return s.counts>>16 != 0 && ratio >= 0.88
}

func (s *wordProjection) advance(p *WordReduction, c byte, n int, preview bool) {
	if n == 0 {
		s.state = p.first[c]
		s.prefix = p.emptyPrefix
		if p.spec.Decimal {
			s.zero = c == '0'
			s.small = c-'0' <= 9
			s.decimal = uint16(c - '0')
		}
		// A known short suffix cannot reach the preview minimum.
		// Earlier chunks cannot make this assumption.
		s.previewActive = p.spec.URLPreview && preview
		if s.previewActive {
			s.preview = wordPreview{}
		}
	} else if s.state.exact|s.state.whole|s.state.prefix != 0 || s.small {
		if q := s.state.exact; q != 0 {
			d := p.spec.Exact
			s.state.exact = d.next[int(q)*d.width+int(d.class[c])]
		}
		if q := s.state.whole; q != 0 {
			s.state.whole = p.spec.Whole.next[q][c]
		}
		if q := s.state.prefix; q != 0 {
			s.state.prefix = p.spec.Prefix.next[q][c]
		}
		if s.small {
			if n < 3 && c-'0' <= 9 {
				s.decimal = s.decimal*10 + uint16(c-'0')
			} else {
				s.small = false
			}
		}
	}
	if q := s.state.prefix; q != 0 {
		s.prefix |= p.spec.Prefix.output[q]
	}
	if t := p.spec.Sections; t != nil {
		s.section.advance(t, c, n)
	}
	if s.previewActive && n < wordPreviewLimit {
		s.preview.step(p.first[c], n)
	}
}
func (s *wordProjection) result(p *WordReduction, span WordSpan, end int, final bool) WordFacts {
	x := WordFacts{WordSpan: span, Section: s.section.hit, Prefix: s.prefix, Final: final, LeadingZero: s.zero, SmallDecimal: s.small}
	x.End = end
	if s.small {
		x.Decimal = s.decimal
	}
	if q := s.state.exact; q != 0 {
		x.Exact = p.spec.Exact.out[q]
	}
	if q := s.state.whole; q != 0 {
		x.Whole = p.spec.Whole.output[q]
	}
	if s.previewActive {
		x.Preview = s.preview.accept(end - x.Start)
	}

	return x
}
