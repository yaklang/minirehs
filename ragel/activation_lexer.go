package ragel

// The grammar needs one token and one symbol of lookahead. The token
// retains only the bounded diagnostic prefix, fingerprints and the
// terminal DFA state. In particular there is no source or cursor here.
const (
	activationSingle byte = iota
	activationWordRun
	activationNumericRun
	activationSpacingRun
	activationNaturalRun
)

type activationToken struct {
	first                  Symbol
	end, count             int
	word                   LexemeState
	physicalState          uint16
	raw, fold              uint64
	shape                  LexemeShape
	space                  int
	last, tail, run        byte
	mixed, ascii, physical bool
	prefix                 [activationPrefixSize]byte
}
type activationLexer struct {
	activationState
	token  activationToken
	spans  *activationSpans
	shared *activationSpans
	// An aligned track supplies the case of each literal through source marks.
	aligned    bool
	prefixOnly bool
	original   byte
}

type activationSpans struct {
	buf                   LexemeBuffer
	n, discarded, logical int
}

func (s *activationSpans) reset() {
	s.n, s.discarded, s.logical = 0, 0, 0
	s.buf.epoch++
}
func (s *activationSpans) put(span lexemeSpan) {
	if s.n == len(s.buf.spans) {
		s.discarded++
		return
	}
	s.buf.spans[s.n] = span
	s.n++
}
func (x *activationLexer) reset(p *ActivationPlan, decoded bool, tr *activationTrace, spans *activationSpans) {
	x.begin(p, decoded, tr)
	x.token.end = 0
	x.aligned, x.prefixOnly = false, false
	x.shared = nil
	x.spans = spans
	if spans != nil {
		spans.reset()
	}
}

// start and end are field-relative half-open source offsets. End zero
// identifies the idle state. An elision extends a run without moving
// its classifier or the prefix witness.
func (x *activationLexer) push(v Symbol) {
	t := &x.token
	if t.end != 0 {
		if x.extend(v) {
			t.end = v.End
			if x.decoded && x.spans != nil {
				x.captureUnit(v)
			}
			return
		}
		x.commit(v)
	}
	if x.decoded && v.Class == ActivationElide {
		t.end = 0
		return
	}
	t.first = v
	t.end = v.End
	t.run = activationSingle
	if x.decoded && x.spans != nil {
		x.captureUnit(v)
	}
	if v.Class != ActivationASCII {
		if v.Class == ActivationNatural || v.Class == ActivationAlternate {
			t.run = activationNaturalRun
			t.mixed, t.ascii = v.Class == ActivationAlternate, false
		}
		return
	}
	p := x.plan
	switch p.byteClass[v.Byte] {
	case p.word:
		t.run = activationWordRun
		t.count = 0
		t.mixed = false
		t.word = p.source.words.Start()
		t.physicalState = 1
		t.raw, t.fold, t.shape = lexemeOffset64, lexemeOffset64, 0
		t.physical = x.spans != nil || x.prefixOnly
		x.wordByte(v)
	case p.number:
		t.run = activationNumericRun
		t.last = v.Byte
		t.count = 1
		t.raw = uint64(v.Byte - '0')
	case p.space:
		t.run = activationSpacingRun
		t.space = -1
		if v.Byte == ' ' {
			t.space = v.Start
		}
	}
}

func (x *activationLexer) captureUnit(v Symbol) {
	if v.Source == SymbolPlus || v.Source == SymbolPercent && v.End-v.Start == 3 && v.Class == ActivationASCII {
		x.spans.put(lexemeSpan{start: v.Start, end: v.End, kind: spanForm, raw: uint64(v.Byte)})
	}
}
func (x *activationLexer) wordByte(v Symbol) {
	t := &x.token
	c := v.Byte
	w := x.plan.source.words
	t.word = t.word.advance(w.class.next, c)
	t.last = c
	if !x.decoded || t.count < len(t.prefix) {
		t.tail = c
	}
	if x.trace != nil && t.count < len(t.prefix) {
		t.prefix[t.count] = c
	}
	t.count++
	if t.physical {
		if v.Source != SymbolRaw || v.End != v.Start+1 || v.Byte >= 128 {
			t.physical = false
		} else {
			if x.aligned {
				d := x.original
				info := w.spell[d]
				if info&lexemeAccepted == 0 || d != c && byte(info) != c {
					t.physical = false
					return
				}
				if t.physicalState != 0 {
					t.physicalState = w.class.next[t.physicalState][d]
				}
				c = d
			} else {
				t.physicalState = t.word.state
			}
			t.raw, t.fold, t.shape = w.spell[c].appendByte(c, t.raw, t.fold, t.shape)
		}
	}
}
func (x *activationLexer) closeSpace() {
	t := &x.token
	if !x.aligned && !x.decoded && x.spans != nil && t.space >= 0 {
		x.spans.put(lexemeSpan{start: t.space, end: t.end, kind: spanSpaces})
	}
	t.space = -1
}
func (x *activationLexer) extend(v Symbol) bool {
	t := &x.token
	c := v.Byte
	if v.Class == ActivationElide && t.run != activationSingle {
		t.physical = false
		return true
	}
	switch t.run {
	case activationWordRun:
		if v.Class == ActivationAlternate {
			t.mixed = true
			t.physical = false
			t.count++
			return true
		}
		if v.Class != ActivationASCII || !x.plan.source.words.Accepts(c) {
			return false
		}
		x.wordByte(v)
	case activationNumericRun:
		if v.Class != ActivationASCII || c-'0' > 9 {
			return false
		}
		t.last = c
		if t.count < x.plan.source.digits {
			t.raw = t.raw*10 + uint64(c-'0')
			t.count++
		}
	case activationSpacingRun:
		if v.Class == ActivationSpace {
			return true
		}
		if v.Class != ActivationASCII || c != ' ' && c != '\t' {
			return false
		}
		if c == '\t' {
			x.closeSpace()
		} else if t.space < 0 {
			t.space = v.Start
		}
	case activationNaturalRun:
		if v.Class == ActivationAlternate {
			t.mixed = true
			return true
		}
		if v.Class == ActivationNatural {
			return true
		}
		if v.Class != ActivationASCII || !((c|32)-'a' < 26 || c-'0' < 10 || c == '_') {
			return false
		}
		t.ascii = true
	default:
		return false
	}
	return true
}

func (x *activationLexer) commit(next Symbol) {
	t := &x.token
	if s := x.spans; s != nil {
		switch t.run {
		case activationWordRun:
			if t.physical {
				word := lexemeSpan{start: t.first.Start, end: t.end, kind: spanWord, raw: t.raw, fold: t.fold, shape: t.shape, state: t.physicalState}
				s.put(word)
				if x.shared != nil {
					x.shared.put(word)
				}
			} else if !t.mixed {
				s.logical++
			}
		case activationNumericRun:
			if !x.aligned && !x.decoded {
				s.put(lexemeSpan{start: t.first.Start, end: t.first.Start + t.count, kind: spanDecimal, raw: t.raw})
			}
		case activationSpacingRun:
			x.closeSpace()
		}
	}
	x.accept(t, next)
}
func (x *activationLexer) seal(n int) uint32 {
	if x.token.end != 0 {
		x.commit(Symbol{})
		x.token.end = 0
	}
	return x.finish(n)
}
