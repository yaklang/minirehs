package ragel

// The hot prefix contains no stack. A field with no opening delimiter
// never initializes an element reducer. Only the live names of open
// elements can be copied at a decoder fork, never the consumed prefix.
type elementStream struct {
	data                    *elementCursor
	first                   int
	seen, nonblank, matched bool
}

func (s *elementStream) init(p *ElementPlan) {
	// A balanced name needs at least the same number of closing bytes.
	// An overlong self-closing name needs no entry at all.
	s.data = &elementCursor{names: make([]byte, p.spec.Limit/2)}
}
func (s *elementStream) reset() { *s = elementStream{data: s.data} }
func (s *elementStream) fork(old *elementStream) {
	dst := s.data
	*s = *old
	s.data = dst
	if !s.seen {
		return
	}
	store := dst.names
	*dst = *old.data
	dst.names = store
	n := dst.used
	if (dst.mode == elName || dst.mode == elAttr) && !dst.closing {
		n += dst.named
	}
	n = min(n, len(store))
	copy(store[:n], old.data.names[:n])
}

const (
	elText byte = iota
	elLess
	elName
	elAttr
	elBang
	elDash
	elComment
	elOther
	elPI
)

type elementCursor struct {
	out                                                     ElementFacts
	names                                                   []byte
	stack                                                   [32]uint16
	used, depth                                             int
	mode, prev, quote, streak                               byte
	from, named, attrBegin                                  int
	deferred, deferredEnd                                   int
	nameState                                               uint16
	name                                                    uint64
	closing, different, opened, watched, lastBody, attrTerm bool
	slash                                                   bool
	slashSignal                                             *scopeSymbols
	attrs                                                   elementAttributes
	body                                                    elementBody
	pi                                                      uint8
}

func (s *elementStream) accept(p *ElementPlan, b byte, i int, marks *scopeSymbols) {
	if marks != nil && marks.width[elementInDocument] != 0 {
		s.matched = true
	}
	if !s.seen {
		if !s.nonblank && !scopeSpace(b) {
			s.nonblank = true
			s.first = i
		}
		if b != '<' {
			return
		}
		s.seen = true
		z := s.data
		*z = elementCursor{names: z.names, deferred: -1, out: ElementFacts{Start: s.first, From: -1, To: -1, Invalid: i != s.first}}
	}
	z := s.data
	if !scopeSpace(b) {
		z.out.End = i + 1
		z.out.Tail = 0
		z.out.DocumentMatch = s.matched
		z.lastBody = b == '>'
	}
	if marks != nil {
		if marks.width[elementInBody] != 0 {
			start := i + 1 - int(marks.width[elementInBody])
			if z.deferred >= 0 && start >= z.deferred {
				z.active(z.deferred, z.deferredEnd)
			}
			if z.mode != elText && start >= z.from {
				z.watched = true
			}
		}
		for j := range p.spec.Markers {
			if n := marks.width[elementMarkers+j]; n > 0 {
				bit := uint16(1) << j
				if i+1-int(n) == s.first {
					z.out.Head |= bit
				}
				z.out.Found |= bit
				if !scopeSpace(b) {
					z.out.Tail |= bit
				}
			}
		}
	}
	if z.out.FirstSuppressed && !z.body.sealed {
		z.body.push(b, i)
	}
	z.step(p, b, i, marks)
	z.prev = b
}

func (z *elementCursor) active(a, b int) {
	if z.out.From < 0 || a < z.out.From {
		z.out.From, z.out.To = a, b
	}
	z.deferred = -1
}

func scopeName(c byte) bool {
	return isAlphaASCII(c) || c >= '0' && c <= '9' || c == '-' || c == ':' || c == '_' || c == '.'
}

func (z *elementCursor) start(i int) {
	z.mode, z.from, z.closing, z.different = elLess, i, false, false
	z.named, z.nameState, z.watched = 0, 1, false
}
func (z *elementCursor) step(p *ElementPlan, b byte, i int, m *scopeSymbols) {
	switch z.mode {
	case elText:
		if b == '<' {
			z.start(i)
		}
		return
	case elLess:
		switch b {
		case '!':
			z.mode = elBang
			return
		case '?':
			z.mode, z.pi = elPI, 0
			if z.from != z.out.Start || p.spec.Instruction == "" {
				z.out.Invalid = true
			}
			return
		case '/':
			z.mode, z.closing = elName, true
			return
		}
		z.mode = elName
		fallthrough
	case elName:
		if scopeName(b) {
			if a := p.spec.Names; a != nil && z.nameState != 0 {
				z.nameState = a.next[z.nameState][b]
			}
			if !z.out.Invalid {
				if z.closing {
					if z.depth == 0 || int(z.stack[z.depth-1])+z.named >= z.used ||
						z.names[int(z.stack[z.depth-1])+z.named] != b {
						z.different = true
					}
				} else if j := z.used + z.named; j < len(z.names) {
					z.names[j] = b
				}
			}
			z.named++
			return
		}
		if z.named == 0 {
			z.mode, z.out.Invalid = elText, true
			if b == '<' {
				z.start(i)
			}
			return
		}
		z.name = 0
		if a := p.spec.Names; a != nil {
			z.name = a.output[z.nameState]
		}
		z.mode, z.quote, z.slash, z.attrBegin, z.attrTerm = elAttr, 0, false, i, false
		if !z.closing {
			z.attrs = elementAttributes{}
		}
		fallthrough
	case elAttr:
		if z.quote != 0 {
			if b == z.quote {
				z.quote = 0
			}
		} else if b == '\'' || b == '"' {
			z.quote = b
		} else if b == '>' {
			z.close(p, i)
			z.mode = elText
			return
		}
		if z.closing {
			return
		}
		// A slash immediately followed by '>' is structural.
		if z.slash {
			z.attribute(p, '/', i-1, z.slashSignal)
		}
		z.slash = b == '/'
		if z.slash {
			z.slashSignal = m
			return
		}
		z.attribute(p, b, i, m)
	case elBang:
		if b == '-' {
			z.mode = elDash
			return
		}
		z.other(b)
	case elDash:
		if b == '-' {
			z.mode, z.streak = elComment, 0
			return
		}
		z.other(b)
	case elOther:
		if b == '>' {
			z.mode = elText
		}
	case elComment:
		if b == '>' && z.streak == 2 {
			z.mode = elText
			return
		}
		if b == '-' {
			z.streak = min(2, z.streak+1)
		} else {
			z.streak = 0
		}
	case elPI:
		if int(z.pi) < len(p.spec.Instruction) {
			if asciiLowerLUT[b] != asciiLowerLUT[p.spec.Instruction[z.pi]] {
				z.out.Invalid = true
			}
			z.pi++
		} else if int(z.pi) == len(p.spec.Instruction) {
			if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
				z.out.Invalid = true
			}
			z.pi++
		}
		if z.prev == '?' && b == '>' && i > z.from+2 {
			z.mode = elText
		}
	}
}
func (z *elementCursor) other(b byte) {
	z.out.Invalid = true
	z.mode = elOther
	if b == '>' {
		z.mode = elText
	}
}
func (z *elementCursor) attribute(p *ElementPlan, b byte, i int, m *scopeSymbols) {
	a := &z.attrs
	if !scopeSpace(b) {
		z.attrTerm = true
	}
	if m != nil && m.width[elementInAttributes] > 0 && i+1-int(m.width[elementInAttributes]) >= z.attrBegin {
		a.matched = true
	}
	a.step(&p.spec, b, i, m)
}
func (z *elementCursor) close(p *ElementPlan, i int) {
	o := &z.out
	if z.closing {
		if !o.Invalid {
			if z.depth == 0 || z.different || int(z.stack[z.depth-1])+z.named != z.used {
				// A mismatched closer is a completed invalid production.
				// Drop only its stack, preserving previously emitted facts.
				z.depth, z.used = 0, 0
				o.Invalid = true
			} else {
				z.depth--
				z.used = int(z.stack[z.depth])
			}
		}
		return
	}
	a := &z.attrs
	a.finish(&p.spec)
	o.Signal = o.Signal || a.signal
	o.BracedSignal = o.BracedSignal || a.braced
	if a.braced && o.BracedCount < 255 {
		o.BracedCount++
	}
	o.CallWithoutArrow = o.CallWithoutArrow || a.call
	o.Label = o.Label || a.label
	o.Binding = o.Binding || a.binding
	o.AttributeMatch = o.AttributeMatch || a.matched
	o.PairBits |= a.pairs
	if z.attrTerm && z.name&ElementIgnoreAttributes == 0 {
		o.BodyAttributes = true
	}
	if !z.opened {
		o.FirstSuppressed = a.suppress
	}
	z.opened = true
	marked := z.name&ElementMarked != 0 && !a.suppress
	o.Marked = o.Marked || marked
	if a.triggered || a.binding || a.matched || marked && (p.spec.InBody == nil || z.watched) {
		z.active(z.from, i+1)
	} else if marked && z.deferred < 0 && o.From < 0 {
		z.deferred, z.deferredEnd = z.from, i+1
	}
	if !z.slash && !o.Invalid {
		if z.depth >= p.spec.MaxDepth || z.used+z.named > len(z.names) {
			o.Overflow = z.depth >= p.spec.MaxDepth
			o.Invalid = true
		} else {
			z.stack[z.depth] = uint16(z.used)
			z.depth++
			z.used += z.named
		}
	}
}
func (s *elementStream) finish(p *ElementPlan) {
	if !s.seen {
		return
	}
	z := s.data
	o := &z.out
	if o.End-o.Start < 3 {
		*o = ElementFacts{Start: o.Start, End: o.End, From: -1, To: -1, Pending: true}
		return
	}
	o.Pending = z.mode != elText || z.depth != 0
	o.Balanced = !o.Invalid && !o.Pending && z.opened && z.lastBody
	o.BodyEnd = z.body.end
	o.ObjectBody = z.body.sealed && !z.body.bad && z.body.closed && z.body.last == '}'
}

type elementBody struct {
	depth                              int
	sealed, bad, closed, quote, escape bool
	last                               byte
	end                                int
}

func (s *elementBody) push(b byte, i int) {
	if b == '<' {
		s.sealed, s.end = true, i
		return
	}
	if s.bad || scopeSpace(b) && !s.quote {
		return
	}
	if s.closed || s.last == 0 && b != '{' {
		s.bad = true
		return
	}
	s.last = b
	if s.quote {
		if s.escape {
			s.escape = false
		} else if b == '\\' {
			s.escape = true
		} else if b == '"' {
			s.quote = false
		}
		return
	}
	switch b {
	case '"':
		s.quote = true
	case '{', '[':
		s.depth++
	case '}', ']':
		s.depth--
		if s.depth == 0 {
			s.closed = true
		}
	}
}
