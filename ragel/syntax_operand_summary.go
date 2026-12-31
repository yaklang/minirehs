package ragel

import "errors"

// OperandSummarySpec describes a bounded subscription to the syntax lexer.
// Printable punctuation has its byte value. Named roles occupy a disjoint
// range. Identifiers are compared exactly within an occurrence, never by a
// lossy hash, and no identifier spelling is exported.
type OperandSummarySpec struct {
	Syntax        SyntaxOptions
	Names         map[string]Role
	Name, Number  Role
	Capacity      int
	BlockComments bool
	// NameSeparator optionally declares an identifier component boundary.
	NameSeparator byte
	// Forms classify the same bounded word delivered by the lexer. Tokens
	// longer than the lexical spelling budget never have a form.
	Forms       *ASCIIClassifier
	LiteralFold *OperandLiteralSpec
}

// OperandSummaryPlan owns a private copy of the caller's declaration.
type OperandSummaryPlan struct {
	opts         SyntaxOptions
	words        map[operandKey]Role
	name, number Role
	block        bool
	separator    byte
	forms        *ASCIIClassifier
	literal      OperandLiteralSpec
}

const MaxOperandEvents = 128

type operandKey struct {
	letters [24]byte
	n       uint8
}

func operandWord(b []byte, fold bool) operandKey {
	var k operandKey
	if len(b) > len(k.letters) {
		return k
	}
	k.n = uint8(len(b))
	for i, c := range b {
		if fold && c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		k.letters[i] = c
	}
	return k
}

func CompileOperandSummary(d OperandSummarySpec) (*OperandSummaryPlan, error) {
	if d.Capacity == 0 {
		d.Capacity = MaxOperandEvents
	}
	if d.Capacity < 1 || d.Capacity > MaxOperandEvents || d.Name < 256 || d.Number < 256 || d.Name == d.Number ||
		d.Syntax.FieldAlternatives != 0 || d.Syntax.SuffixStart != 0 || d.Syntax.LocalField {
		return nil, errors.New("ragel: invalid operand subscription")
	}
	if d.Syntax.MaxTokens == 0 || d.Syntax.MaxTokens > d.Capacity {
		d.Syntax.MaxTokens = d.Capacity
	}
	if d.Forms != nil && len(d.Forms.next) < 2 {
		return nil, errors.New("ragel: invalid operand forms")
	}
	o, err := d.Syntax.limits()
	if err != nil || o.Languages == 0 {
		return nil, errSyntaxLimits
	}
	p := &OperandSummaryPlan{opts: o, name: d.Name, number: d.Number, block: d.BlockComments, separator: d.NameSeparator, forms: d.Forms, words: make(map[operandKey]Role, len(d.Names))}
	if d.LiteralFold != nil {
		v := *d.LiteralFold
		if v.Limit < 1 || v.Limit > 16 || v.MaxTerms < 2 || v.MaxTerms > MaxOperandEvents || v.Variable == 0 || v.Concatenate == 0 || v.Assign == 0 || v.Terminator == 0 || v.Variable == v.Assign || v.Terminator == v.Concatenate {
			return nil, errors.New("ragel: invalid constant fold")
		}
		p.literal = v
	}
	for word, role := range d.Names {
		key := operandWord([]byte(word), true)
		if key.n == 0 || role < 256 || p.words[key] != 0 {
			return nil, errors.New("ragel: invalid or duplicate operand word")
		}
		p.words[key] = role
	}
	return p, nil
}

// OperandAtom describes a committed token. Mate and Parent are one-based
// event ordinals. Identity is local to one summary. A zero identity cannot
// establish equality. Joined is present only on the final fragment of a
// dictionary word interrupted by contiguous block comments.
type OperandAtom struct {
	Reference                                              uint16
	Forms                                                  uint64
	TailRole                                               Role
	WordID                                                 uint64
	Unit                                                   uint16
	HasUnit, Identifier, ASCIIName                         bool
	Start, End                                             uint32
	RawStart, RawEnd                                       uint32
	Role, Joined                                           Role
	Identity, Parent, Mate, JoinStart                      uint16
	Name, Number, Upper, ShortWord, Hex, Unedited, Comment bool
}
type OperandSummary struct {
	domain            uint64
	Syntax            SyntaxSummary
	Tokens            [MaxOperandEvents]OperandAtom
	Count             int
	Changes           uint32
	Encoding          FieldEncoding
	Invalid, Overflow bool
	Folded            OperandConstant
}

func (s *OperandSummary) Complete() bool {
	return !s.Invalid && !s.Overflow && s.Syntax.Status&(SyntaxTruncated|SyntaxByteLimit|SyntaxDepthLimit|SyntaxTokenLimit) == 0 &&
		uint64(s.Syntax.Processed) == s.Syntax.Bytes && int(s.Syntax.Tokens) == s.Count
}

type operandEvents struct {
	out  OperandSummary
	keys [MaxOperandEvents]operandKey
}

// OperandSummaryReader drives a standalone field. The lexer and decoder
// share their prefix. The first distinct token inherits the committed
// prefix length carried in the lexer's own forked register bank.
type OperandSummaryReader struct {
	domain              uint64
	names               *OperandNames
	plan                *OperandSummaryPlan
	syntax              *SyntaxState
	underlying, derived operandEvents
	forked, finished    bool
}

func (p *OperandSummaryPlan) NewReader() (*OperandSummaryReader, error) {
	if p == nil {
		return nil, errSyntaxLimits
	}
	s, err := NewSyntaxState(p.opts, nil)
	if err != nil {
		return nil, err
	}
	r := &OperandSummaryReader{plan: p, syntax: s}
	s.SetLexicalReducer(r.observe)
	return r, nil
}
func (r *OperandSummaryReader) Reset() {
	r.syntax.Reset()
	r.names = nil
	r.domain = 0
	r.underlying = operandEvents{}
	r.derived = operandEvents{}
	r.forked = false
	r.finished = false
}
func (r *OperandSummaryReader) Push(part []byte) { r.syntax.Push(part) }

func (r *OperandSummaryReader) track(derived bool, n int) *operandEvents {
	if !derived {
		return &r.underlying
	}
	if !r.forked {
		r.forked = true
		n = min(n, r.underlying.out.Count)
		copy(r.derived.out.Tokens[:n], r.underlying.out.Tokens[:n])
		copy(r.derived.keys[:n], r.underlying.keys[:n])
		r.derived.out.Count = n
		r.derived.out.Overflow = r.underlying.out.Overflow && n == r.underlying.out.Count
	}
	return &r.derived
}
func (r *OperandSummaryReader) observe(reg *TokenRegisters, t SyntaxToken, b []byte, clean bool) {
	n := int(reg[0])
	lane := r.track(reg != &r.syntax.registers, n)
	if n >= len(lane.out.Tokens) || n != lane.out.Count {
		lane.out.Overflow = true
		return
	}
	a := OperandAtom{Start: t.Start(), End: t.End(), RawStart: t.Start(), RawEnd: t.End(), Name: t.Name(), Number: t.Number(), Upper: t.UpperIdentifier(), ShortWord: t.ASCIIWord(), Hex: t.EvenHexLiteral(), Unedited: clean}
	a.WordID = t.WordID()
	a.Unit, a.HasUnit = t.UnicodeUnit()
	a.Identifier, a.ASCIIName = t.ASCIIIdentifier(), t.ASCIIName()
	if c, ok := t.Symbol(); ok {
		a.Role = Role(c)
	} else {
		a.Role = r.plan.name
		if a.Number {
			a.Role = r.plan.number
		}
		spelled := len(b) > 0 && len(b) == int(a.End-a.Start)
		if r.names != nil && !spelled {
			lane.out.Overflow = true
		}
		if (!a.Number || r.plan.forms != nil || r.names != nil) && spelled {
			k, folded, tail, forms := r.plan.operandSpelling(b)
			a.Forms = forms
			if r.names != nil {
				if r.names.domain == r.domain {
					a.Reference = r.names.intern(k)
				}
				if a.Reference == 0 {
					lane.out.Overflow = true
				}
			}
			if !a.Number {
				lane.keys[n] = k
				a.Identity = uint16(n + 1)
				for i := 0; i < n; i++ {
					if lane.keys[i] == k {
						a.Identity = uint16(i + 1)
						break
					}
				}
				if tail.n != 0 {
					a.TailRole = r.plan.words[tail]
				}
				if role := r.plan.words[folded]; role != 0 {
					a.Role = role
				}
			}
		}
	}
	lane.out.Tokens[n] = a
	lane.out.Count++
	reg[0]++
}

// Finish returns a detached field value. A failed conversion retains
// the committed prefix but cannot prove completeness. Repeated Finish
// calls do not replay actions.
func (r *OperandSummaryReader) Finish() OperandSummary {
	raw := r.syntax.Finish()
	view := r.syntax.FieldSyntax()
	lane := &r.underlying
	if view != nil && view.Summary != raw {
		lane = r.track(true, int(r.syntax.fieldTarget().registers[0]))
	}
	out := &lane.out
	if r.finished {
		return *out
	}
	r.finished = true
	if r.names != nil {
		if r.names.domain == r.domain {
			out.domain = r.domain
		} else {
			out.Invalid = true
		}
		r.names = nil
	}
	out.Syntax = *raw
	out.Encoding = r.plan.opts.Field
	if view != nil {
		out.Invalid = out.Invalid || view.ErrorAt >= 0 || view.MapLimited
		out.Changes = view.Changes
		if view.Summary != nil {
			out.Syntax = *view.Summary
		} else {
			out.Invalid = true
		}
		for i := 0; i < out.Count; i++ {
			a := &out.Tokens[i]
			start, end, ok := view.RawRange(a.Start, a.End)
			if !ok {
				out.Invalid = true
				continue
			}
			a.RawStart, a.RawEnd = start, end
		}
	}
	out.Overflow = out.Overflow || out.Syntax.Status&(SyntaxByteLimit|SyntaxTokenLimit|SyntaxDepthLimit) != 0
	lane.relate(r.plan)
	if r.plan.literal.Limit != 0 && out.Complete() {
		lane.bindConstants(r.plan)
	}
	clear(lane.keys[:])
	clear(r.underlying.keys[:])
	return *out
}

// Only bounded event metadata is reduced here. The source and decoded
// spelling are not retained. Quotes and comments cannot supply brackets.
func (x *operandEvents) relate(p *OperandSummaryPlan) {
	events := x.out.Tokens[:x.out.Count]
	var stack [MaxSyntaxDepth]uint16
	depth := 0
	var quote Role
	comment, joinFrom := -1, -1
	var word operandKey
	escaped := false
	for i := range events {
		a := &events[i]
		sym := a.Role
		if comment >= 0 {
			a.Comment = true
			if i >= comment+3 && sym == '/' && events[i-1].Role == '*' && events[i-1].End == a.Start {
				events[comment].Mate = uint16(i + 1)
				a.Mate = uint16(comment + 1)
				comment = -1
			}
			continue
		}
		if quote == 0 && p.block && sym == '/' && i+1 < len(events) && events[i+1].Role == '*' && events[i+1].Start == a.End {
			if i == 0 || events[i-1].End != a.Start || !events[i-1].Name {
				joinFrom = -1
			}
			a.Comment = true
			comment = i
			continue
		}
		if a.Name && a.ShortWord && x.keys[i].n != 0 {
			k := x.keys[i]
			if joinFrom >= 0 && i > 0 && events[i-1].Comment && events[i-1].End == a.Start {
				n := int(word.n) + int(k.n)
				if n > len(word.letters) {
					joinFrom = -1
				} else {
					copy(word.letters[word.n:], k.letters[:k.n])
					word.n = uint8(n)
					a.Joined = p.words[operandWord(word.letters[:n], true)]
					a.JoinStart = uint16(joinFrom + 1)
				}
			} else {
				word = k
				joinFrom = i
			}
		} else {
			joinFrom = -1
		}
		if depth > 0 {
			a.Parent = stack[depth-1]
		}
		if quote != 0 {
			if !escaped && sym == quote {
				quote = 0
			}
			escaped = !escaped && sym == '\\'
			continue
		}
		switch sym {
		case '\'', '"', 96:
			quote = sym
			escaped = false
		case '(', '[', '{':
			if depth >= len(stack) || depth >= p.opts.MaxDepth {
				x.out.Overflow = true
				return
			}
			stack[depth] = uint16(i + 1)
			depth++
		case ')', ']', '}':
			if depth == 0 {
				continue
			}
			prev := stack[depth-1]
			opener := &events[prev-1]
			if (opener.Role == '(' && sym == ')') || (opener.Role == '[' && sym == ']') || (opener.Role == '{' && sym == '}') {
				depth--
				a.Mate = prev
				opener.Mate = uint16(i + 1)
			}
		}
	}
}
