package ragel

import "errors"

// LineShapeSpec selects line, clause and delimiter facts. All terms use
// the field's folded automaton. Labels include their final colon. Lead
// and value prefixes start at the first non-padding byte. Contains terms
// start within the trimmed document. Groups inspect the entire spelling.
type LineShapeSpec struct {
	Limit, SampleAt        int
	Lead, Contains, Labels []LiteralBit
	Values                 []LineValuePrefix
	Groups                 []LineTermGroup
}

type LineValuePrefix struct {
	Label, Bit int
	Prefix     string
}

type LineTermGroup struct {
	Bit   int
	Terms *LiteralMask
}

type lineOutput struct {
	text           string
	valueFor, flag uint64
	kind           uint8
}

const (
	lineLead uint8 = iota
	lineInside
	lineLabel
	lineValue
	lineAnywhere
)

// LineShapePlan is immutable and contains no per-message state.
type LineShapePlan struct {
	limit, sample int
	outputs       []lineOutput
}

// CompileLineShapes merges outputs with the same word, position and label.
func CompileLineShapes(spec LineShapeSpec) (*LineShapePlan, error) {
	if spec.Limit < 1 || spec.Limit > 65535 || spec.SampleAt < 0 || spec.SampleAt >= spec.Limit {
		return nil, errors.New("ragel: invalid line shape bounds")
	}
	p := &LineShapePlan{limit: spec.Limit, sample: spec.SampleAt}
	type outputKey struct {
		text     string
		kind     uint8
		valueFor uint64
	}
	existing := make(map[outputKey]int)
	add := func(kind uint8, word string, bit int, label uint64) bool {
		if len(word) == 0 || len(word) > 255 || uint(bit) >= 64 {
			return false
		}
		key := outputKey{word, kind, label}
		if id, ok := existing[key]; ok {
			p.outputs[id].flag |= uint64(1) << bit
			return true
		}
		if len(p.outputs) >= 65535 {
			return false
		}
		existing[key] = len(p.outputs)
		p.outputs = append(p.outputs, lineOutput{text: word, kind: kind, flag: uint64(1) << bit, valueFor: label})
		return true
	}
	var labels uint64
	for _, w := range spec.Labels {
		if !add(lineLabel, w.Text, w.Bit, 0) || w.Text[len(w.Text)-1] != ':' {
			return nil, errors.New("ragel: invalid line label")
		}
		labels |= uint64(1) << w.Bit
	}
	for _, v := range spec.Values {
		if uint(v.Label) >= 64 || labels&(uint64(1)<<v.Label) == 0 || !add(lineValue, v.Prefix, v.Bit, uint64(1)<<v.Label) {
			return nil, errors.New("ragel: unresolved line value prefix")
		}
	}
	for _, g := range spec.Groups {
		if g.Terms == nil || len(g.Terms.terms) == 0 {
			return nil, errors.New("ragel: empty line term group")
		}
		for _, w := range g.Terms.terms {
			if !add(lineAnywhere, w.Text, g.Bit, 0) {
				return nil, errors.New("ragel: invalid line term")
			}
		}
	}
	for _, w := range spec.Lead {
		if !add(lineLead, w.Text, w.Bit, 0) {
			return nil, errors.New("ragel: invalid line lead")
		}
	}
	for _, w := range spec.Contains {
		if !add(lineInside, w.Text, w.Bit, 0) {
			return nil, errors.New("ragel: invalid line containment")
		}
	}
	return p, nil
}

// ObserveLineShapes binds a single layout to the selected roles. Row
// subscriptions also include local delimiters. Group-only subscriptions
// become dormant at the first non-space byte outside the selected forms.
func (b *Builder) ObserveLineShapes(p *LineShapePlan, rows, groups uint64) error {
	if p == nil || rows|groups == 0 {
		return errors.New("ragel: empty line subscription")
	}
	var q scopeProgram
	if b.viewTerms.scopes != nil {
		q = *b.viewTerms.scopes
	}
	if q.lines != nil && q.lines != p {
		return errors.New("ragel: incompatible line layouts")
	}
	q.lines = p
	q.lineRows |= rows
	q.lineGroups |= groups
	b.viewTerms.scopes = &q
	return nil
}

func (p *LineShapePlan) augment(a []acItem) []acItem {
	for i, w := range p.outputs {
		a = append(a, acItem{keyBytes: []byte(w.text), entry: acOutEntry{scopedOnly: true, lineOnly: true, targetIdx: uint16(i)}})
	}
	return a
}

// LineShapeFacts holds scalar observations only. No view or plan is
// retained. Headers counts non-empty lines before the first blank line.
// In that prefix, HeaderTokens excludes the introductory line while
// PairHeaders includes it. Rows is false for a delimiter-only subscriber.
type LineShapeFacts struct {
	Bytes, Trimmed                                              int
	Lead, BodyLead, Labels, Repeated, Values, Terms             uint64
	FoldedMask                                                  [4]uint64
	Headers                                                     uint16
	Sample                                                      byte
	Rows, Body, HeaderTokens, PairHeaders, Pairs, UniformCommas bool
	BalancedGroup, BalancedObject                               bool
	GroupStatus                                                 GrammarStatus
}

// Capture copies results of the selected lane. Unselected, oversized,
// invalid or uncommitted views do not provide a negative observation.
func (p *LineShapePlan) Capture(f RegionFacts, v ViewSpec) (LineShapeFacts, bool) {
	x := f.scope(v)
	if x == nil || p == nil || x.plan.lines != p || x.lines == nil || !x.lines.active || x.width > p.limit || x.width != x.lines.out.Bytes {
		return LineShapeFacts{}, false
	}
	return x.lines.out, true
}

type lineShapeStream struct {
	out                  LineShapeFacts
	active, blank        bool
	first, last          int
	lead                 byte
	group                lineBalance
	row                  shapeRow
	pairs, rows, cols    int
	badPairs, badColumns bool
}

type shapeRow struct {
	start, sep, value                            int
	commas                                       int
	labels                                       uint64
	comment, badName, badToken, badColon, padded bool
}

func (s *lineShapeStream) reset(p *scopeProgram, role FieldRole, n int) {
	bit := uint64(1) << role
	if bit&(p.lineRows|p.lineGroups) == 0 || n > p.lines.limit {
		s.active = false
		return
	}
	rows := bit&p.lineRows != 0
	*s = lineShapeStream{out: LineShapeFacts{Rows: rows, HeaderTokens: rows, PairHeaders: rows}, active: true}
}

func (s *lineShapeStream) push(p *LineShapePlan, c byte, i int, m *scopeSymbols) {
	// Positions here are 1-based. Zero means no non-space byte yet.
	pos := i + 1
	folded := asciiLowerLUT[c]
	s.out.FoldedMask[folded>>6] |= uint64(1) << (folded & 63)
	space := c == ' ' || c-'\t' <= 4
	if !space {
		if s.first == 0 {
			s.first = pos
			s.lead = c
			if !s.out.Rows && c != '(' && c != '{' {
				s.active = false
				return
			}
		}
		s.last = pos
	}
	if s.first != 0 {
		if pos-s.first == p.sample {
			s.out.Sample = c
		}
		if s.lead == '{' || s.lead == '(' {
			s.group.push(c, space, s.lead == '{')
		}
	}
	if s.out.Rows {
		if c == '\n' {
			if s.row.start != 0 {
				s.endRow()
			} else if s.out.Headers != 0 {
				s.blank = true
			}
		} else {
			s.row.push(c, space, pos)
		}
	}
	if m != nil {
		for _, id := range m.lines {
			w := &p.outputs[id]
			start := pos - len(w.text) + 1
			switch w.kind {
			case lineAnywhere:
				s.out.Terms |= w.flag
			case lineInside:
				if s.first > 0 && start >= s.first {
					s.out.Terms |= w.flag
				}
			case lineLead:
				if start == s.first {
					s.out.Lead |= w.flag
				}
				if s.blank && start == s.row.start {
					s.out.BodyLead |= w.flag
				}
			case lineLabel:
				if !s.blank && s.rows > 0 && start == s.row.start && s.row.sep == pos {
					s.row.labels |= w.flag
				}
			case lineValue:
				if !s.blank && start == s.row.value && s.row.labels&w.valueFor != 0 {
					s.out.Values |= w.flag
				}
			}
		}
	}
}

func (r *shapeRow) push(c byte, space bool, pos int) {
	if r.start == 0 {
		if space {
			return
		}
		r.start = pos
		r.comment = c == '#' || c == ';' || c == '['
	}
	if c == ',' {
		r.commas++
	}
	if r.sep != 0 {
		if r.value == 0 && !space {
			r.value = pos
		}
		return
	}
	if c == ':' || c == '=' {
		r.sep = pos
		if pos == r.start {
			r.badName, r.badToken = true, true
		}
		if c == '=' {
			r.badColon = true
		}
		return
	}
	if space {
		r.padded, r.badToken = true, true
		return
	}
	first := pos == r.start
	alnum := isAlphaASCII(c) || (!first && (c-'0' <= 9 || c == '-'))
	if !alnum {
		r.badToken = true
	}
	if r.padded || !alnum && c != '_' && (first || c != '.') {
		r.badName = true
	}
}

func (s *lineShapeStream) endRow() {
	r := &s.row
	if s.blank {
		s.out.Body = true
	} else {
		if r.sep == 0 || r.badToken {
			s.out.PairHeaders = false
			if s.rows > 0 {
				s.out.HeaderTokens = false
			}
		} else if s.rows > 0 {
			if r.badColon {
				s.out.HeaderTokens = false
			}
			s.out.Repeated |= s.out.Labels & r.labels
			s.out.Labels |= r.labels
		}
		s.out.Headers++
	}
	if r.commas == 0 || s.rows > 0 && s.cols != r.commas {
		s.badColumns = true
	}
	s.cols = r.commas
	s.rows++
	if !r.comment {
		if r.badName || r.sep == 0 || r.sep-r.start > 48 {
			s.badPairs = true
		}
		s.pairs++
	}
	*r = shapeRow{}
}
func (s *lineShapeStream) finish(n int) {
	if !s.active {
		return
	}
	s.out.Bytes = n
	if s.first > 0 {
		s.out.Trimmed = s.last - s.first + 1
		s.out.GroupStatus = s.group.status
		if s.group.status == 0 && !s.group.closed() {
			s.out.GroupStatus = Partial
		}
		if s.group.closed() {
			s.out.BalancedObject = s.lead == '{' && s.group.tail == '}'
			s.out.BalancedGroup = s.lead == '(' && (s.group.tail == ')' || s.group.tail == '}')
		}
	}
	if s.row.start != 0 {
		s.endRow()
	}
	s.out.Pairs = !s.badPairs && s.pairs >= 2
	s.out.UniformCommas = !s.badColumns && s.rows >= 2
}

// A group checks paired delimiters. An object only needs a nesting
// counter and the end of the outer value. Both consume quoted bytes
// before recognizing structural punctuation.
type lineBalance struct {
	stack          [32]byte
	depth          int
	tail, quote    byte
	escaped, ended bool
	status         GrammarStatus
}

func (s *lineBalance) closed() bool { return s.status == 0 && s.depth == 0 && s.quote == 0 }
func (s *lineBalance) push(c byte, space, object bool) {
	if s.status != 0 {
		return
	}
	if !space {
		s.tail = c
	}
	if s.ended {
		if !space {
			s.status = Invalid
		}
		return
	}
	if s.quote != 0 {
		if s.escaped {
			s.escaped = false
		} else if c == '\\' {
			s.escaped = true
		} else if c == s.quote {
			s.quote = 0
		}
		return
	}
	if c == '"' || !object && c == '\'' {
		s.quote = c
		return
	}
	if object {
		switch c {
		case '{', '[':
			s.depth++
		case '}', ']':
			s.depth--
			if s.depth == 0 {
				s.ended = true
			}
		}
		return
	}
	switch c {
	case 96:
		s.status = Invalid
	case '(', '[', '{':
		if s.depth == len(s.stack) {
			s.status = Overflow
			return
		}
		if c == '(' {
			s.stack[s.depth] = ')'
		} else {
			s.stack[s.depth] = c + 2
		}
		s.depth++
	case ')', ']', '}':
		if s.depth == 0 || s.stack[s.depth-1] != c {
			s.status = Invalid
			return
		}
		s.depth--
	}
}
