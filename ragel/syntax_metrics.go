package ragel

// PromQLSyntax recognizes a conservative fragment of monitoring queries:
// a named metric with quoted label matchers, an optional simple range,
// nested unary calls and aggregation with grouping. This is a role
// observation. It does not validate regexes, function signatures, label
// types or the existence of a metric. Unsupported punctuation and trailing
// expressions prevent a complete match.
type PromQLSyntax struct {
	Status                     SyntaxStatus
	Matchers, Patterns, Labels uint16
	Depth, Calls, Aggregates   uint8
	Range, Grouped             bool
}

type metricParser struct {
	start, previous, name, matcher, group                    uint32
	calls                                                    [MaxSyntaxDepth]uint32
	aggregates, grouped                                      uint32
	depth, phase                                             uint8
	stopped, leading, negative, regex, hasLabel, hasSelector bool
	function                                                 uint8
}

const (
	metricName uint8 = iota
	metricAfterName
	metricLabel
	metricCompare
	metricNegate
	metricString
	metricValue
	metricNext
	metricAfterSelector
	metricDuration
	metricCloseRange
	metricAfter
	metricGroup
	metricGroupLabel
	metricGroupNext
	metricOpen
)
const (
	metricUnary = 1 + iota
	metricReduction
)

func metricFunction(t syntaxToken) uint8 {
	if t.to-t.from > 10 {
		return 0
	}
	switch t.key {
	case wordKey("sum"), wordKey("min"), wordKey("max"), wordKey("avg"), wordKey("group"), wordKey("count"), wordKey("stddev"), wordKey("stdvar"):
		return metricReduction
	case wordKey("rate"), wordKey("irate"), wordKey("increase"), wordKey("changes"), wordKey("resets"), wordKey("delta"), wordKey("idelta"), wordKey("abs"), wordKey("ceil"), wordKey("floor"):
		return metricUnary
	}
	return 0
}
func metricID(t syntaxToken) bool {
	return t.name() && byte(t.hint)-'0' > 9 && t.hint&hintNonASCII == 0
}
func metricGroupWord(t syntaxToken) bool {
	return t.key == wordKey("by") || t.key == wordKey("without")
}

func (p *metricParser) open(s *SyntaxState) {
	v := &s.out.PromQL
	if int(p.depth) >= s.opts.MaxDepth {
		v.Status |= SyntaxDepthLimit | SyntaxPartial
		p.stopped = true
		return
	}
	if p.function == metricReduction {
		p.aggregates |= 1 << p.depth
		v.Aggregates++
	}
	p.calls[p.depth] = p.name
	p.depth++
	v.Depth = max(v.Depth, p.depth)
	p.phase = metricName
}

func (p *metricParser) step(s *SyntaxState, t syntaxToken) {
	v := &s.out.PromQL
	last := p.previous
	p.previous = t.to
	switch p.phase {
	case metricName:
		if metricID(t) {
			if p.depth == 0 {
				p.start = t.from
			}
			p.name = t.from
			p.function = metricFunction(t)
			p.phase = metricAfterName
			return
		}
	case metricAfterName:
		switch {
		case t.key == '{':
			p.phase = metricLabel
			return
		case t.key == '(' && p.function != 0:
			p.open(s)
			return
		case metricGroupWord(t) && p.function == metricReduction:
			p.leading = true
			p.group = t.from
			p.phase = metricGroup
			return
		}
	case metricLabel:
		if metricID(t) {
			p.hasLabel = true
			p.matcher = t.from
			p.phase = metricCompare
			return
		}
	case metricCompare:
		if t.key == '=' || t.key == '!' {
			p.negative = t.key == '!'
			p.regex = false
			p.phase = metricNegate
			return
		}
	case metricNegate:
		if t.from == last && (t.key == '~' || t.key == '=' && p.negative) {
			p.regex = t.key == '~'
			p.phase = metricString
			return
		}
		if p.negative {
			break
		}
		fallthrough
	case metricString:
		if t.key == '"' {
			p.phase = metricValue
			return
		}
	case metricValue:
		if t.key == '"' {
			v.Matchers++
			if p.regex {
				v.Patterns++
			}
			s.event(SyntaxPromQL, RoleMatcher, p.matcher, t.to, p.depth)
			p.phase = metricNext
			return
		}
		// Restrict values to a small printable alphabet. Do not consume
		// backslash escapes, other quoting systems or nested expressions.
		if t.hint&hintNonASCII == 0 && (t.name() || t.number() || t.key == '.' || t.key == '-' || t.key == ':' || p.regex && (t.key == '*' || t.key == '+' || t.key == '?' || t.key == '^' || t.key == '$')) {
			return
		}
	case metricNext:
		switch t.key {
		case ',':
			p.phase = metricLabel
			return
		case '}':
			p.hasSelector = true
			s.event(SyntaxPromQL, RoleSelector, p.name, t.to, p.depth)
			p.phase = metricAfterSelector
			return
		}
	case metricDuration:
		if t.hint&hintDuration != 0 && byte(t.hint) != '0' && t.to-t.from <= 10 {
			s.event(SyntaxPromQL, RoleDuration, t.from, t.to, p.depth)
			p.phase = metricCloseRange
			return
		}
	case metricCloseRange:
		if t.key == ']' {
			v.Range = true
			p.phase = metricAfter
			return
		}
	case metricAfterSelector:
		if t.key == '[' {
			p.phase = metricDuration
			return
		}
		fallthrough
	case metricAfter:
		if t.key == ')' && p.depth > 0 {
			p.depth--
			v.Calls++
			s.event(SyntaxPromQL, RoleCall, p.calls[p.depth], t.to, p.depth)
			p.phase = metricAfter
			return
		}
		if metricGroupWord(t) && p.depth < v.Depth && (p.aggregates&^p.grouped)&(1<<p.depth) != 0 {
			p.leading = false
			p.group = t.from
			p.phase = metricGroup
			return
		}
	case metricGroup:
		if t.key == '(' {
			p.phase = metricGroupLabel
			return
		}
	case metricGroupLabel:
		if metricID(t) {
			p.phase = metricGroupNext
			v.Labels++
			return
		}
	case metricGroupNext:
		if t.key == ',' {
			p.phase = metricGroupLabel
			return
		}
		if t.key == ')' {
			p.grouped |= 1 << p.depth
			v.Grouped = true
			s.event(SyntaxPromQL, RoleGrouping, p.group, t.to, p.depth)
			p.phase = metricAfter
			if p.leading {
				p.phase = metricOpen
			}
			return
		}
	case metricOpen:
		if t.key == '(' {
			p.open(s)
			return
		}
	}
	p.stopped = true
}

func (p *metricParser) finish(s *SyntaxState) {
	v := &s.out.PromQL
	if !p.hasLabel || v.Matchers == 0 {
		// A depth limit from an attempted metric parse remains visible.
		if v.Status&SyntaxDepthLimit == 0 {
			*v = PromQLSyntax{}
		} else if s.opts.Languages == SyntaxPromQL {
			s.out.Status |= v.Status
			s.out.Depth = v.Depth
		}
		return
	}
	if p.stopped || s.cut() || p.depth != 0 || !p.hasSelector || p.phase != metricAfter && p.phase != metricAfterSelector {
		v.Status |= SyntaxPartial
		if p.stopped && v.Status&SyntaxDepthLimit == 0 {
			v.Status |= SyntaxError
		}
		if p.hasSelector {
			s.out.Alternatives |= SyntaxPromQL
		}
		return
	}
	v.Status = SyntaxComplete
	s.out.Status |= SyntaxComplete
	s.out.Languages |= SyntaxPromQL
	s.out.Depth = max(s.out.Depth, v.Depth)
	s.event(SyntaxPromQL, RoleExpression, p.start, p.previous, 0)
}
