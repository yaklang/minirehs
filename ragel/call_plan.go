package ragel

import (
	"errors"
	"math/bits"
)

// CallSpec is a local grammar for a single, optionally enclosed,
// expression. It recognizes ASCII dotted heads and balanced calls.
// Separators end an unquoted expression, forbidden punctuation applies
// outside string literals. No executable code or full token list is kept.
type CallSpec struct {
	Rules                 []CallRule
	Separators, Forbidden string
	MaxBytes, MaxDepth    int
}

// A rule consumes a complete dotted head immediately preceding '('.
// After and NotAfter constrain the byte preceding the last name segment.
// A literal binding requires a quoted first operand at exactly the opening
// delimiter. It becomes available only after the matching quote commits.
// Other rules recognize their own argument span, never a nested suffix.
// With no additional predicate a nonblank argument is sufficient.
type CallRule struct {
	Head, After, NotAfter string
	Bind, Require         uint8
	Literal, Argument     string
	QuotedEdge            byte
	Endpoint              *EndpointSpec
}

type CallPlan struct {
	heads                *ASCIIClassifier
	rules                []callRule
	separator, forbidden [256]bool
	limit, depth         uint16
	rows                 int
}

type callRule struct {
	after               [256]bool
	require, bind, edge uint8
	body                *ASCIIClassifier
	endpoint            EndpointSpec
}

func CompileCalls(s CallSpec) (*CallPlan, error) {
	if s.MaxBytes < 1 || s.MaxBytes > 65535 || s.MaxDepth < 1 || s.MaxDepth > s.MaxBytes || len(s.Rules) == 0 || len(s.Rules) > 64 {
		return nil, errors.New("ragel: invalid call grammar budget")
	}
	p := &CallPlan{limit: uint16(s.MaxBytes), depth: uint16(s.MaxDepth), rules: make([]callRule, len(s.Rules))}
	chars := func(dst *[256]bool, t string, v bool) bool {
		for i := 0; i < len(t); i++ {
			if t[i] >= 128 {
				return false
			}
			dst[t[i]] = v
		}
		return true
	}
	if !chars(&p.separator, s.Separators, true) || !chars(&p.forbidden, s.Forbidden, true) {
		return nil, errors.New("ragel: non-ASCII call punctuation")
	}
	names := make([]string, len(s.Rules))
	tables := map[string]*ASCIIClassifier{}
	var binds, needs uint8
	for i, x := range s.Rules {
		r := &p.rules[i]
		if x.Head == "" || (x.Literal != "") != (x.Bind != 0) || x.QuotedEdge >= 128 {
			return nil, errors.New("ragel: invalid call predicate")
		}
		if x.After == "" {
			for j := range r.after {
				r.after[j] = true
			}
		}
		if !chars(&r.after, x.After, true) || !chars(&r.after, x.NotAfter, false) {
			return nil, errors.New("ragel: invalid call boundary")
		}
		r.require, r.bind, r.edge = x.Require, x.Bind, x.QuotedEdge
		needs |= x.Require
		binds |= x.Bind
		names[i] = x.Head
		k := 0
		if x.Endpoint != nil {
			if !x.Endpoint.valid() {
				return nil, errors.New("ragel: invalid call pair")
			}
			r.endpoint = *x.Endpoint
			k++
		}
		if x.QuotedEdge != 0 {
			k++
		}
		for _, expr := range []string{x.Literal, x.Argument} {
			if expr == "" {
				continue
			}
			k++
			if tables[expr] == nil {
				m, err := CompileASCIIClassifier([]string{expr}, 512)
				if err != nil {
					return nil, err
				}
				p.rows += len(m.next)
				if p.rows > 8192 {
					return nil, errors.New("ragel: call tables exceed budget")
				}
				tables[expr] = m
			}
			r.body = tables[expr]
		}
		if k > 1 {
			return nil, errors.New("ragel: overlapping call predicates")
		}
	}
	if needs&^binds != 0 {
		return nil, errors.New("ragel: missing literal source")
	}
	m, err := CompileASCIIClassifier(names, 1024)
	if err != nil {
		return nil, err
	}
	if m.output[1] != 0 {
		return nil, errors.New("ragel: nullable call head")
	}
	p.heads = m
	p.rows += len(m.next)
	return p, nil
}

// One qualified head DFA is live at any position. Only the outermost
// selected production owns an argument recognizer. A depth counter
// suffices because unselected inner calls cannot replace its registers.
type callCursor struct {
	pair                                    endpointCursor
	n, depth, level                         uint16
	word, body, literal                     uint16
	begin, end, at                          uint16
	before, outer, quote                    byte
	rule, binder, bound                     uint8
	first, last, width                      byte
	found, operand, edge, closed, bad, over bool
}

func (c *callCursor) advance(p *CallPlan, b byte) {
	if c.n >= p.limit {
		c.over = true
		return
	}
	c.n++
	if c.bad || c.over {
		return
	}
	if c.closed || b < 32 && b != '\t' || b >= 127 {
		c.bad = true
		return
	}
	if c.n == 1 {
		c.word = 1
		if b == '\'' || b == '"' {
			c.outer, c.before = b, b
			return
		}
	}
	// The active argument includes inner delimiters and both quote
	// bytes. Its own close is excluded. No operand is sliced out at EOF.
	if c.level != 0 && !(c.depth == c.level && c.quote == 0 && b == ')') {
		a := &p.rules[c.rule]
		if a.body != nil {
			c.body = a.body.next[c.body][b]
		}
		if a.endpoint.Hosts.Any != 0 {
			c.pair.put(a.endpoint, b)
		}
		if b != ')' && b != ' ' && b != '\t' {
			c.operand = true
		}
	}
	if c.quote != 0 {
		if b != c.quote {
			if c.literal != 0 {
				m := p.rules[c.binder].body
				c.literal = m.next[c.literal][b]
			}
			if c.width == 0 {
				c.first = b
			}
			c.last = b
			if c.width < 2 {
				c.width++
			}
			return
		}
		if c.literal != 0 {
			r := &p.rules[c.binder]
			if r.body.output[c.literal] != 0 {
				c.bound |= r.bind
			}
			c.literal = 0
		}
		if c.width > 1 && c.level != 0 && c.depth == c.level {
			e := p.rules[c.rule].edge
			if e != 0 && (c.first == e || c.last == e) {
				c.edge = true
			}
		}
		c.quote, c.before, c.word = 0, b, 1
		return
	}
	if c.outer != 0 && b == c.outer && c.depth == 0 {
		c.closed = true
		return
	}
	if p.forbidden[b] || c.outer == 0 && p.separator[b] {
		c.bad = true
		return
	}
	if b == '\'' || b == '"' {
		c.quote, c.width, c.word = b, 0, 1
		return
	}
	// A pending binding is valid only at the very first argument byte.
	c.literal = 0
	if isAlphaASCII(b) || b >= '0' && b <= '9' || b == '_' || b == '.' {
		c.word = p.heads.next[c.word][b]
		if b == '.' {
			c.before = b
		}
		return
	}
	switch b {
	case '(':
		if c.depth == p.depth {
			c.over = true
			return
		}
		c.depth++
		for hits := p.heads.output[c.word]; hits != 0; hits &= hits - 1 {
			k := uint8(bits.TrailingZeros64(hits))
			a := &p.rules[k]
			if !a.after[c.before] || a.require&^c.bound != 0 {
				continue
			}
			if a.bind != 0 {
				c.literal, c.binder = 1, k
			} else if c.level == 0 && !c.found {
				c.rule, c.level, c.operand, c.edge = k, c.depth, false, false
				c.body, c.at = 1, c.n
				if a.endpoint.Hosts.Any != 0 {
					c.pair = endpointCursor{}
				}
			}
			break
		}
	case ')':
		if c.depth == 0 {
			c.bad = true
			return
		}
		if c.level == c.depth {
			r := &p.rules[c.rule]
			if c.operand && (r.edge == 0 || c.edge) && (r.body == nil || r.body.output[c.body] != 0) && (r.endpoint.Hosts.Any == 0 || c.pair.accepted(r.endpoint)) {
				c.found, c.begin, c.end = true, c.at, c.n-1
			}
			c.level = 0
		}
		c.depth--
	}
	c.before, c.word = b, 1
}

type CallFacts struct {
	Matched bool
	// Start and End delimit the committed argument in this view.
	Start, End int
	Status     GrammarStatus
}

func (c *callCursor) facts() CallFacts {
	if c.over {
		return CallFacts{Status: Overflow}
	}
	if c.bad || c.quote != 0 || c.depth != 0 || c.outer != 0 && !c.closed {
		return CallFacts{Status: Invalid}
	}
	return CallFacts{Matched: c.found, Start: int(c.begin), End: int(c.end)}
}

type CallReader struct {
	plan *CallPlan
	cur  callCursor
}

// Start records the preceding boundary, not a pointer into the source.
func (p *CallPlan) Start(before byte) CallReader {
	return CallReader{plan: p, cur: callCursor{before: before}}
}
func (r *CallReader) Active() bool { return r.plan != nil }
func (r *CallReader) Put(b byte) bool {
	if r.plan == nil {
		return false
	}
	r.cur.advance(r.plan, b)
	return !r.cur.bad && !r.cur.over
}
func (r *CallReader) Feed(b []byte) {
	if r.plan == nil {
		return
	}
	for _, v := range b {
		r.cur.advance(r.plan, v)
	}
}
func (r *CallReader) Facts() CallFacts {
	if r.plan == nil {
		return CallFacts{Status: Invalid}
	}
	return r.cur.facts()
}
