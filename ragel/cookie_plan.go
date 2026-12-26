package ragel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"regexp"
)

// CookieSpec declares projections on request Cookie fields. It is not a
// Set-Cookie parser. A raw semicolon is a boundary, even in malformed
// quoted data. Only the first raw '=' belongs to the framing grammar.
//
// NameContains and NameSpecial fold ASCII letters. NameExact is case
// sensitive. The combined spelling budget is 64 bytes (one position for
// NameSpecial). Empty sets disable the corresponding projections.
type CookieSpec struct {
	NameContains, NameExact []string
	NameSpecial             string
	OrphanHeaders           []string
	Objects                 *EncodedObjectPlan
	// An optional classification of the complete raw value. Expensive field
	// interpretations are deferred. A positive class carries no safety claim.
	Forms                       *ASCIIClassifier
	MaxValueBytes, MaxFormBytes int
}

// CookiePlan is immutable. Read creates an independent cursor per field.
type CookiePlan struct {
	names            *NamePlan
	orphans          *ASCIIClassifier
	objects          *EncodedObjectPlan
	forms            *ASCIIClassifier
	steps            *cookieSteps
	limit, formLimit int
}

// CompileCookiePlan packs anchored and unanchored name expressions into
// one bit-parallel automaton. No recognizers are installed by default.
func CompileCookiePlan(spec CookieSpec) (*CookiePlan, error) {
	if spec.MaxFormBytes < 0 || spec.MaxValueBytes < 0 || spec.Forms != nil && len(spec.Forms.next) < 2 {
		return nil, errors.New("ragel: invalid cookie value projection")
	}
	p := &CookiePlan{objects: spec.Objects, forms: spec.Forms, limit: spec.MaxValueBytes, formLimit: spec.MaxFormBytes}
	for _, group := range [][]string{spec.NameContains, spec.NameExact} {
		for _, pattern := range group {
			for i := 0; i < len(pattern); i++ {
				if pattern[i] == ';' || pattern[i] == '=' {
					return nil, errors.New("ragel: delimiter in cookie name pattern")
				}
			}
		}
	}
	names, err := CompileNamePlan(NameSpec{Contains: spec.NameContains, Exact: spec.NameExact, Special: spec.NameSpecial})
	if err != nil {
		return nil, err
	}
	p.names = names
	if len(spec.OrphanHeaders) > 0 {
		exprs := make([]string, len(spec.OrphanHeaders))
		for i, v := range spec.OrphanHeaders {
			if len(v) == 0 || len(v) > 128 {
				return nil, errors.New("ragel: invalid orphan field name")
			}
			for j := 0; j < len(v); j++ {
				if !cookieNameOctet(v[j]) {
					return nil, errors.New("ragel: invalid orphan field octet")
				}
			}
			exprs[i] = "(?i:" + regexp.QuoteMeta(v) + ")"
		}
		var err error
		p.orphans, err = CompileASCIIClassifier(exprs, 1024)
		if err != nil {
			return nil, err
		}
	}
	// Zero limits mean unlimited. A one-byte projection never takes two steps.
	if p.forms != nil && p.limit != 1 && p.formLimit != 1 {
		p.steps = compileCookieSteps(p.forms)
	}
	return p, nil
}

func cookieNameOctet(c byte) bool {
	if c < 33 || c > 126 {
		return false
	}
	switch c {
	case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
		return false
	}
	return true
}

func cookieSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// CookiePair holds half-open byte offsets relative to the original Cookie
// field. [Start,End) excludes surrounding whitespace. Equal is -1 if
// missing. For a pair, the exact name is [Start,Equal) and the value is
// [Equal+1,End), including any quotes, padding, escapes and literal '+'.
// Orphan and empty-name fragments are retained in their original order.
type CookiePair struct {
	Start, Equal, End int
	// Upper, dot, lower and digit-or-underscore counts occupy successive
	// low-to-high octets. These counters are for names of 1..255 bytes.
	NameShape                        uint32
	First, NameMatch, BadName        bool
	Quoted, Unbalanced, OrphanHeader bool
	Duplicate, DuplicateUnknown      bool
	// AssignmentDepth is a lexical hint, never a decoded or validated record.
	AssignmentDepth uint8
	Value           CookieValue
}

// CookieNames is an optional request-local, bounded index. Duplicate
// detection is case sensitive and always verifies the name bytes.
// A full index sets DuplicateUnknown for an untracked name. Reuse the
// index across Cookie fields of the SAME message, then Reset to release
// borrowed input. The zero value is ready for use.
type CookieNames struct {
	hashes [64]uint32
	keys   [64][]byte
}

func (n *CookieNames) Reset() { *n = CookieNames{} }

func (n *CookieNames) observe(k []byte, h uint32) (bool, bool) {
	for i := uint32(0); i < 64; i++ {
		slot := (h + i) & 63
		v := n.keys[slot]
		if v == nil {
			n.keys[slot] = k
			n.hashes[slot] = h
			return false, false
		}
		if n.hashes[slot] == h && bytes.Equal(k, v) {
			return true, false
		}
	}
	return false, true
}

// CookieCursor borrows the unchanged field.
type CookieCursor struct {
	wire cookieWire
	p    *CookiePlan
	data []byte
	pos  int
}

func (p *CookiePlan) Read(data []byte) CookieCursor {
	return CookieCursor{p: p, data: data}
}

// Next emits the next nonempty raw fragment. Empty semicolon-separated
// fragments are skipped but still end the first position. No decoding
// operation can insert another field or move its boundaries. Pass
// nil for names to disable duplicate tracking.
func (c *CookieCursor) Next(out *CookiePair, names *CookieNames) bool {
	return c.next(out, names, nil, nil, false)
}

func (c *CookieCursor) next(out *CookiePair, names *CookieNames, g *CookieGrammar, event *CookieEvent, extra bool) bool {
	p, raw := c.p, c.data
	var wire *cookieWire
	if c.wire.active {
		if c.wire.done {
			return false
		}
		wire = &c.wire
	}
	first := c.pos == 0
	i := c.pos
	for i < len(raw) {
		if wire != nil && raw[i] == '\n' {
			c.pos = i
			wire.done = true
			return false
		}
		if cookieSpace(raw[i]) {
			i++
			continue
		}
		if wire != nil && wire.start < 0 {
			wire.start = i
		}
		if raw[i] != ';' {
			break
		}
		i++
		first = false
		if wire != nil {
			wire.end = i
		}
	}
	if i >= len(raw) {
		if wire != nil {
			wire.done = true
		}
		c.pos = len(raw)
		return false
	}
	a := i
	*out = CookiePair{Start: a, Equal: -1, First: first}
	var h uint32
	if g != nil && g.compact != nil {
		i, h = g.compact.read(raw, a, p.names, out, event, wire)
	} else {
		i, h = p.readName(raw, a, out, wire)
	}
	if i < len(raw) && raw[i] == '=' {
		out.Equal = i
		if a < i && names != nil {
			out.Duplicate, out.DuplicateUnknown = names.observe(raw[a:i], h)
		}
		i++
		b := raw[i:]
		if extra {
			n, trim := g.extraEnd(b, event, wire)
			out.End = i + trim
			c.advance(i+n, out.End)
			if trim != 0 {
				left, right := b[0] == '"', b[trim-1] == '"'
				out.Quoted = left && right && trim >= 2
				out.Unbalanced = !out.Quoted && (left || right)
			}
			event.setStatus()
			return true
		}
		end := -1
		if p.objects != nil && len(b) > 0 && b[0] == '%' {
			end, _, out.AssignmentDepth = p.objects.objectEnd(b, ';', wire)
		}
		if end < 0 {
			if p.forms != nil && !out.NameMatch && out.Equal > a {
				end = p.projectValue(b, &out.Value, wire)
			} else {
				end = cookieStop(b, wire)
			}
		}
		i += end
	}
	stop := i
	if out.Equal < 0 {
		i = out.End
	} else {
		for i > a && cookieSpace(raw[i-1]) {
			out.Value = CookieValue{}
			i--
		}
	}
	c.advance(stop, i)
	out.End = i
	if out.Equal < 0 {
		out.BadName = true
		if g != nil && g.compact != nil {
			event.commitFragment(g.fragment, 0)
		}
	} else if j := out.Equal + 1; j < i {
		left, right := raw[j] == '"', raw[i-1] == '"'
		out.Quoted = left && right && i-j >= 2
		out.Unbalanced = !out.Quoted && (left || right)
	}
	if event != nil {
		event.setStatus()
	}
	return true
}

// Legacy cursors only request the original key and orphan facts.
func (p *CookiePlan) readName(raw []byte, a int, out *CookiePair, wire *cookieWire) (i int, h uint32) {
	i, first := a, out.First
	var shape uint32
	var state uint64
	var seen uint64
	var invalid uint8
	h = 2166136261
	colon := -1
	var nameEnd int
	header, headerEnd := uint16(1), uint16(1)
	matcher := p.names
	starts := matcher.starts | matcher.anchored
	for i < len(raw) {
		b := raw[i]
		if wire != nil && b == 0 {
			wire.nul = true
		}
		if b == '=' || b == ';' || wire != nil && b == '\n' {
			break
		}
		sym := &matcher.key[b]
		shape += sym.shape
		invalid |= sym.invalid
		state = (state<<1&^matcher.anchored | starts) & sym.positions
		seen |= state
		starts = matcher.starts
		h = (h ^ uint32(b)) * 16777619
		space := cookieSpace(b)
		if !space {
			nameEnd = i + 1
		}
		if colon < 0 && p.orphans != nil && !first {
			if b == ':' {
				colon = i
			} else if header != 0 {
				header = p.orphans.next[header][b]
				if !space {
					headerEnd = header
				}
			} else if !space {
				headerEnd = 0
			}
		}
		i++
	}

	if i < len(raw) && raw[i] == '=' {
		out.NameShape = shape
		out.NameMatch = seen&matcher.hit != 0 || state&matcher.exact != 0
		out.BadName = invalid != 0 || a == i
	} else {
		out.End = nameEnd
		if colon > a && nameEnd > colon+1 {
			out.OrphanHeader = p.orphans.output[headerEnd] != 0
		}
	}
	return
}

// CookieValue contains exact observations of the unquoted or quoted wire
// spelling, before any transfer decoding. Mask covers ASCII codes 0..127.
// Bits for '%' and '+' indicate possible transport syntax, not successful
// decoding. With Known false, use the original field. Forms are available
// only when FormsKnown is true, including a confirmed zero.
type CookieValue struct {
	FormsKnown bool
	Mask       [2]uint64
	Forms      uint64
	Known      bool
}

func cookieStop(b []byte, wire *cookieWire) int {
	if wire != nil {
		return wire.stop(b)
	}
	if j := bytes.IndexByte(b, ';'); j >= 0 {
		return j
	}
	return len(b)
}

func (p *CookiePlan) projectValue(b []byte, out *CookieValue, wire *cookieWire) int {
	stop := len(b)
	if p.limit > 0 && p.limit < stop {
		stop = p.limit
	}
	formEnd := stop
	if p.formLimit > 0 && p.formLimit < formEnd {
		formEnd = p.formLimit
	}
	q := p.forms
	state := uint16(1)
	var lo, hi uint64
	end := 0
	if s := p.steps; s != nil {
		// Only commit complete pairs. The scalar continuation starts at
		// the first uncommitted byte, even if a delimiter is second.
		tail := b[:formEnd]
		for len(tail) >= 2 {
			ab := binary.LittleEndian.Uint16(tail)
			if ab&0x8080 != 0 {
				break
			}
			x, y := byte(ab)&127, byte(ab>>8)&127
			code := s.code[x][y]
			if code == 0 {
				break
			}
			if state != 0 {
				state = s.next[state][code&127]
			}
			lo |= cookieMasks[x][0] | cookieMasks[y][0]
			hi |= cookieMasks[x][1] | cookieMasks[y][1]
			tail = tail[2:]
		}
		end = formEnd - len(tail)
	}
	for end < stop {
		c := b[end]
		if c == ';' {
			goto known
		}
		if c >= 128 {
			return end + 1 + cookieStop(b[end+1:], wire)
		}
		if wire != nil && c <= ' ' {
			if c == 0 {
				wire.nul = true
			}
			if cookieSpace(c) {
				return wire.spaced(b, end, state, lo, hi, p, out)
			}
		}
		if state != 0 && end < formEnd {
			state = q.next[state][c]
		}
		lo |= cookieMasks[c][0]
		hi |= cookieMasks[c][1]
		end++
	}
	if wire != nil && end < len(b) && cookieSpace(b[end]) {
		return wire.spaced(b, end, state, lo, hi, p, out)
	}
	if end < len(b) && b[end] != ';' {
		return end + cookieStop(b[end:], wire)
	}
known:
	out.Known = true
	out.Mask = [2]uint64{lo, hi}
	if state == 0 || end <= formEnd {
		out.FormsKnown = true
		out.Forms = q.output[state]
	}
	return end
}
