package ragel

import (
	"bytes"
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
	key                          [256]cookieKeyByte
	starts, anchored, hit, exact uint64
	orphans                      *ASCIIClassifier
	objects                      *EncodedObjectPlan
	forms                        *ASCIIClassifier
	limit, formLimit             int
}

type cookieKeyByte struct {
	positions uint64
	shape     uint32
	invalid   uint8
}

// CompileCookiePlan packs anchored and unanchored name expressions into
// one bit-parallel automaton. No recognizers are installed by default.
func CompileCookiePlan(spec CookieSpec) (*CookiePlan, error) {
	if spec.MaxFormBytes < 0 || spec.MaxValueBytes < 0 || spec.Forms != nil && len(spec.Forms.next) < 2 {
		return nil, errors.New("ragel: invalid cookie value projection")
	}
	p := &CookiePlan{objects: spec.Objects, forms: spec.Forms, limit: spec.MaxValueBytes, formLimit: spec.MaxFormBytes}
	for i := range p.key {
		c := byte(i)
		switch {
		case c >= 'A' && c <= 'Z':
			p.key[i].shape = 1
		case c == '.':
			p.key[i].shape = 1 << 8
		case c >= 'a' && c <= 'z':
			p.key[i].shape = 1 << 16
		case c >= '0' && c <= '9' || c == '_':
			p.key[i].shape = 1 << 24
		default:
			if !cookieNameOctet(c) {
				p.key[i].invalid = 1
			}
		}
	}
	n := 0
	for group, words := range [][]string{spec.NameContains, spec.NameExact} {
		for _, w := range words {
			if len(w) == 0 || len(w) > 64-n {
				return nil, errors.New("ragel: empty or oversized cookie name pattern")
			}
			if group == 0 {
				p.starts |= 1 << n
			} else {
				p.anchored |= 1 << n
			}
			for i := 0; i < len(w); i++ {
				c := w[i]
				if c >= 128 || c == ';' || c == '=' {
					return nil, errors.New("ragel: invalid cookie name pattern")
				}
				p.key[c].positions |= 1 << n
				if group == 0 && isAlphaASCII(c) {
					p.key[c^32].positions |= 1 << n
				}
				n++
			}
			if group == 0 {
				p.hit |= 1 << (n - 1)
			} else {
				p.exact |= 1 << (n - 1)
			}
		}
	}
	if spec.NameSpecial != "" {
		if n >= 64 {
			return nil, errors.New("ragel: cookie name matcher exceeds 64 positions")
		}
		p.starts |= 1 << n
		p.hit |= 1 << n
		for i := 0; i < len(spec.NameSpecial); i++ {
			c := spec.NameSpecial[i]
			if c >= 128 {
				return nil, errors.New("ragel: non-ASCII special name character")
			}
			p.key[c].positions |= 1 << n
			if isAlphaASCII(c) {
				p.key[c^32].positions |= 1 << n
			}
		}
	}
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
	p, raw := c.p, c.data
	first := c.pos == 0
	i := c.pos
	for i < len(raw) {
		if cookieSpace(raw[i]) {
			i++
			continue
		}
		if raw[i] != ';' {
			break
		}
		i++
		first = false
	}
	if i >= len(raw) {
		c.pos = len(raw)
		return false
	}
	a := i
	var shape uint32
	var state uint64
	var seen uint64
	var invalid uint8
	h := uint32(2166136261)
	colon := -1
	starts := p.starts | p.anchored
	for i < len(raw) {
		b := raw[i]
		if b == '=' || b == ';' {
			break
		}
		sym := &p.key[b]
		shape += sym.shape
		invalid |= sym.invalid
		state = (state<<1&^p.anchored | starts) & sym.positions
		seen |= state
		starts = p.starts
		h = (h ^ uint32(b)) * 16777619
		if b == ':' && colon < 0 {
			colon = i
		}
		i++
	}
	*out = CookiePair{Start: a, Equal: -1, First: first}
	if i < len(raw) && raw[i] == '=' {
		out.Equal = i
		out.NameShape = shape
		out.NameMatch = seen&p.hit != 0 || state&p.exact != 0
		out.BadName = invalid != 0 || a == i
		if a < i && names != nil {
			out.Duplicate, out.DuplicateUnknown = names.observe(raw[a:i], h)
		}
		i++
		b := raw[i:]
		end := -1
		if p.objects != nil && len(b) > 0 && b[0] == '%' {
			end, out.AssignmentDepth = p.objects.cookieEnd(b)
		}
		if end < 0 {
			if p.forms != nil && !out.NameMatch && out.Equal > a {
				end = p.projectValue(b, &out.Value)
			} else {
				end = cookieStop(b)
			}
		}
		i += end
	}
	c.pos = i
	if c.pos < len(raw) {
		c.pos++
	}
	for i > a && cookieSpace(raw[i-1]) {
		out.Value = CookieValue{}
		i--
	}
	out.End = i
	if out.Equal < 0 {
		out.BadName = true
		if !first && colon > a && i > colon+1 && p.orphans != nil {
			j := colon
			for j > a && cookieSpace(raw[j-1]) {
				j--
			}
			out.OrphanHeader = p.orphans.Classify(raw[a:j]) != 0
		}
	} else if j := out.Equal + 1; j < i {
		left, right := raw[j] == '"', raw[i-1] == '"'
		out.Quoted = left && right && i-j >= 2
		out.Unbalanced = !out.Quoted && (left || right)
	}
	return true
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

func cookieStop(b []byte) int {
	if j := bytes.IndexByte(b, ';'); j >= 0 {
		return j
	}
	return len(b)
}

func (p *CookiePlan) projectValue(b []byte, out *CookieValue) int {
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
	for end < formEnd && state != 0 {
		c := b[end]
		if c == ';' {
			break
		}
		if c >= 128 {
			return end + cookieStop(b[end:])
		}
		state = q.next[state][c]
		lo |= uint64(1) << c
		hi |= uint64(1) << (c - 64)
		end++
	}
	for end < stop {
		c := b[end]
		if c == ';' {
			break
		}
		if c >= 128 {
			return end + cookieStop(b[end:])
		}
		lo |= uint64(1) << c
		hi |= uint64(1) << (c - 64)
		end++
	}
	if end < len(b) && b[end] != ';' {
		return end + cookieStop(b[end:])
	}
	out.Known = true
	out.Mask = [2]uint64{lo, hi}
	if state == 0 || end <= formEnd {
		out.FormsKnown = true
		out.Forms = q.output[state]
	}
	return end
}
