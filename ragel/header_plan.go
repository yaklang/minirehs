package ragel

import (
	"errors"
	"strings"
)

// HeaderKey declares the role and lexical classes of an HTTP field name.
// A declaration never changes the validity of the original wire spelling.
type HeaderKey struct {
	Name  string
	Role  Role
	Class Class
}

// HeaderMark describes the presence of any of a set of wire octets.
// Marks are active only for their declared roles. Masks are disjoint,
// and space, tab and line delimiters are reserved for framing.
type HeaderMark struct {
	Roles []Role
	Bytes string
	Mask  uint16
}

type HeaderSpec struct {
	Marks      []HeaderMark
	Keys       []HeaderKey
	HashPrefix string
}

// HeaderPlan binds the field-key dispatch, token alphabet and value framing
// for one direction of a message. Request and response plans may give the
// same name different roles. Neither plan retains message state.
type HeaderPlan struct {
	keys   *FieldKeyPlan
	tokens *FoldedTokenPlan
	lines  *ColumnLinePlan
	fields []headerEntry
	value  [256]uint32
}

type headerEntry struct {
	HeaderIdentity
	name string
	hash uint64
}

// HeaderIdentity identifies a declared spelling after trimming just the
// outer whitespace. ID is one-based, zero for an unknown spelling. Check
// Valid on the enclosing event before treating a field as well-formed.
type HeaderIdentity struct {
	ID        uint16
	Role      Role
	ValueMask uint16
	Class     Class
}

func CompileHeaderPlan(s HeaderSpec) (*HeaderPlan, error) {
	if len(s.Keys) == 0 || len(s.Keys) > 256 {
		return nil, errors.New("ragel: invalid header key count")
	}
	var fold [256]byte
	for i := range fold {
		if cookieNameOctet(byte(i)) {
			fold[i] = asciiLowerLUT[i]
		}
	}
	p := &HeaderPlan{
		tokens: CompileFoldedTokenPlan(':', fold, s.HashPrefix),
		lines:  CompileColumnPlan(0, 0).Lines('\n', '\r'),
		fields: make([]headerEntry, len(s.Keys)+1),
	}
	names := make([]string, len(s.Keys))
	for i, key := range s.Keys {
		if len(key.Name) == 0 || len(key.Name) > 31 {
			return nil, errors.New("ragel: invalid HTTP header name length")
		}
		h := p.tokens.seed
		for j := 0; j < len(key.Name); j++ {
			b := fold[key.Name[j]]
			if b == 0 {
				return nil, errors.New("ragel: invalid HTTP header name")
			}
			h = (h ^ uint64(b)) * 0x100000001b3
		}
		names[i] = strings.ToLower(key.Name)
		p.fields[i+1] = headerEntry{HeaderIdentity{ID: uint16(i + 1), Role: key.Role, Class: key.Class}, names[i], h}
	}
	if err := p.compileMarks(s.Marks); err != nil {
		return nil, err
	}
	var err error
	p.keys, err = CompileFieldKeyPlan(':', names)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// Prefix recognizes only an unpadded name with its literal colon.
func (p *HeaderPlan) Prefix(b []byte) (uint16, int) { return p.keys.Prefix(b) }

// Name returns the canonical spelling for an ID of this plan.
func (p *HeaderPlan) Name(id uint16) string {
	if int(id) >= len(p.fields) {
		return ""
	}
	return p.fields[id].name
}

// Identify resolves a complete unpadded name without the colon, e.g.
// a member of a Trailer declaration. A prefix match is not enough.
func (p *HeaderPlan) Identify(name []byte) HeaderIdentity { return p.identify(name) }

// The incremental and recovered paths commit a bounded token. Never
// submit an unbounded prefix or accept a truncated name.
func (p *HeaderPlan) identify(b []byte) HeaderIdentity {
	if len(b) == 0 || len(b) > 31 {
		return HeaderIdentity{}
	}
	var token [32]byte
	copy(token[:], b)
	token[len(b)] = ':'
	id, n := p.keys.Prefix(token[:len(b)+1])
	if n != len(b)+1 {
		return HeaderIdentity{}
	}
	return p.fields[id].HeaderIdentity
}

// HeaderLine contains offsets into one physical line. Neither the
// caller's scratch nor the source is retained in this result.
type HeaderLine struct {
	HeaderIdentity
	NameStart, NameEnd, Delimiter int
	ValueStart, ValueEnd          int
	Hash                          uint64
	Valid, HasNUL                 bool
	ValueTags                     uint16
}

func (f *HeaderLine) Raw(line []byte) []byte   { return line[f.NameStart:f.NameEnd] }
func (f *HeaderLine) Value(line []byte) []byte { return line[f.ValueStart:f.ValueEnd] }

// Split reads one line. An empty line ends the block. A nil suffix
// means that no LF was present. The line excludes LF and trailing CRs.
// A valid declared name returns nil lower. Look it up with Name(out.ID)
// to avoid a copy. Unknown or malformed names return their folded bytes,
// borrowing scratch for short names. Scratch must not overlap the input.
// A dispatch miss cannot consume a delimiter from a later field.
func (p *HeaderPlan) Split(data, scratch []byte, hash bool, out *HeaderLine) (line, rest, lower []byte) {
	return p.split(data, scratch, hash, out, nil, 0, nil, nil, nil)
}

func (p *HeaderPlan) split(data, scratch []byte, hash bool, out *HeaderLine, http *HTTPPlan, limit int, control *HTTPControl, cookies *CookieBatch, columns *HeaderColumns) (line, rest, lower []byte) {
	id, n := p.keys.Prefix(data)
	var keyNUL bool
	if id != 0 {
		entry := &p.fields[id]
		out.HeaderIdentity = entry.HeaderIdentity
		out.Delimiter, out.NameStart, out.NameEnd = n-1, 0, n-1
		out.Valid, out.Hash = true, 0
		if hash {
			out.Hash = entry.hash
		}
	} else {
		stop := headerBreak{end: len(data)}
		name := p.tokens.header(data, scratch, hash, &stop)
		if name.Delimiter < 0 {
			if stop.end < len(data) {
				rest = data[stop.end+1:]
			}
			i := stop.end
			for i > 0 && data[i-1] == '\r' {
				i--
			}
			*out = HeaderLine{Delimiter: -1, ValueStart: i, ValueEnd: i, HasNUL: stop.nul}
			return data[:i], rest, nil
		}
		out.HeaderIdentity = HeaderIdentity{}
		out.Delimiter, out.NameStart, out.NameEnd = name.Delimiter, stop.start, stop.start+len(name.Raw)
		out.Hash, out.Valid = name.Hash, name.Valid
		keyNUL = stop.nul
		lower = name.Lower
		if !name.Valid {
			out.HeaderIdentity = p.identify(name.Raw)
		}
		n = name.Delimiter + 1
	}
	if cookies != nil && out.Role == http.cookie && out.Role != 0 && cookies.startLine(data[n:]) {
		out.HasNUL, out.ValueTags = keyNUL, 0
		out.ValueStart, out.ValueEnd = n, n
		return nil, nil, lower
	}
	selected := columns != nil && columns.begin(http, out.ID)
	if http != nil && (selected || http.observesValue(out.ID)) {
		out.HasNUL = keyNUL
		line, rest = http.controlLine(data, n, limit, out, control, columns)
		return line, rest, lower
	}
	var value []byte
	var nul bool
	if out.ValueMask == 0 {
		value, rest, nul = p.lines.Marked(data[n:])
		out.ValueTags = 0
	} else {
		value, rest, nul, out.ValueTags = p.markValue(data[n:], out.ValueMask)
	}
	out.HasNUL = keyNUL || nul
	line = data[:n+len(value)]
	start, end := 0, len(value)
	for start < end && cookieSpace(value[start]) {
		start++
	}
	for end > start && cookieSpace(value[end-1]) {
		end--
	}
	out.ValueStart, out.ValueEnd = n+start, n+end
	return line, rest, lower
}

const (
	headerNUL = 1 << 16
	headerLF  = 1 << 17
)

func (p *HeaderPlan) compileMarks(marks []HeaderMark) error {
	p.value[0] = headerNUL
	p.value['\n'] = headerLF
	var used uint16
	for _, m := range marks {
		if m.Mask == 0 || used&m.Mask != 0 || len(m.Bytes) == 0 || len(m.Roles) == 0 {
			return errors.New("ragel: invalid header value mark")
		}
		used |= m.Mask
		for i := 0; i < len(m.Bytes); i++ {
			c := m.Bytes[i]
			if cookieSpace(c) {
				return errors.New("ragel: reserved whitespace in header mark")
			}
			p.value[c] |= uint32(m.Mask)
		}
		for _, role := range m.Roles {
			found := false
			for i := 1; i < len(p.fields); i++ {
				if p.fields[i].Role == role {
					found = true
					p.fields[i].ValueMask |= m.Mask
				}
			}
			if !found {
				return errors.New("ragel: header mark refers to unknown role")
			}
		}
	}
	return nil
}

// markValue advances the line cursor, NUL observation and active sets
// together. A byte in the following physical line never contributes.
func (p *HeaderPlan) markValue(b []byte, mask uint16) (line, rest []byte, nul bool, tags uint16) {
	var seen uint32
	watch := uint32(mask) | headerLF
	i := 0
	for ; i < len(b); i++ {
		sym := p.value[b[i]]
		seen |= sym
		if sym&watch == 0 {
			continue
		}
		if sym&headerLF != 0 {
			rest = b[i+1:]
			break
		}
		watch &^= sym
		if watch == headerLF {
			// Every requested mark has fired. The last committed byte
			// cannot be padding. Continue with just LF and NUL enabled.
			tail, rest, nul := p.lines.Marked(b[i+1:])
			return b[:i+1+len(tail)], rest, nul || seen&headerNUL != 0, mask
		}
	}
	for i > 0 && b[i-1] == '\r' {
		i--
	}
	return b[:i], rest, seen&headerNUL != 0, uint16(seen) & mask
}
