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

type HeaderSpec struct {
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
	ID    uint16
	Role  Role
	Class Class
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
		p.fields[i+1] = headerEntry{HeaderIdentity{uint16(i + 1), key.Role, key.Class}, names[i], h}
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
}

func (f *HeaderLine) Raw(line []byte) []byte   { return line[f.NameStart:f.NameEnd] }
func (f *HeaderLine) Value(line []byte) []byte { return line[f.ValueStart:f.ValueEnd] }

// Split reads one line. An empty line ends the block. A nil suffix
// means that no LF was present. The line excludes LF and trailing CRs.
// Lower is returned separately because it borrows scratch for short
// names, while callers may keep the wire offsets. Scratch must not
// overlap the input. A dispatch miss resumes with the bounded token
// recognizer and cannot consume a delimiter from a later field.
func (p *HeaderPlan) Split(data, scratch []byte, hash bool, out *HeaderLine) (line, rest, lower []byte) {
	id, n := p.keys.Prefix(data)
	var stop headerBreak
	if id != 0 {
		entry := &p.fields[id]
		if len(scratch) < len(entry.name) {
			scratch = make([]byte, len(entry.name))
		}
		lower = scratch[:len(entry.name)]
		copy(lower, entry.name)
		*out = HeaderLine{HeaderIdentity: entry.HeaderIdentity, Delimiter: n - 1, NameEnd: n - 1, Valid: true}
		if hash {
			out.Hash = entry.hash
		}
	} else {
		stop.end = len(data)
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
		*out = HeaderLine{Delimiter: name.Delimiter, NameStart: stop.start, NameEnd: stop.start + len(name.Raw), Hash: name.Hash, Valid: name.Valid}
		lower = name.Lower
		if !name.Valid {
			out.HeaderIdentity = p.identify(name.Raw)
		}
		n = name.Delimiter + 1
	}
	value, rest, nul := p.lines.Marked(data[n:])
	out.HasNUL = stop.nul || nul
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
