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

// HeaderLine borrows the original name and value. Lower uses caller
// scratch for short names. Wire padding is excluded from Raw and Value.
// HasNUL covers the entire line, not the next field or the body.
type HeaderLine struct {
	HeaderIdentity
	HeaderName
	Value  []byte
	HasNUL bool
}

// Split reads exactly one header line. A zero-length line ends the block.
// A nil suffix means that no LF was present. The returned line excludes
// LF and trailing CRs. A known key commits its prefix before the value
// scan. On a dispatch miss the token reader handles malformed names and
// the line boundary together. Scratch must not overlap the input.
func (p *HeaderPlan) Split(data, scratch []byte, hash bool, out *HeaderLine) (line, rest []byte) {
	id, n := p.keys.Prefix(data)
	var stop headerBreak
	if id != 0 {
		entry := &p.fields[id]
		low := scratch
		if len(low) < len(entry.name) {
			low = make([]byte, len(entry.name))
		}
		low = low[:len(entry.name)]
		copy(low, entry.name)
		out.HeaderIdentity = entry.HeaderIdentity
		out.HeaderName = HeaderName{Delimiter: n - 1, Raw: data[:n-1], Lower: low, Valid: true}
		if hash {
			out.Hash = entry.hash
		}
	} else {
		stop.end = len(data)
		out.HeaderName = p.tokens.header(data, scratch, hash, &stop)
		out.HeaderIdentity = HeaderIdentity{}
		if out.Delimiter < 0 {
			if stop.end < len(data) {
				rest = data[stop.end+1:]
			}
			i := stop.end
			for i > 0 && data[i-1] == '\r' {
				i--
			}
			out.Value = nil
			out.HasNUL = stop.nul
			return data[:i], rest
		}
		if !out.Valid {
			out.HeaderIdentity = p.identify(out.Raw)
		}
		n = out.Delimiter + 1
	}
	value, rest, nul := p.lines.Marked(data[n:])
	out.HasNUL = stop.nul || nul
	line = data[:n+len(value)]
	for len(value) > 0 && cookieSpace(value[0]) {
		value = value[1:]
	}
	for len(value) > 0 && cookieSpace(value[len(value)-1]) {
		value = value[:len(value)-1]
	}
	out.Value = value
	return line, rest
}
