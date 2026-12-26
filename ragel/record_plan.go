package ragel

import (
	"errors"
	"strings"
)

// RecordSpec describes a bounded subset of unescaped ASCII JSON records.
// An unsupported shape declines the fast path. It does not imply invalid
// JSON. All alphabets are sets of literal bytes. Keys are unique within
// their object under ASCII folding. KeyParts and KeyNames are exclusions.
// StringPrefixes use the low 64 literal bits, anchored to the value start.
// Tags are ORed per string and separately for runs of equal bytes.
type RecordSpec struct {
	KeyInitial, KeyBytes, MemberBytes, ElementBytes string
	// RootInfix is allowed only between two alphanumeric bytes in a
	// string in the outermost array.
	RootInfix                                          string
	KeyNames, KeyParts                                 []string
	StringPrefixes                                     []LiteralBit
	Tags                                               [256]byte
	Spaces, NestedArrays, Signed, EmptyRoot            bool
	RootArray, RootScalars                             bool
	AllowArrayTrailingComma, AllowPaddedNestedIntegers bool
	MaxBytes, KeyLimit, ObjectDepth, ArrayObjectDepth  int
	IntegerDigits, MemberFraction, ElementFraction     int
	MaxKeys, MaxElements, MaxObjectIndex               int
}

// RecordPlan is immutable. Field-local state belongs to RecordReader.
type RecordPlan struct {
	flags                                                              [256]uint16
	keys, prefixes                                                     *LiteralMask
	prefixLen                                                          int
	spaces, nested, signed, emptyRoot, rootArray, rootScalars          bool
	trailing, padded                                                   bool
	maxBytes, keyLimit, depth, arrayDepth                              int
	integer, fraction, elementFraction, keysLim, elements, objectIndex int
}

const (
	recInitial uint16 = 1 << iota
	recKey
	recMember
	recElement
	recInfix
	recAlnum
)

func CompileRecordPlan(s RecordSpec) (*RecordPlan, error) {
	if s.MaxBytes < 2 || s.MaxBytes > 65535 || s.KeyLimit < 1 || s.KeyLimit > 255 ||
		s.MaxKeys < 1 || s.MaxKeys > 64 || s.ObjectDepth < 1 || s.ObjectDepth > 15 ||
		s.ArrayObjectDepth < 0 || s.ArrayObjectDepth > s.ObjectDepth ||
		s.MaxElements < 0 || s.MaxElements > 255 || s.MaxObjectIndex < 0 || s.MaxObjectIndex > s.MaxElements ||
		s.IntegerDigits < 1 || s.MemberFraction < 0 || s.ElementFraction < 0 ||
		s.KeyInitial == "" || s.KeyBytes == "" || s.RootScalars && !s.RootArray {
		return nil, errors.New("ragel: invalid bounded record specification")
	}
	p := &RecordPlan{
		spaces: s.Spaces, nested: s.NestedArrays, signed: s.Signed, emptyRoot: s.EmptyRoot,
		rootArray: s.RootArray, rootScalars: s.RootScalars, trailing: s.AllowArrayTrailingComma,
		padded: s.AllowPaddedNestedIntegers, maxBytes: s.MaxBytes, keyLimit: s.KeyLimit, depth: s.ObjectDepth,
		arrayDepth: s.ArrayObjectDepth, integer: s.IntegerDigits, fraction: s.MemberFraction, elementFraction: s.ElementFraction,
		keysLim: s.MaxKeys, elements: s.MaxElements, objectIndex: s.MaxObjectIndex,
	}
	for i, tag := range s.Tags {
		p.flags[i] = uint16(tag) << 8
		if recordAlnum(byte(i)) {
			p.flags[i] |= recAlnum
		}
	}
	for j, alphabet := range []string{s.KeyInitial, s.KeyBytes, s.MemberBytes, s.ElementBytes, s.RootInfix} {
		for i := 0; i < len(alphabet); i++ {
			c := alphabet[i]
			if c < ' ' || c >= 127 || c == '"' || c == '\\' || (j == 4 && p.flags[c]&recElement != 0) {
				return nil, errors.New("ragel: invalid record alphabet")
			}
			p.flags[c] |= 1 << j
		}
	}
	for _, f := range p.flags {
		if f&recInitial != 0 && f&recKey == 0 {
			return nil, errors.New("ragel: key alphabet omits initial byte")
		}
	}
	// NUL is impossible within accepted strings. Feed it as a boundary
	// into the same automaton as unanchored terms, without copying keys.
	var decl []LiteralBit
	for _, name := range s.KeyNames {
		if name == "" || strings.IndexByte(name, 0) >= 0 {
			return nil, errors.New("ragel: invalid record key")
		}
		decl = append(decl, LiteralBit{Text: "\x00" + name + "\x00"})
	}
	for _, part := range s.KeyParts {
		if part == "" || strings.IndexByte(part, 0) >= 0 {
			return nil, errors.New("ragel: invalid record key fragment")
		}
		decl = append(decl, LiteralBit{Text: part})
	}
	var err error
	if len(decl) > 0 {
		p.keys, err = CompileLiteralMask(decl)
		if err != nil {
			return nil, err
		}
	}
	decl = decl[:0]
	for _, v := range s.StringPrefixes {
		if v.Bit >= 64 || v.Text == "" || strings.IndexByte(v.Text, 0) >= 0 {
			return nil, errors.New("ragel: invalid record prefix")
		}
		p.prefixLen = max(p.prefixLen, len(v.Text))
		decl = append(decl, LiteralBit{Bit: v.Bit, Text: "\x00" + v.Text})
	}
	if len(decl) > 0 {
		p.prefixes, err = CompileLiteralMask(decl)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

func recordAlnum(c byte) bool {
	return c >= '0' && c <= '9' || (c|32) >= 'a' && (c|32) <= 'z'
}

// RecordString refers to [Start,End) within the original view, excluding
// the two quotes. Fields are provisional until RecordReader.Accepted.
type RecordString struct {
	Start, End                    int
	Element                       bool
	Tags, Repeated, RepeatedAgain byte
	Prefixes                      uint64
	Mask                          [4]uint64 // exact, case preserving
}

type recordFrame struct {
	array                     bool
	used, saved, first, depth uint8
}

// RecordReader advances strictly forward, with bounded stack space.
// It borrows the input for one view. Do not share a reader across fields.
type RecordReader struct {
	plan                 *RecordPlan
	data                 []byte
	pos, level           int
	accepted, rootScalar bool
	stack                [16]recordFrame
	nkeys, total         uint8
	// Packed key fingerprint, start and length. Collisions use exact
	// folded comparison instead of discarding a distinct key.
	keys [64]uint64
}

func (p *RecordPlan) Read(data []byte) RecordReader {
	r := RecordReader{plan: p, data: data}
	n := len(data)
	if n < 2 || n > p.maxBytes {
		return r
	}
	arr := data[0] == '['
	if arr {
		if !p.rootArray || data[n-1] != ']' {
			return r
		}
	} else if data[0] != '{' || data[n-1] != '}' {
		return r
	}
	if n == 2 {
		r.accepted = p.emptyRoot
		return r
	}
	r.pos, r.level = 1, 1
	r.stack[0].array = arr
	if !arr {
		r.stack[0].depth = 1
	}
	return r
}

// HasRootScalar distinguishes an array containing scalars from a list
// of objects. It is definitive only after Accepted returns true.
func (r *RecordReader) HasRootScalar() bool { return r.rootScalar }

func (r *RecordReader) Accepted() bool { return r.accepted }

func (r *RecordReader) spaces() {
	if r.plan.spaces {
		for r.pos < len(r.data) && r.data[r.pos] == ' ' {
			r.pos++
		}
	}
}

func (r *RecordReader) key(first uint8) bool {
	b, p := r.data, r.plan
	start := r.pos + 1
	if b[r.pos] != '"' || start >= len(b) || p.flags[b[start]]&recInitial == 0 ||
		int(r.total) >= p.keysLim || int(r.nkeys) >= len(r.keys) {
		return false
	}
	i := start
	var state uint16
	if p.keys != nil {
		state, _, _ = p.keys.Step(0, 0)
	}
	hash := uint32(2166136261)
	for i < len(b) && p.flags[b[i]]&recKey != 0 {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c |= 32
		}
		hash = (hash ^ uint32(c)) * 16777619
		if p.keys != nil {
			var matches uint64
			state, matches, _ = p.keys.Step(state, c)
			if matches != 0 {
				return false
			}
		}
		i++
	}
	if i == len(b) || b[i] != '"' || i-start > p.keyLimit {
		return false
	}
	if p.keys != nil {
		if _, matches, _ := p.keys.Step(state, 0); matches != 0 {
			return false
		}
	}
	n := i - start
	for j := first; j < r.nkeys; j++ {
		k := r.keys[j]
		if uint32(k) != hash || byte(k>>48) != byte(n) {
			continue
		}
		at := int(uint16(k >> 32))
		same := true
		for x := 0; x < n; x++ {
			u, v := b[at+x], b[start+x]
			if u != v && !(u|32 == v|32 && u|32 >= 'a' && u|32 <= 'z') {
				same = false
				break
			}
		}
		if same {
			return false
		}
	}
	r.keys[r.nkeys] = uint64(hash) | uint64(start)<<32 | uint64(n)<<48
	r.nkeys++
	r.total++
	r.pos = i + 1
	r.spaces()
	if r.pos >= len(b) || b[r.pos] != ':' {
		return false
	}
	r.pos++
	r.spaces()
	return r.pos < len(b)
}

func (r *RecordReader) scalar(array bool) bool {
	b, p, i := r.data, r.plan, r.pos
	switch b[i] {
	case 't', 'n', 'f':
		s := "true"
		if b[i] == 'n' {
			s = "null"
		} else if b[i] == 'f' {
			s = "false"
		}
		if len(b)-i < len(s) || string(b[i:i+len(s)]) != s {
			return false
		}
		i += len(s)
	default:
		if b[i] == '-' && p.signed {
			i++
		}
		start := i
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
		if i == start || i-start > p.integer || i-start > 1 && b[start] == '0' && !(p.padded && array && r.level > 1) {
			return false
		}
		if i < len(b) && b[i] == '.' {
			limit := p.fraction
			if array {
				limit = p.elementFraction
			}
			i++
			start = i
			for i < len(b) && b[i] >= '0' && b[i] <= '9' {
				i++
			}
			if start == i || i-start > limit {
				return false
			}
		}
	}
	r.pos = i
	return true
}

func (r *RecordReader) text(out *RecordString, array bool) bool {
	b, p := r.data, r.plan
	at := r.pos + 1
	*out = RecordString{Start: at, Element: array}
	allow := recMember
	if array {
		allow = recElement
	}
	var state uint16
	if p.prefixes != nil {
		state, _, _ = p.prefixes.Step(0, 0)
	}
	var prev byte
	for i := at; i < len(b); i++ {
		c := b[i]
		if c == '"' {
			out.End = i
			r.pos = i + 1
			return true
		}
		f := p.flags[c]
		if f&allow == 0 && !(array && r.level == 1 && f&recInfix != 0 && p.flags[prev]&recAlnum != 0 && i+1 < len(b) && p.flags[b[i+1]]&recAlnum != 0) {
			return false
		}
		out.Mask[c>>6] |= 1 << (c & 63)
		tag := byte(f >> 8)
		out.Tags |= tag
		if c == prev {
			out.RepeatedAgain |= out.Repeated & tag
			out.Repeated |= tag
		}
		if i-at < p.prefixLen {
			var bits uint64
			state, bits, _ = p.prefixes.Step(state, c)
			out.Prefixes |= bits
		}
		prev = c
	}
	return false
}

// Next returns each string value once. A false result is terminal.
// Accepted distinguishes a complete match from an unsupported record.
func (r *RecordReader) Next(out *RecordString) bool {
	if r.level == 0 {
		return false
	}
	if r.advance(out) {
		return true
	}
	r.level = 0
	return false
}

func (r *RecordReader) advance(out *RecordString) bool {
	b, p := r.data, r.plan
	for r.pos < len(b) && r.level > 0 {
		f := &r.stack[r.level-1]
		r.spaces()
		if r.pos >= len(b) {
			return false
		}
		closeByte := byte('}')
		if f.array {
			closeByte = ']'
		}
		c := b[r.pos]
		if c == closeByte {
			if f.used == 0 && (r.level == 1 || !f.array) {
				return false
			}
			r.pos++
			r.level--
			if r.level == 0 {
				r.accepted = r.pos == len(b)
				return false
			}
			r.nkeys = f.first
			if !f.array && r.stack[r.level-1].array {
				r.total = f.saved
			}
			continue
		}
		if f.used > 0 {
			if c != ',' {
				return false
			}
			r.pos++
			r.spaces()
			if r.pos >= len(b) {
				return false
			}
			if f.array && p.trailing && b[r.pos] == ']' {
				continue
			}
		}
		if !f.array {
			if !r.key(f.first) {
				return false
			}
		} else if int(f.used) >= p.elements || r.level == 1 && !p.rootScalars && b[r.pos] != '{' {
			return false
		}
		if f.array && r.level == 1 && b[r.pos] != '{' {
			r.rootScalar = true
		}
		f.used++
		switch b[r.pos] {
		case '"':
			return r.text(out, f.array)
		case '{':
			if !f.array && r.pos+1 < len(b) && b[r.pos+1] == '}' {
				r.pos += 2
				continue
			}
			next := recordFrame{first: r.nkeys, depth: f.depth + 1, saved: r.total}
			if f.array {
				if r.level == 1 && int(f.used) > p.objectIndex || r.level > 1 && int(f.depth) > p.arrayDepth {
					return false
				}
				next.depth = 1
				r.total = 0
			}
			if int(next.depth) > p.depth || r.level >= len(r.stack) {
				return false
			}
			r.stack[r.level] = next
			r.level++
			r.pos++
		case '[':
			if f.array {
				return false
			}
			if r.pos+1 < len(b) && b[r.pos+1] == ']' {
				r.pos += 2
				continue
			}
			if !p.nested || r.level >= len(r.stack) {
				return false
			}
			r.stack[r.level] = recordFrame{array: true, first: r.nkeys, depth: f.depth}
			r.level++
			r.pos++
		default:
			if !r.scalar(f.array) {
				return false
			}
		}
	}
	return false
}
