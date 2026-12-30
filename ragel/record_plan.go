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
	all                                                                uint64
	choices                                                            *recordChoices
	textPlan                                                           *recordTextPlan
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
	recDistinct
	recProject
)

// RecordProfile is a complete alternative key and root-infix grammar.
// Value syntax, budgets, prefixes and string projections are common to
// the plan. Exclusions invalidate only the profiles that declare them.
type RecordProfile struct {
	KeyInitial, KeyBytes, RootInfix string
	KeyNames, KeyParts              []string
}

type recordChoices struct {
	initial, key, infix [256]uint64
}

func CompileRecordPlan(s RecordSpec) (*RecordPlan, error) {
	return CompileRecordProfiles(s)
}

// CompileRecordProfiles builds one key automaton and one structural
// reader. Bit zero represents s. Each additional profile replaces only
// its key rules and root infix. Final bits are read with AcceptedProfiles.
func CompileRecordProfiles(s RecordSpec, additional ...RecordProfile) (*RecordPlan, error) {
	if len(additional) >= 64 {
		return nil, errors.New("ragel: too many record profiles")
	}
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
	// NUL marks the two boundaries of a key. All exclusions use one
	// automaton with a per-profile output, including shared suffixes.
	var decl []LiteralBit
	p.all = (uint64(1) << (len(additional) + 1)) - 1
	if len(additional) != 0 {
		p.choices = new(recordChoices)
	}
	v := RecordProfile{s.KeyInitial, s.KeyBytes, s.RootInfix, s.KeyNames, s.KeyParts}
	for bit := 0; bit <= len(additional); bit++ {
		if bit > 0 {
			v = additional[bit-1]
		}
		if v.KeyInitial == "" || v.KeyBytes == "" {
			return nil, errors.New("ragel: empty record key alphabet")
		}
		var flags [256]uint16
		for j, alphabet := range []string{v.KeyInitial, v.KeyBytes, s.MemberBytes, s.ElementBytes, v.RootInfix} {
			for i := 0; i < len(alphabet); i++ {
				c := alphabet[i]
				if c < ' ' || c >= 127 || c == '"' || c == '\\' || (j == 4 && flags[c]&recElement != 0) {
					return nil, errors.New("ragel: invalid record alphabet")
				}
				flags[c] |= 1 << j
			}
		}
		for i, f := range flags {
			if f&recInitial != 0 && f&recKey == 0 {
				return nil, errors.New("ragel: key alphabet omits initial byte")
			}
			p.flags[i] |= f
			if c := p.choices; c != nil {
				if f&recInitial != 0 {
					c.initial[i] |= 1 << bit
				}
				if f&recKey != 0 {
					c.key[i] |= 1 << bit
				}
				if f&recInfix != 0 {
					c.infix[i] |= 1 << bit
				}
			}
		}
		for _, name := range v.KeyNames {
			if name == "" || strings.IndexByte(name, 0) >= 0 {
				return nil, errors.New("ragel: invalid record key")
			}
			decl = append(decl, LiteralBit{Bit: bit, Text: "\x00" + name + "\x00"})
		}
		for _, part := range v.KeyParts {
			if part == "" || strings.IndexByte(part, 0) >= 0 {
				return nil, errors.New("ragel: invalid record key fragment")
			}
			decl = append(decl, LiteralBit{Bit: bit, Text: part})
		}
	}
	if c := p.choices; c != nil {
		for i, f := range p.flags {
			if f&recKey != 0 && c.key[i] != p.all {
				p.flags[i] |= recDistinct
			}
		}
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
	recordReducer
	plan     *RecordPlan
	data     []byte
	pos      int
	accepted bool
	bank     [64 * 255]byte
}

func (p *RecordPlan) Read(data []byte) RecordReader {
	var r RecordReader
	n := len(data)
	if n < 2 || n > p.maxBytes || data[0] == '[' && data[n-1] != ']' || data[0] == '{' && data[n-1] != '}' || !r.begin(p, data[0]) {
		return r
	}
	r.data, r.plan, r.pos = data, p, 1
	if n == 2 {
		r.accepted = p.emptyRoot
		r.mode = recordOff
	}
	return r
}

// HasRootScalar distinguishes an array containing scalars from a list
// of objects. It is definitive only after Accepted returns true.
func (r *RecordReader) HasRootScalar() bool { return r.rootScalar }

// RootArray distinguishes the two outer forms once the whole input commits.
func (r *RecordReader) RootArray() bool { return r.accepted && r.stack[0].array }

func (r *RecordReader) Accepted() bool { return r.accepted }

// AcceptedProfiles is zero until the entire record commits. A single
// profile plan returns one on success. A rejected key anywhere, including
// inside a nested scope, removes that profile for the whole record.
func (r *RecordReader) AcceptedProfiles() uint64 {
	if !r.accepted {
		return 0
	}
	return r.live
}

// Next returns each string value once. A false result is terminal.
// Accepted distinguishes a complete match from an unsupported record.
func (r *RecordReader) Next(out *RecordString) bool {
	return r.next(out, nil)
}

func (r *RecordReader) next(out *RecordString, x *recordTextState) bool {
	for r.mode != recordOff && r.pos < len(r.data) {
		i := r.pos
		c := r.data[i]
		r.pos++
		was := r.mode
		if !r.step(r.plan, r.bank[:], c, i, len(r.data), x) {
			r.mode = recordOff
			break
		}
		if was == recordQuoted && c == '"' {
			*out = r.field
			return true
		}
	}
	r.accepted = r.accepted || r.closed != 0 && r.closed == len(r.data)
	return false
}
