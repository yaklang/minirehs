package ragel

import (
	"bytes"
	"errors"
	"math/bits"
)

// ListSyntax defines a delimiter language. All bytes other than the
// separator and the first assignment byte are data. Quote, if nonzero,
// annotates paired value edges without changing the delimiter language.
// Prefix separates an optional nested name in an unassigned entry.
type ListSyntax struct {
	Separator, Assign, Prefix, Quote byte
	Trim                             string
	NameBytes                        string
}

const (
	listTrim uint8 = 1 << iota
	listName
	listSplit
	listAssign
	listPrefix
	listQuote
)

func (s ListSyntax) compile() ([256]uint8, error) {
	var table [256]uint8
	if s.Separator == s.Assign || len(s.NameBytes) == 0 {
		return table, errors.New("ragel: invalid list syntax")
	}
	for i := range len(s.Trim) {
		table[s.Trim[i]] |= listTrim
	}
	for i := range len(s.NameBytes) {
		table[s.NameBytes[i]] |= listName
	}
	if table[s.Separator] != 0 || table[s.Assign] != 0 {
		return table, errors.New("ragel: ambiguous list delimiters")
	}
	table[s.Separator] = listSplit
	table[s.Assign] = listAssign
	if s.Prefix != 0 {
		if table[s.Prefix]&(listSplit|listAssign|listTrim) != 0 {
			return table, errors.New("ragel: ambiguous list prefix")
		}
		table[s.Prefix] |= listPrefix
	}
	if s.Quote != 0 {
		if table[s.Quote]&(listSplit|listAssign|listTrim) != 0 {
			return table, errors.New("ragel: ambiguous list quote")
		}
		table[s.Quote] |= listQuote
	}
	return table, nil
}

// ListSpec binds projections to a compiled delimiter alphabet.
// NameContains and NameSpecial fold ASCII letters. NameExact is case
// sensitive. The combined spelling budget is 64 bytes (one position for
// NameSpecial). Empty sets disable the corresponding projections.
type ListSpec struct {
	Syntax                  ListSyntax
	NameContains, NameExact []string
	NameSpecial             string
	BarePrefixes            []string
	Objects                 *EncodedObjectPlan
	// An optional classification of the complete raw value. Expensive field
	// interpretations are deferred. A positive class carries no safety claim.
	Forms                       *ASCIIClassifier
	MaxValueBytes, MaxFormBytes int
}

// listActions is immutable. Read creates an independent cursor per field.
type listActions struct {
	plainTail        bool
	names            *NamePlan
	orphans          *ASCIIClassifier
	objects          *EncodedObjectPlan
	forms            *ASCIIClassifier
	syntax           ListSyntax
	table            [256]uint8
	contains         *listContains
	windows          *FieldWindows
	limit, formLimit int
}

// compileListActions packs anchored and unanchored name expressions into
// one bit-parallel automaton. No recognizers are installed by default.
func compileListActions(spec ListSpec) (*listActions, error) {
	if spec.MaxFormBytes < 0 || spec.MaxValueBytes < 0 || spec.Forms != nil && len(spec.Forms.next) < 2 {
		return nil, errors.New("ragel: invalid list value projection")
	}
	table, err := spec.Syntax.compile()
	if err != nil {
		return nil, err
	}
	p := &listActions{syntax: spec.Syntax, table: table, objects: spec.Objects, forms: spec.Forms, limit: spec.MaxValueBytes, formLimit: spec.MaxFormBytes}
	p.plainTail = p.formLimit == 0 || p.limit > 0 && p.limit <= p.formLimit
	for i := range 128 {
		if grammarIdent(byte(i)) && table[i]&(listSplit|listQuote|listTrim|listAssign) != 0 {
			p.plainTail = false
			break
		}
	}
	for _, group := range [][]string{spec.NameContains, spec.NameExact} {
		for _, pattern := range group {
			for i := 0; i < len(pattern); i++ {
				if table[pattern[i]]&(listSplit|listAssign) != 0 {
					return nil, errors.New("ragel: delimiter in list name pattern")
				}
			}
		}
	}
	names, err := CompileNamePlan(NameSpec{Contains: spec.NameContains, Exact: spec.NameExact, Special: spec.NameSpecial})
	if err != nil {
		return nil, err
	}
	p.names = names
	for i, v := range p.table {
		names.key[i].invalid = 0
		if v&listName == 0 {
			names.key[i].invalid = 1
		}
	}
	if len(spec.BarePrefixes) > 0 {
		exprs := make([]string, len(spec.BarePrefixes))
		for i, v := range spec.BarePrefixes {
			if len(v) == 0 || len(v) > 128 {
				return nil, errors.New("ragel: invalid orphan field name")
			}
			for j := 0; j < len(v); j++ {
				if table[v[j]]&listName == 0 {
					return nil, errors.New("ragel: invalid orphan field octet")
				}
			}
			exprs[i] = "(?i:" + quoteRegexMeta(v) + ")"
		}
		var err error
		p.orphans, err = CompileASCIIClassifier(exprs, 1024)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// ListPair holds half-open byte offsets relative to the original List
// field. [Start,End) excludes surrounding whitespace. Equal is -1 if
// missing. For a pair, the exact name is [Start,Equal) and the value is
// [Equal+1,End), including any quotes, padding, escapes and literal '+'.
// Orphan and empty-name fragments are retained in their original order.
type ListPair struct {
	Start, Equal, End int
	// Upper, dot, lower and digit-or-underscore counts occupy successive
	// low-to-high octets. These counters are for names of 1..255 bytes.
	NameShape                      uint32
	First, NameMatch, BadName      bool
	Quoted, Unbalanced, BarePrefix bool
	Duplicate, DuplicateUnknown    bool
	// AssignmentDepth is a lexical hint, never a decoded or validated record.
	AssignmentDepth uint8
	Value           ListValue
}

// ListNames is an optional request-local, bounded index. Duplicate
// detection is case sensitive and always verifies the name bytes.
// A full index sets DuplicateUnknown for an untracked name. Reuse the
// index across List fields of the SAME message, then Reset to release
// borrowed input. The zero value is ready for use.
type ListNames struct {
	// Optional, borrowed for the same interval as the names. Enable before
	// the first entry. Reset clears all references and detaches it.
	Values *ListValues
	hashes [64]uint32
	keys   [64][]byte
	used   uint64
}

// ListValues compares the first and last complete, trimmed spelling of
// each verified name. The index belongs to a contiguous ListCursor. No
// field bytes can be read through the result.
type ListValues struct {
	first   [64][]byte
	changed uint64
}

func (v *ListValues) Changed() bool { return v.changed != 0 }
func (n *ListNames) Reset() {
	vals := n.Values
	if vals != nil {
		vals.changed = 0
		n.Values = nil
	}
	if n.used == 0 {
		return
	}
	for used := n.used; used != 0; used &= used - 1 {
		slot := bits.TrailingZeros64(used)
		n.keys[slot] = nil
		n.hashes[slot] = 0
		if vals != nil {
			vals.first[slot] = nil
		}
	}
	n.used = 0
}

func (n *ListNames) observe(k []byte, h uint32) (bool, bool) {
	d, u, _ := n.insert(k, h)
	return d, u
}
func (n *ListNames) insert(k []byte, h uint32) (bool, bool, uint8) {
	for i := uint32(0); i < 64; i++ {
		slot := (h + i) & 63
		v := n.keys[slot]
		if v == nil {
			n.used |= uint64(1) << slot
			n.keys[slot] = k
			n.hashes[slot] = h
			return false, false, uint8(slot)
		}
		if n.hashes[slot] == h && bytes.Equal(k, v) {
			return true, false, uint8(slot)
		}
	}
	return false, true, 0
}

// ListValue contains exact observations of the unquoted or quoted wire
// spelling, before any transfer decoding. Mask covers ASCII codes 0..127.
// Bits for '%' and '+' indicate possible transport syntax, not successful
// decoding. With Known false, use the original field. Forms are available
// only when FormsKnown is true, including a confirmed zero.
type ListValue struct {
	FormsKnown bool
	Mask       [2]uint64
	Forms      uint64
	Known      bool
}
