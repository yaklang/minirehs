package ragel

import "errors"

// PropertySpec describes one key and one value per record. Structure is
// recognized on original octets. Names use an ASCII-folded dictionary.
// Trim applies at edges only. Tail trims repeated record suffix bytes.
type PropertySpec struct {
	End, Tail, Assign byte
	Trim, NameBytes   string
	Keys              []PropertyKey
	Marks             []PropertyMark
	HashPrefix        string
}

type PropertyKey struct {
	Name  string
	Role  Role
	Class Class
}

type PropertyMark struct {
	Roles []Role
	Bytes string
	Mask  uint16
}

type PropertyIdentity struct {
	ID        uint16
	Role      Role
	ValueMask uint16
	Class     Class
}

type propertyEntry struct {
	PropertyIdentity
	name string
}

const (
	propKeyDelim uint16 = 1 << 8
	propKeyBad   uint16 = 1 << 9
	propKeyTrim  uint16 = 1 << 10
)

type propertyMarkSet struct {
	observed [4]uint64
	mask     uint16
}

type PropertyPlan struct {
	marks     []propertyMarkSet
	basic     *PropertyProgram
	fields    []propertyEntry
	keys      *ExactWords
	tokens    *FoldedTokenPlan
	keyFlat   []uint32
	keySym    [256]uint16
	value     [256]uint16
	trim      [256]bool
	end, tail byte
}

func CompilePropertyPlan(s PropertySpec) (*PropertyPlan, error) {
	if len(s.Keys) == 0 || len(s.Keys) > 256 || s.End == s.Tail || s.End == s.Assign || s.Tail == s.Assign {
		return nil, errors.New("ragel: invalid property grammar")
	}
	var fold [256]byte
	for i := range len(s.NameBytes) {
		c := s.NameBytes[i]
		fold[c] = asciiLowerLUT[c]
	}
	p := &PropertyPlan{end: s.End, tail: s.Tail, fields: make([]propertyEntry, len(s.Keys)+1)}
	for i := range len(s.Trim) {
		p.trim[s.Trim[i]] = true
	}
	if fold[s.End] != 0 || fold[s.Assign] != 0 || p.trim[s.Assign] {
		return nil, errors.New("ragel: ambiguous property alphabet")
	}
	p.tokens = CompileFoldedTokenPlan(s.Assign, fold, s.HashPrefix)
	names := make([]string, len(s.Keys))
	seen := make(map[string]bool, len(names))
	for i, k := range s.Keys {
		name := asciiLowerString(k.Name)
		if name == "" || len(name) > 255 || seen[name] {
			return nil, errors.New("ragel: empty, repeated or oversized key")
		}
		for j := range len(name) {
			if fold[name[j]] == 0 {
				return nil, errors.New("ragel: invalid key symbol")
			}
		}
		names[i] = name
		seen[name] = true
		p.fields[i+1] = propertyEntry{PropertyIdentity{ID: uint16(i + 1), Role: k.Role, Class: k.Class}, name}
	}
	var err error
	if p.keys, err = CompileExactWords(names); err != nil {
		return nil, err
	}
	if q := p.keys; q.width <= 255 && len(q.next) <= 65535 {
		p.keyFlat = make([]uint32, len(q.next))
		for i, nxt := range q.next {
			p.keyFlat[i] = uint32(int(nxt)*q.width) | uint32(nxt)<<16
		}
		for c := 0; c < 256; c++ {
			sym := uint16(q.class[asciiLowerLUT[c]])
			if byte(c) == s.Assign {
				sym |= propKeyDelim
			}
			if p.tokens.fold[c] == 0 {
				sym |= propKeyBad
			}
			if p.trim[c] {
				sym |= propKeyTrim
			}
			p.keySym[c] = sym
		}
	}
	var occupied uint16
	for _, m := range s.Marks {
		if m.Mask == 0 || occupied&m.Mask != 0 || m.Bytes == "" || len(m.Roles) == 0 {
			return nil, errors.New("ragel: invalid property marks")
		}
		occupied |= m.Mask
		observed := propertyMarkSet{mask: m.Mask}
		for i := range len(m.Bytes) {
			b := m.Bytes[i]
			if b == s.End || p.trim[b] {
				return nil, errors.New("ragel: marker overlaps framing")
			}
			p.value[b] |= m.Mask
			observed.observed[b>>6] |= 1 << (b & 63)
		}
		p.marks = append(p.marks, observed)
		for _, r := range m.Roles {
			found := false
			for j := 1; j < len(p.fields); j++ {
				if p.fields[j].Role == r {
					p.fields[j].ValueMask |= m.Mask
					found = true
				}
			}
			if !found {
				return nil, errors.New("ragel: mark references unknown role")
			}
		}
	}
	p.basic, _ = p.Bind(nil)
	return p, nil
}

func (p *PropertyPlan) Name(id uint16) string {
	if int(id) >= len(p.fields) {
		return ""
	}
	return p.fields[id].name
}

func (p *PropertyPlan) Identify(name []byte) PropertyIdentity {
	node := uint16(1)
	q := p.keys
	for _, b := range name {
		node = q.next[int(node)*q.width+int(q.class[asciiLowerLUT[b]])]
		if node == 0 {
			return PropertyIdentity{}
		}
	}
	return p.fields[q.out[node]].PropertyIdentity
}

func (p *PropertyPlan) Prefix(b []byte) (uint16, int) {
	node := uint16(1)
	q := p.keys
	for i, c := range b {
		if c == p.tokens.delim {
			if id := q.out[node]; id != 0 {
				return id, i + 1
			}
			break
		}
		node = q.next[int(node)*q.width+int(q.class[asciiLowerLUT[c]])]
		if node == 0 {
			break
		}
	}
	return 0, 0
}

// PropertyValues resolves field IDs at compile time. No string lookup
// takes place while the cursor consumes the value.
type PropertyValues struct {
	parent *PropertyPlan
	byID   []*ExactWords
}

func (p *PropertyPlan) CompileValues(keys map[string]*ExactWords) (*PropertyValues, error) {
	if p == nil || p.keys == nil {
		return nil, errGrammarLifecycle
	}
	v := &PropertyValues{parent: p, byID: make([]*ExactWords, len(p.fields))}
	for name, words := range keys {
		id := p.Identify([]byte(name)).ID
		if id == 0 || words == nil || len(words.out) < 2 || v.byID[id] != nil {
			return nil, errors.New("ragel: invalid property dictionary")
		}
		v.byID[id] = words
	}
	return v, nil
}

// PropertyAction declares the one typed reducer for a committed key.
// Presence marks and optional extra columns advance in the same loop.
// A list action can yield the cursor directly to a bound ListProgram.
type PropertyAction struct {
	Role          Role
	Decimal, List bool
	Words         *LiteralMask
	Format        *MediaPlan
	Parameters    *ParameterPlan
	Spacing       byte
}
type propertyOp struct {
	PropertyAction
	exact *ExactWords
}

type PropertyProgram struct {
	plan    *PropertyPlan
	actions []propertyOp
}

func (p *PropertyPlan) Bind(values *PropertyValues, binds ...PropertyAction) (*PropertyProgram, error) {
	if p == nil || p.keys == nil || values != nil && values.parent != p {
		return nil, errGrammarLifecycle
	}
	out := &PropertyProgram{plan: p, actions: make([]propertyOp, len(p.fields))}
	if values != nil {
		for i, v := range values.byID {
			out.actions[i].exact = v
		}
	}
	for _, a := range binds {
		n := 0
		for _, on := range []bool{a.Decimal, a.List, a.Words != nil, a.Format != nil, a.Parameters != nil} {
			if on {
				n++
			}
		}
		if n != 1 || a.Role == 0 || a.Words != nil && len(a.Words.trans) == 0 {
			return nil, errors.New("ragel: invalid property action")
		}
		found := false
		for i, f := range p.fields {
			if f.Role != a.Role {
				continue
			}
			o := &out.actions[i]
			if o.Role != 0 || a.List && (o.exact != nil || f.ValueMask != 0) {
				return nil, errors.New("ragel: conflicting property actions")
			}
			o.PropertyAction = a
			found = true
		}
		if !found {
			return nil, errors.New("ragel: no key for property action")
		}
	}
	return out, nil
}

// BareTerminator reports a short ending before the first empty record.
// This operates only on a separately declared continuation.
func (p *PropertyPlan) BareTerminator(rest []byte) bool {
	n, tail := 0, 0
	for _, c := range rest {
		if c == p.end {
			if tail == n && n <= 1 {
				return false
			}
			if tail == 0 {
				return true
			}
			n, tail = 0, 0
		} else {
			n++
			if c == p.tail {
				tail++
			} else {
				tail = 0
			}
		}
	}
	return false
}

// matchMarks reduces the already measured byte set of this occurrence.
// ValueMask selects applicable tests. It is not a match result.
func (p *PropertyPlan) matchMarks(id PropertyIdentity, mask [4]uint64) (hits uint16) {
	for _, m := range p.marks {
		if id.ValueMask&m.mask != 0 && (mask[0]&m.observed[0]|mask[1]&m.observed[1]|mask[2]&m.observed[2]|mask[3]&m.observed[3]) != 0 {
			hits |= id.ValueMask & m.mask
		}
	}
	return
}
