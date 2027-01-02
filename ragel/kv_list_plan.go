package ragel

import "errors"

// KVListPlan compiles a bounded relation across assignments. The spelling
// that owns a delimiter is significant: an escaped '=' is data even when
// the same event supplies a decoded spelling to the nested relation.
type KVListPlan struct {
	limit              int
	keys, excludes     *ExactWords
	roles              []uint64
	class              *ASCIIClassifier
	percent            *PercentPlan
	outer              bool
	entries, relations []KVPairRule
	comma              bool
}

const (
	kvListLimit   = 4096
	kvNestedLimit = 1024
	kvCommaLimit  = 512
	kvEntryLimit  = 32
)

func CompileKVList(s KVListSpec) (*KVListPlan, error) {
	p := &KVListPlan{limit: s.MaxBytes, class: s.ValClassifier, percent: s.Percent, outer: s.IsOuterList}
	if p.limit == 0 {
		p.limit = kvListLimit
	}
	if p.limit < 1 || p.limit > kvListLimit {
		return nil, errors.New("ragel: list byte limit out of range")
	}
	// A tolerant component decoder has no failure requiring a second
	// interpretation of the original spelling.
	if v := s.Percent; v != nil && v.options != (PercentOptions{PlusAsSpace: v.options.PlusAsSpace, AllowMalformed: true, PreserveEscapedNUL: true}) {
		return nil, errors.New("ragel: incompatible list transform")
	}
	if s.KeyVocab != nil {
		p.keys = s.KeyVocab.trie
		p.roles = append([]uint64(nil), s.KeyRoleByID...)
	}
	if len(s.ExcludedPrefixes) > 0 {
		v, err := CompileTextVocabulary(s.ExcludedPrefixes, true, "", nil)
		if err != nil {
			return nil, err
		}
		p.excludes = v.trie
	}
	for _, r := range s.Rules {
		if r.OutBit >= 64 {
			return nil, errors.New("ragel: invalid list output bit")
		}
		if r.ValClassB == 0 && r.MinNumericRatio == 0 && !r.RequireDistinctVals {
			p.entries = append(p.entries, r)
		} else {
			p.relations = append(p.relations, r)
		}
	}
	p.comma = len(p.relations) != 0 && p.keys != nil
	return p, nil
}

func (p *KVListPlan) role(id uint16) uint64 {
	if id == 0 || int(id) >= len(p.roles) {
		return 0
	}
	return p.roles[id]
}

// Decimal and integer predicates share digit events, including their
// leading and trailing whitespace. Fractions truncate after two digits.
type kvNumber struct {
	whole                             int64
	length, frac, places              uint8
	sign, neg, dot, digit, space, bad bool
}

func (s *kvNumber) push(c byte) {
	if s.bad {
		return
	}
	if pairSpace(c) {
		s.space = s.length != 0
		return
	}
	s.length++
	if s.space || s.length > 16 {
		s.bad = true
		return
	}
	switch {
	case c >= '0' && c <= '9':
		s.digit = true
		if !s.dot {
			s.whole = s.whole*10 + int64(c-'0')
		} else if s.places < 2 {
			s.frac = s.frac*10 + (c - '0')
			s.places++
		}
	case c == '.' && !s.dot:
		s.dot = true
	case (c == '+' || c == '-') && s.length == 1:
		s.sign = true
		s.neg = c == '-'
	default:
		s.bad = true
	}
}

type kvValue struct {
	class              uint64
	amount             int64
	integer            int64
	validInt, negative bool
}
type kvValueState struct {
	num kvNumber
	q   uint16
}

func (v *kvValueState) push(p *KVListPlan, b byte, i int) {
	v.num.push(b)
	if i == 0 {
		v.q = p.class.initOff()
	}
	if v.q != 0 && i < 64 {
		v.q = p.class.stepOff(v.q, b)
	}
}
func (v *kvValueState) result(p *KVListPlan, n int) kvValue {
	var out kvValue
	if n > 0 && n <= 64 && v.q != 0 {
		out.class = p.class.outOff(v.q)
	}
	a := &v.num
	if a.bad || !a.digit {
		return out
	}
	if !a.dot && a.length <= 15 {
		out.integer, out.validInt, out.negative = a.whole, true, a.neg
	}
	if !a.sign {
		out.amount = a.whole*100 + int64(a.frac)
		if a.places == 1 {
			out.amount += 9 * int64(a.frac)
		}
	}
	return out
}

func (p *KVListPlan) relationsFor(role uint64, a, b kvValue, distinct, bracket bool) (hits, withSep uint64) {
	if role == 0 {
		return
	}
	for _, r := range p.relations {
		if r.KeyRole != 0 && r.KeyRole&role == 0 {
			continue
		}
		var ok bool
		switch {
		case r.MinNumericRatio != 0:
			ratio := int64(r.MinNumericRatio)
			ok = a.amount > 0 && b.amount > 0 && (a.amount/b.amount >= ratio || b.amount/a.amount >= ratio)
		case r.RequireDistinctVals:
			ok = distinct && (r.ValClassA == 0 || (a.class|b.class)&r.ValClassA != 0)
		default:
			ok = a.class&r.ValClassA != 0 && b.class&r.ValClassB != 0 || b.class&r.ValClassA != 0 && a.class&r.ValClassB != 0
		}
		if ok {
			if r.RequireBracketOrSemi && !bracket {
				withSep |= 1 << r.OutBit
			} else {
				hits |= 1 << r.OutBit
			}
		}
	}
	return
}

// A subscript affects the base identity only if its closing bracket is
// the last byte. The trie can stop at the opening bracket immediately.
type kvName struct {
	state             uint16
	open, first, last int
	prev              byte
	nondigit          bool
	alias             [32]byte
}

func (k *kvName) push(p *KVListPlan, c byte, n int) {
	if n == 0 {
		k.state = 1
	}
	if !pairSpace(c) {
		if k.first == 0 {
			k.first = n + 1
		}
		k.last = n + 1
	}
	if n < len(k.alias) {
		b := asciiLowerLUT[c]
		if b == ' ' || b == '.' || b == '[' {
			b = '_'
		}
		k.alias[n] = b
	}
	if k.open == 0 && c == '[' {
		k.open = n + 1
	}
	if k.open != 0 && n > k.open && (k.prev < '0' || k.prev > '9') {
		k.nondigit = true
	}
	k.prev = c
	if k.open != 1 && k.open != 0 {
		return
	}
	if t := p.keys; t != nil && n < 64 && k.state != 0 {
		k.state = t.next[int(k.state)*t.width+int(t.class[c])]
	}
}
func (k *kvName) classify(p *KVListPlan, n int) (base int, sub uint8, role uint64) {
	base = n
	if k.open > 1 && k.prev == ']' {
		base = k.open - 1
		switch {
		case k.open+1 == n:
			sub = 1
		case k.nondigit:
			sub = 3
		default:
			sub = 2
		}
	}
	if base != 0 && base <= 64 && p.keys != nil {
		role = p.role(p.keys.out[k.state])
	}
	return
}
