package ragel

import (
	"errors"
	"math/bits"
	"strings"
	"unicode/utf8"
)

// JSONMapping describes two optional comparison forms of one decoded
// Unicode code point. Neither may serve as the canonical spelling.
// Tags are accumulated over the full spelling. Alternate zero disables
// exact matching for that unit. ASCII must be identity in both lanes.
type JSONMapping struct {
	Byte, Tags, Alternate byte
}

// JSONSpellingSpec declares a bounded byte projection and exact aliases.
// Map is sampled at compile time over the BMP. Non-BMP input makes this
// projection unavailable without invalidating the JSON string. The
// positions for Exact share the NamePlan's 64-bit budget.
type JSONSpellingSpec struct {
	Map   func(uint16) JSONMapping
	Exact []string
	// ChangedOnly suppresses the comparison form of ASCII-only input.
	ChangedOnly bool
}

// JSONSpelling is caller-owned. Only Available results can be used.
// Exact names an alternate spelling containing a transformed unit.
// Bytes borrows this result until it is used for another field.
type JSONSpelling struct {
	data                [64]byte
	n                   uint8
	Tags                byte
	Available, Overflow bool
	skip                bool
	Exact               string
}

func (v *JSONSpelling) Bytes() []byte {
	if v == nil || !v.Available {
		return nil
	}
	return v.data[:v.n]
}

type jsonMap struct {
	pages       [256]*[256]JSONMapping
	ends        [64]string
	first, last uint64
	changedOnly bool
}

func (p *JSONStringPlan) compileSpelling(s JSONSpellingSpec) error {
	if s.Map == nil {
		return errors.New("ragel: JSON spelling requires a mapping")
	}
	m := &jsonMap{changedOnly: s.ChangedOnly}
	n := new(NamePlan)
	if p.names != nil {
		*n = *p.names
	}
	k := bits.Len64(n.exact | n.hit)
	for _, word := range s.Exact {
		if strings.IndexByte(word, 0) >= 0 || len(word) == 0 || len(word) > 64-k {
			return errors.New("ragel: invalid or oversized JSON spelling dictionary")
		}
		m.first |= 1 << k
		for j := 0; j < len(word); j++ {
			if word[j] >= 128 {
				return errors.New("ragel: non-ASCII JSON alias")
			}
			n.key[word[j]].positions |= 1 << k
			k++
		}
		m.ends[k-1] = word
		m.last |= 1 << (k - 1)
	}
	// The extra starts are anchored and excluded from the canonical
	// final-state masks. One transition serves both lanes up to the first
	// non-ASCII or escaped unit. No prefix needs to be classified again.
	n.anchored |= m.first
	for i := 0; i <= 65535; i++ {
		v := s.Map(uint16(i))
		if i < 128 {
			if v.Byte != byte(i) || v.Alternate != byte(i) {
				return errors.New("ragel: JSON spelling changes ASCII")
			}
			p.raw[i] |= uint32(v.Tags) << 16
			continue
		}
		if v == (JSONMapping{}) {
			continue
		}
		page := m.pages[i>>8]
		if page == nil {
			page = new([256]JSONMapping)
			m.pages[i>>8] = page
		}
		page[byte(i)] = v
	}
	p.names, p.mapping = n, m
	return nil
}

// ResetSpelling additionally projects decoded units as they arrive.
// Neither buffer may overlap the input or another in-flight reader.
func (r *JSONStringReader) ResetSpelling(p *JSONStringPlan, start int, dst []byte, v *JSONSpelling) error {
	if p == nil || p.mapping == nil || v == nil {
		return errGrammarLifecycle
	}
	if err := r.Reset(p, start, dst); err != nil {
		return err
	}
	v.start()
	r.spelling = v
	return nil
}

func (v *JSONSpelling) start() {
	v.n, v.Tags, v.Available, v.Overflow, v.Exact = 0, 0, false, false, ""
	v.skip = false
}

func (s *jsonStringState) symbol(c rune) {
	v := s.spelling
	if v == nil || v.skip {
		return
	}
	if c < 0 || c > 65535 {
		v.skip = true
		return
	}
	if int(v.n) == len(v.data) {
		v.skip = true
		v.Overflow = true
		return
	}
	p := s.plan
	var u JSONMapping
	if c < 128 {
		u = JSONMapping{byte(c), byte(p.raw[c] >> 16), byte(c)}
	} else {
		if page := p.mapping.pages[c>>8]; page != nil {
			u = page[byte(c)]
		}
		s.changed = true
	}
	v.Tags |= u.Tags
	v.data[v.n] = u.Byte
	starts := uint64(0)
	if v.n == 0 {
		starts = p.mapping.first
	}
	s.alias = (s.alias<<1&^p.mapping.first | starts) & p.names.key[u.Alternate].positions
	v.n++
}

func (s *jsonStringState) finishSpelling(v *JSONSpelling) {
	if v == nil {
		return
	}
	if s.facts.Unpaired || !s.facts.Closed || s.facts.Status&Invalid != 0 {
		v.skip = true
	}
	v.Available = !v.skip && (s.changed || !s.plan.mapping.changedOnly)
	if v.Available && s.changed {
		m := s.plan.mapping
		if hit := s.alias & m.last; hit != 0 {
			v.Exact = m.ends[bits.TrailingZeros64(hit)]
		}
	}
}

// ProjectDecoded supplies the same mapping to an external decoder whose
// output is already literal UTF-8. Backslashes are data in this API.
// For a JSON token use ReadInto instead to fuse both operations.
func (p *JSONStringPlan) ProjectDecoded(b []byte, v *JSONSpelling) {
	if v == nil {
		return
	}
	v.start()
	if p.mapping == nil {
		v.skip = true
		return
	}
	var s jsonStringState
	s.plan, s.spelling, s.facts.Closed = p, v, true
	for len(b) > 0 && !v.skip {
		c, w := utf8.DecodeRune(b)
		if c == utf8.RuneError && w == 1 {
			v.skip = true
			return
		}
		s.symbol(c)
		b = b[w:]
	}
	s.finishSpelling(s.spelling)
}
