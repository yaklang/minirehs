package ragel

import (
	"errors"
	"math/bits"
	"sync"
)

// BinaryRecord locates a fixed header and optional little-endian columns.
// A zero column offset disables that column. Span, Padding and Count are
// 16-bit, Size and Offset are 32-bit. Span immediately follows the header.
type BinaryRecord struct {
	Tag                                       [4]byte
	Width, Span, Padding, Size, Count, Offset int
}

// BinaryProbe classifies a single absolute position without exporting its byte.
type BinaryProbe struct {
	At     int
	Bytes  string
	Invert bool
}

// BinaryLayoutSpec combines absolute byte classes, an exact fixed-position
// tag, independent tagged rows and folded terms on a bounded view. Row
// tags share a first byte. Terms in RangeMarker have one common width.
type BinaryLayoutSpec struct {
	Limit, Minimum int
	Samples        [2]BinaryProbe
	At             int
	Exact          string
	Rows           [3]BinaryRecord
	RangeMarker    *LiteralMask
	Labels         [3]*LiteralMask
}
type BinaryLayout struct {
	spec     BinaryLayoutSpec
	prefix   byte
	ids      [3]uint32
	delay    int
	classes  [2][256]bool
	soloOnce sync.Once
	soloAC   acDFA
}
type BinaryRecordFacts struct {
	Count, LastCount  uint16
	First, LastOffset uint32
	Overlap           bool
}
type BinaryLayoutFacts struct {
	Width          int
	Samples        [2]bool
	Exact, InRange bool
	Labels         uint8
	Rows           [3]BinaryRecordFacts
}

const binaryTermBase = declSymbolStart + maxDeclarationMasks

func CompileBinaryLayout(s BinaryLayoutSpec) (*BinaryLayout, error) {
	if s.Minimum < 1 || s.Limit < s.Minimum || s.Limit > 4096 || s.At < 0 || s.At > s.Limit-len(s.Exact) ||
		s.Samples[0].At < 0 || s.Samples[0].At >= s.Samples[1].At || s.Samples[1].At >= s.At || s.Exact == "" {
		return nil, errors.New("ragel: invalid binary layout bounds")
	}
	p := &BinaryLayout{spec: s, prefix: s.Rows[0].Tag[0]}
	for k, probe := range s.Samples {
		for j := range p.classes[k] {
			p.classes[k][j] = probe.Invert
		}
		for j := 0; j < len(probe.Bytes); j++ {
			p.classes[k][probe.Bytes[j]] = !probe.Invert
		}
	}
	for k, r := range s.Rows {
		if r.Width == 0 && r == (BinaryRecord{}) {
			continue
		}
		if r.Tag[0] != p.prefix || r.Width < 4 || r.Width > 64 || r.Width > s.Limit {
			return nil, errors.New("ragel: invalid record tag or width")
		}
		for _, col := range [...]struct{ pos, size int }{{r.Span, 2}, {r.Padding, 2}, {r.Size, 4}, {r.Count, 2}, {r.Offset, 4}} {
			if col.pos != 0 && (col.pos < 4 || col.pos > r.Width-col.size) {
				return nil, errors.New("ragel: column outside record header")
			}
		}
		for j := 0; j < k; j++ {
			if s.Rows[j].Width != 0 && s.Rows[j].Tag == r.Tag {
				return nil, errors.New("ragel: ambiguous record tag")
			}
		}
		for _, b := range r.Tag {
			p.ids[k] = p.ids[k]<<8 | uint32(b)
		}
	}
	if m := s.RangeMarker; m != nil {
		if m.maxLen == 0 || m.maxLen > 8 {
			return nil, errors.New("ragel: unsupported span marker width")
		}
		for _, v := range m.terms {
			if len(v.Text) != m.maxLen {
				return nil, errors.New("ragel: span markers must have equal widths")
			}
		}
		p.delay = m.maxLen
	}
	for _, m := range s.Labels {
		if m != nil && m.maxLen > 255 {
			return nil, errors.New("ragel: label too long")
		}
	}
	return p, nil
}
func (b *Builder) ObserveBinaryLayout(p *BinaryLayout) error {
	if p == nil {
		return errors.New("ragel: nil binary layout")
	}
	var q scopeProgram
	if old := b.viewTerms.scopes; old != nil {
		if old.binary != nil && old.binary != p {
			return errors.New("ragel: conflicting binary layouts")
		}
		q = *old
	}
	q.binary = p
	q.wake[p.prefix] = true
	b.viewTerms.scopes = &q
	return nil
}
func (p *BinaryLayout) augment(a []acItem) []acItem {
	for i, m := range [...]*LiteralMask{p.spec.RangeMarker, p.spec.Labels[0], p.spec.Labels[1], p.spec.Labels[2]} {
		if m != nil {
			for _, t := range m.terms {
				a = scopeTerm(a, binaryTermBase+i, t.Text)
			}
		}
	}
	return a
}
func (p *BinaryLayout) Capture(f RegionFacts, v ViewSpec) (BinaryLayoutFacts, bool) {
	x := f.scope(v)
	if p == nil || x == nil || x.plan.binary != p || x.width < p.spec.Minimum || x.width > p.spec.Limit {
		return BinaryLayoutFacts{}, false
	}
	s := x.binary
	a := s.out
	a.Width = x.width
	a.Exact = x.width >= p.spec.At+len(p.spec.Exact) && !s.different
	a.InRange = s.witness != 0 && s.witness <= x.width
	return a, true
}

// At a marker's exclusive end e, all intervals opened at or before
// e-width are eligible. A two-level bitmap selects the least eligible
// right edge >= e. At EOF the least witness must itself be in the view.
// No name, interval list or unbounded header backlog is retained.
type endSet struct {
	groups uint64
	words  [64]uint64
}

func (s *endSet) add(n int) {
	i := (n - 1) >> 6
	mask := uint64(1) << i
	if s.groups&mask == 0 {
		s.groups |= mask
		s.words[i] = 0
	}
	s.words[i] |= 1 << ((n - 1) & 63)
}
func (s *endSet) next(n int) int {
	i := (n - 1) >> 6
	if s.groups&(1<<i) != 0 {
		if m := s.words[i] & (^uint64(0) << ((n - 1) & 63)); m != 0 {
			return 1 + i*64 + bits.TrailingZeros64(m)
		}
	}
	later := s.groups & (^uint64(0) << (i + 1))
	if later == 0 {
		return 0
	}
	j := bits.TrailingZeros64(later)
	return 1 + j*64 + bits.TrailingZeros64(s.words[j])
}

type binaryStream struct {
	out            BinaryLayoutFacts
	different      bool
	fixed, witness int
	// The tag recognizer is dormant until a possible first byte. Once
	// confirmed it schedules exactly one header reduction per matching tag.
	prefix          uint32
	left, scheduled int
	pending         [3]uint64
	upper           [3]uint64
	recent          [64]byte
	opens           [8][3]uint16
	ends            endSet
}

func (s *binaryStream) reset(first int) {
	s.out = BinaryLayoutFacts{}
	s.different = false
	s.fixed, s.witness = first, 0
	s.prefix, s.left, s.scheduled = 0, 0, 0
	s.pending, s.upper = [3]uint64{}, [3]uint64{}
	s.ends.groups = 0
}
func (s *binaryStream) word(i int) uint16 {
	return uint16(s.recent[i&63]) | uint16(s.recent[(i+1)&63])<<8
}
func (s *binaryStream) long(i int) uint32 {
	return uint32(s.word(i)) | uint32(s.word(i+2))<<16
}
func (s *binaryStream) row(p *BinaryLayout, k, end int) {
	r := &p.spec.Rows[k]
	start := end - r.Width
	f := &s.out.Rows[k]
	if f.Count == 0 {
		f.First = uint32(start)
	}
	f.Count++
	if r.Count != 0 {
		f.LastCount = s.word(start + r.Count)
	}
	if r.Offset != 0 {
		f.LastOffset = s.long(start + r.Offset)
	}
	next := uint64(end)
	if r.Span != 0 {
		n := int(s.word(start + r.Span))
		next += uint64(n)
		if p.delay > 0 && n >= p.delay && end+n <= p.spec.Limit {
			j := (end + p.delay) & 7
			if s.scheduled == 0 {
				clear(s.opens[:])
			}
			s.opens[j][k] = uint16(end + n)
			s.scheduled++
		}
	}
	if r.Padding != 0 {
		next += uint64(s.word(start + r.Padding))
	}
	if r.Size != 0 {
		next += uint64(s.long(start + r.Size))
	}
	f.Overlap = f.Overlap || s.upper[k] > uint64(start)
	s.upper[k] = max(s.upper[k], next)
}
func (s *binaryStream) advance(p *BinaryLayout, b byte, i int) int {
	if i == s.fixed {
		switch i {
		case p.spec.Samples[0].At:
			s.out.Samples[0] = p.classes[0][b]
			s.fixed = p.spec.Samples[1].At
		case p.spec.Samples[1].At:
			s.out.Samples[1] = p.classes[1][b]
			s.fixed = p.spec.At
		default:
			s.different = s.different || b != p.spec.Exact[i-p.spec.At]
			s.fixed++
			if s.different || s.fixed == p.spec.At+len(p.spec.Exact) {
				s.fixed = p.spec.Limit
			}
		}
	}
	if s.left == 0 && b != p.prefix && s.pending == [3]uint64{} && s.scheduled == 0 {
		return s.fixed
	}
	end := i + 1
	if s.scheduled > 0 {
		slot := &s.opens[end&7]
		for j, n := range slot {
			if n != 0 {
				s.ends.add(int(n))
				slot[j] = 0
				s.scheduled--
			}
		}
	}
	if s.left == 0 {
		s.prefix = 0
	}
	s.left <<= 1
	if b == p.prefix {
		s.left |= 1
	}
	s.prefix = s.prefix<<8 | uint32(b)
	s.recent[i&63] = b
	for k := range p.spec.Rows {
		r := &p.spec.Rows[k]
		next := s.pending[k] >> 1
		if s.left&8 != 0 && r.Width != 0 && s.prefix == p.ids[k] {
			next |= 1 << (r.Width - 4)
		}
		if next&1 != 0 {
			s.row(p, k, end)
			next &^= 1
		}
		s.pending[k] = next
	}
	s.left &= 7
	if s.left != 0 || s.pending != [3]uint64{} || s.scheduled > 0 {
		return end
	}
	return s.fixed
}
func (s *binaryStream) match(m *scopeSymbols, end int) {
	for j := range 3 {
		if m.width[binaryTermBase+j+1] != 0 {
			s.out.Labels |= 1 << j
		}
	}
	if m.width[binaryTermBase] != 0 && s.ends.groups != 0 {
		if n := s.ends.next(end); n != 0 && (s.witness == 0 || n < s.witness) {
			s.witness = n
		}
	}
}
