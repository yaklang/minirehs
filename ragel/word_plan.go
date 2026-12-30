package ragel

import "errors"

// WordSpec defines an alphabet and up to eight independent sets of
// trigrams. Code zero separates words. Codes must be below Stride (2..64).
// For codes x,y,z a set contains the trigram iff bit z is set in row
// x*Stride+y. Tags are arbitrary byte classes ORed over each word.
//
// Adjacent byte pairs are observed even at a word boundary. Count selects
// individual bytes to count across the whole input including delimiters.
type WordSpec struct {
	Stride     int
	Code, Tags [256]uint8
	Trigrams   [][]uint64
	Pairs      []BytePair
	Count      [4]uint64
	// FollowedBy selects delimiters that subscribe to the first trigram of the
	// immediately preceding run. Delimiters have word code zero.
	FollowedBy [4]uint64
}

// BytePair contributes Bits to the cursor for each adjacent First, Second.
type BytePair struct {
	First, Second, Bits byte
}

// One byte selects all of the word, class, count and adjacency facts.
// The high half holds a one-based row (0..256), including delimiters.
type wordEntry uint32

func (e wordEntry) id() byte    { return byte(e) & 63 }
func (e wordEntry) count() int  { return int(e >> 6 & 1) }
func (e wordEntry) tags() byte  { return byte(e >> 8) }
func (e wordEntry) row() uint16 { return uint16(e >> 16) }

type wordFastOp struct {
	s2   uint32
	s1   uint16
	code uint8
	tags uint8
}

// WordPlan is an immutable compiled word projection. The table fuses
// overlapping trigram declarations into one lookup per input symbol.
type WordPlan struct {
	fast       [256]wordFastOp
	alphabet   [256]wordEntry
	stride     int
	out        []byte
	second     [][256]byte
	followedBy [4]uint64
}

// CompileWordPlan snapshots the caller's definitions. A dense alphabet
// keeps the table small (at most 64^3 bytes for all eight projections).
func CompileWordPlan(spec WordSpec) (*WordPlan, error) {
	n := spec.Stride
	if n < 2 || n > 64 || len(spec.Trigrams) > 8 || len(spec.Pairs) > 4096 {
		return nil, errors.New("ragel: invalid word projection size")
	}
	p := &WordPlan{stride: n, followedBy: spec.FollowedBy}
	for i, c := range spec.Code {
		if c != 0 && spec.FollowedBy[i>>6]&(1<<(i&63)) != 0 {
			return nil, errors.New("ragel: mixed word and delimiter")
		}
		if int(c) >= n {
			return nil, errors.New("ragel: word code outside alphabet")
		}
		count := spec.Count[i>>6] >> (i & 63) & 1
		p.alphabet[i] = wordEntry(c) | wordEntry(count)<<6 | wordEntry(spec.Tags[i])<<8
	}
	if len(spec.Trigrams) == 0 {
		// A zero stride always addresses the same empty row.
		p.stride = 0
		p.out = make([]byte, n)
	} else {
		p.out = make([]byte, n*n*n)
	}
	for k, rows := range spec.Trigrams {
		if len(rows) != n*n {
			return nil, errors.New("ragel: word trigram table has wrong dimensions")
		}
		for i, row := range rows {
			if row>>n != 0 || row&1 != 0 || row != 0 && (i < n || i%n == 0) {
				return nil, errors.New("ragel: word trigram contains delimiter or unknown code")
			}
			for z := 1; z < n; z++ {
				if row>>(z&63)&1 != 0 {
					p.out[i*n+z] |= 1 << k
				}
			}
		}
	}
	// A zero row means this byte cannot start a declared pair.
	// Preserve all 256 possible starts, including delimiters.
	for _, pair := range spec.Pairs {
		e := &p.alphabet[pair.First]
		row := e.row()
		if row == 0 {
			p.second = append(p.second, [256]byte{})
			row = uint16(len(p.second))
			*e |= wordEntry(row) << 16
		}
		p.second[row-1][pair.Second] |= pair.Bits
	}
	s := p.stride
	s2 := uint32(s * s)
	for i := 0; i < 256; i++ {
		e := p.alphabet[i]
		c := e.id()
		p.fast[i] = wordFastOp{
			s2:   uint32(c) * s2,
			s1:   uint16(int(c) * s),
			code: c,
			tags: e.tags(),
		}
	}
	return p, nil
}

// MatchWord recognizes one nonempty word. The tags and hits are only
// meaningful when ok is true. An early separator rejects the whole word.
func (p *WordPlan) MatchWord(data []byte) (tags, hits byte, ok bool) {
	if p == nil || len(data) == 0 {
		return 0, 0, false
	}
	prev, base := 0, 0
	for _, b := range data {
		fw := p.fast[b]
		if fw.code == 0 {
			return 0, 0, false
		}
		tags |= fw.tags
		hits |= p.out[base+int(fw.code)]
		base = prev + int(fw.s1)
		prev = int(fw.s2)
	}
	return tags, hits, true
}

// WordSpan identifies a maximal word, with byte offsets relative to the
// current input only. A delimiter resets the trigram state.
type WordSpan struct {
	Start, End int
	Tags, Hits byte
}

// WordCursor is a single-pass, allocation-free iterator. Mask, Pairs and
// Count are final once Next returns false. The cursor borrows its data.
type WordCursor struct {
	plan  *WordPlan
	data  []byte
	pos   int
	prev  uint16
	Mask  [4]uint64
	Count int
	Pairs byte
}

// Words begins a new input. No bytes or adjacency state cross this boundary.
func (p *WordPlan) Words(data []byte) WordCursor {
	return WordCursor{plan: p, data: data}
}

// Next returns the next nonempty span in input order.
func (s *WordCursor) Next() (WordSpan, bool) {
	p := s.plan
	if p == nil || s.pos >= len(s.data) {
		return WordSpan{}, false
	}
	start, prev, base := s.pos, 0, 0
	var tags, hits byte
	count := s.Count
	for i := s.pos; i < len(s.data); i++ {
		b := s.data[i]
		e := p.alphabet[b]
		s.Mask[b>>6] |= uint64(1) << (b & 63)
		count += e.count()
		if s.prev != 0 {
			s.Pairs |= p.second[s.prev-1][b]
		}
		s.prev = e.row()
		fw := p.fast[b]
		if fw.code == 0 {
			if start < i {
				s.pos, s.Count = i+1, count
				return WordSpan{start, i, tags, hits}, true
			}
			start = i + 1
			continue
		}
		tags |= fw.tags
		hits |= p.out[base+int(fw.code)]
		base = prev + int(fw.s1)
		prev = int(fw.s2)
	}
	s.pos, s.Count = len(s.data), count
	if start == s.pos {
		return WordSpan{}, false
	}
	return WordSpan{start, s.pos, tags, hits}, true
}

// wordRun is the streaming form of WordCursor's maximal word. Its offsets
// are relative to one output view, even if a triplet straddles input cuts.
type wordRun struct {
	span       WordSpan
	prev, base int
}

func (s *wordRun) step(w *WordPlan, c byte, pos int, visit func(WordSpan)) {
	if !s.extendFast(w, w.fast[c]) {
		s.delimit(pos, visit)
	}
}

func (s *wordRun) extendFast(w *WordPlan, fw wordFastOp) bool {
	if fw.code == 0 {
		return false
	}
	s.span.Tags |= fw.tags
	s.span.Hits |= w.out[s.base+int(fw.code)]
	s.base = s.prev + int(fw.s1)
	s.prev = int(fw.s2)
	return true
}

// Keep callback dispatch off the path for bytes within a word.
func (s *wordRun) extend(w *WordPlan, e wordEntry) bool {
	code := int(e.id())
	if code == 0 {
		return false
	}
	s.span.Tags |= e.tags()
	s.span.Hits |= w.out[s.base+code]
	st := w.stride
	s.base = s.prev + code*st
	s.prev = code * st * st
	return true
}

func (s *wordRun) delimit(pos int, visit func(WordSpan)) {
	s.commit(pos, visit)
	*s = wordRun{span: WordSpan{Start: pos + 1}}
}

func (s *wordRun) commit(pos int, visit func(WordSpan)) {
	if visit != nil && s.span.Start < pos {
		s.span.End = pos
		visit(s.span)
	}
}
