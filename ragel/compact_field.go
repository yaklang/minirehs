package ragel

import (
	"errors"
	"math/bits"
)

// ContextTerm reports Class when a folded literal satisfies its boundary
// conditions. Back is a set of distances measured from the exclusive end
// of the match. At least one indicated position must begin the field or
// follow a Left byte. With AfterSplit it must also be past the first Split.
// A zero Back imposes no left condition. Right, if set, requires the next
// byte to be in that set or the field to end.
type ContextTerm struct {
	Class uint64
	// Marks are emitted at the last byte after the right condition succeeds.
	Marks       uint32
	Text        string
	Back        uint64
	Left, Right string
	AfterSplit  bool
}

// CompactFieldSpec trims both edges and limits each interior run of Trim
// to Keep bytes. Count and Reject concern the original interior runs,
// even the parts beyond Keep. Bytes of the resulting field are folded
// to ASCII lowercase before matching. Tags are ORed over the result.
type CompactFieldSpec struct {
	Trim, Count, Reject string
	Keep, MaxCount      int
	Tags                [256]uint16
	Marks               [256]uint32
	Split               byte
	Terms               []ContextTerm
}

type contextCondition struct {
	class, back uint64
	left, right [4]uint64
	afterSplit  bool
	marks       uint32
}

type compactByte struct {
	folded              byte
	trim, count, reject bool
	tags                uint16
	marks               uint32
}

// CompactFieldPlan owns an immutable program. Literal variants with the
// same conditions share an output bit, including overlapping suffixes.
type CompactFieldPlan struct {
	table          [256]compactByte
	keep, maxCount int
	split          byte
	terms          *LiteralMask
	cond           []contextCondition
	accept         [256]uint64
}

func CompileCompactField(s CompactFieldSpec) (*CompactFieldPlan, error) {
	bad := errors.New("ragel: invalid compact field declaration")
	if s.Keep < 1 || s.Keep > 64 || s.MaxCount < 0 || len(s.Terms) > 4096 {
		return nil, bad
	}
	p := &CompactFieldPlan{keep: s.Keep, maxCount: s.MaxCount, split: asciiLowerLUT[s.Split]}
	for i := range p.table {
		b := asciiLowerLUT[i]
		p.table[i] = compactByte{folded: b, tags: s.Tags[b], marks: s.Marks[b]}
	}
	for i := 0; i < len(s.Trim); i++ {
		p.table[s.Trim[i]].trim = true
	}
	for i := 0; i < len(s.Count); i++ {
		p.table[s.Count[i]].count = true
	}
	for i := 0; i < len(s.Reject); i++ {
		p.table[s.Reject[i]].reject = true
	}
	for _, e := range p.table {
		if !e.trim && (e.count || e.reject) {
			return nil, bad
		}
	}
	var literals []LiteralBit
	ids := map[contextCondition]int{}
	for _, t := range s.Terms {
		if t.Class == 0 && t.Marks == 0 || t.Back == 0 && (t.Left != "" || t.AfterSplit) {
			return nil, bad
		}
		c := contextCondition{t.Class, t.Back, BuildByteSetMask(t.Left), BuildByteSetMask(t.Right), t.AfterSplit, t.Marks}
		id, ok := ids[c]
		if !ok {
			id = len(ids)
			if id >= 64 {
				return nil, bad
			}
			ids[c] = id
			p.cond = append(p.cond, c)
			for i := 0; i < len(t.Right); i++ {
				p.accept[t.Right[i]] |= 1 << id
			}
		}
		literals = append(literals, LiteralBit{Bit: id, Text: t.Text})
	}
	if len(literals) != 0 {
		m, err := CompileLiteralMask(literals)
		if err != nil {
			return nil, err
		}
		p.terms = m
	}
	return p, nil
}

type CompactFieldFacts struct {
	GrammarSpan
	Classes, BeforeSplit uint64
	Tags                 uint16
	Count                int
	// Split is the first split byte in the compact field, or -1.
	Split  int
	Status GrammarStatus
}

// CompactFieldReader retains only its caller's output storage. It buffers
// at most Keep bytes while a trailing run could still become interior.
type CompactFieldReader struct {
	idx              *FieldPositions
	p                *CompactFieldPlan
	text             []byte
	f                CompactFieldFacts
	offset, count, n int
	run              [64]byte
	invalid          bool
	row              int
	pending          uint64
	closed           bool
}

// Start overwrites dst[:len(dst)] up to the field's reported End. The
// destination must be disjoint from future chunks.
func (p *CompactFieldPlan) Start(dst []byte) CompactFieldReader {
	return CompactFieldReader{p: p, text: dst, f: CompactFieldFacts{Split: -1}}
}

// StartIndexed binds one caller-owned position index. Its size is a
// separate bound on the compact output, independent of source length.
func (p *CompactFieldPlan) StartIndexed(dst []byte, index *FieldPositions) CompactFieldReader {
	if index == nil {
		return p.Start(dst)
	}
	clear(index.active[:])
	r := p.Start(dst[:min(len(dst), MaxFieldPositions)])
	r.idx = index
	return r
}

func (p *CompactFieldPlan) Read(src, dst []byte) CompactFieldFacts {
	r := p.Start(dst)
	r.Feed(src, true)
	return r.f
}

func (r *CompactFieldReader) Facts() CompactFieldFacts {
	f := r.f
	if !r.closed {
		f.Status |= Partial
		if r.n != 0 || r.pending != 0 {
			f.Status |= Pending
		}
	}
	return f
}

func (r *CompactFieldReader) acceptRight(mask uint64) {
	for id := r.pending & mask; id != 0; id &= id - 1 {
		r.emit(&r.p.cond[bits.TrailingZeros64(id)])
	}
	r.pending = 0
}

func (r *CompactFieldReader) emit(c *contextCondition) {
	r.f.Classes |= c.class
	if c.marks != 0 && r.idx != nil {
		r.idx.add(r.f.End-1, c.marks)
	}
}
func (r *CompactFieldReader) match(ids uint64) {
	for ; ids != 0; ids &= ids - 1 {
		i := bits.TrailingZeros64(ids)
		c := &r.p.cond[i]
		if c.back != 0 {
			ok := false
			for k := c.back; k != 0; k &= k - 1 {
				at := r.f.End - bits.TrailingZeros64(k)
				if at < 0 {
					break
				}
				if c.afterSplit && (r.f.Split < 0 || at <= r.f.Split) {
					break
				}
				if at == 0 {
					ok = true
					break
				}
				b := r.text[at-1]
				if c.left[b>>6]&(1<<(b&63)) != 0 {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		if c.right != [4]uint64{} {
			r.pending |= 1 << i
		} else {
			r.emit(c)
		}
	}
}

// Feed accepts any partitioning. Overflow and invalid interior whitespace
// stop only this field projection. The committed prefix remains available.
func (r *CompactFieldReader) Feed(src []byte, last bool) GrammarStatus {
	if r.p == nil || r.closed {
		return Invalid
	}
	if r.f.Status == 0 {
		r.feed(src)
	}
	r.offset += len(src)
	if last {
		if r.f.Status == 0 && r.pending != 0 {
			r.acceptRight(^uint64(0))
		}
		r.closed = true
		return r.f.Status
	}
	return r.Facts().Status
}

// A run is held until its right edge is known. The hot loop keeps the
// dictionary row local. Only boundary events publish a cursor to match().
func (r *CompactFieldReader) feed(src []byte) {
	p, out, idx := r.p, r.text, r.idx
	m := p.terms
	row, n, tags := r.row, r.f.End, r.f.Tags
	for i, c := range src {
		e := &p.table[c]
		if e.trim {
			if n == 0 {
				continue
			}
			if e.count {
				r.count++
			}
			if e.reject {
				r.invalid = true
			}
			if r.n < p.keep {
				r.run[r.n] = c
				r.n++
			}
			continue
		}
		if r.n != 0 {
			if r.invalid || r.count > p.maxCount-r.f.Count {
				r.f.Status |= Invalid
				break
			}
			r.f.Count += r.count
			r.f.End, r.f.Tags, r.row = n, tags, row
			r.flushRun()
			n, tags, row = r.f.End, r.f.Tags, r.row
			r.n, r.count = 0, 0
		}
		if n >= len(out) {
			r.f.Status |= Overflow
			break
		}
		if n == 0 {
			r.f.RawStart = r.offset + i
		}
		r.f.RawEnd = r.offset + i + 1
		b := e.folded
		out[n] = b
		tags |= e.tags
		if e.marks != 0 && idx != nil {
			idx.add(n, e.marks)
		}
		if r.pending != 0 {
			r.f.End = n
			r.acceptRight(p.accept[b])
		}
		if b == p.split && r.f.Split < 0 {
			r.f.Split = n
			r.f.BeforeSplit = r.f.Classes
		}
		n++
		if m != nil {
			next, ids, _ := m.step(row, b)
			row = int(next)
			if ids != 0 {
				r.f.End = n
				r.match(ids)
			}
		}
	}
	r.f.End, r.f.Tags, r.row = n, tags, row
}

func (r *CompactFieldReader) flushRun() {
	for _, c := range r.run[:r.n] {
		if r.f.End >= len(r.text) {
			break
		}
		e := &r.p.table[c]
		r.f.RawEnd++

		b := e.folded
		if r.pending != 0 {
			r.acceptRight(r.p.accept[b])
		}
		if b == r.p.split && r.f.Split < 0 {
			r.f.Split = r.f.End
			r.f.BeforeSplit = r.f.Classes
		}
		if e.marks != 0 && r.idx != nil {
			r.idx.add(r.f.End, e.marks)
		}
		r.text[r.f.End] = b
		r.f.End++
		r.f.Tags |= e.tags
		if m := r.p.terms; m != nil {
			row, ids, _ := m.step(r.row, b)
			r.row = int(row)
			if ids != 0 {
				r.match(ids)
			}
		}
	}
}

// TrackEnvelope is available to EOF observers of a finished raw or decoded
// track. Never borrow the primary track's statistics for a nested buffer,
// a prefix, a Base64 selection, or a missing projection.
func (c *ActionCtx) TrackEnvelope() (TrackTrimStats, *[4]uint64, bool) {
	st, n := c.Stats(), len(c.TrackBytes())
	var t TrackTrimStats
	var present *[4]uint64
	switch c.Track() {
	case TrackRaw:
		if st.BytesTotal == n {
			t, present = st.RawTrim, &st.RawByteMask
		}
	case TrackDecoded:
		if st.HasDecoded && st.NormLen == n {
			t, present = st.NormTrim, &st.NormByteMask
		}
	}
	valid := present != nil && t.TrimLen > 0 && t.FirstNonWS == t.LeadWS && t.LeadWS >= 0 && t.LastNonWS == n-1-t.TrailWS && t.TrailWS >= 0 && t.LastNonWS+1-t.FirstNonWS == t.TrimLen
	return t, present, valid
}

// EvalTrackRange feeds [from, to) of ctx's active track into the compact field
// plan without exposing the underlying track slice to callers.
func (p *CompactFieldPlan) EvalTrackRange(ctx *ActionCtx, from, to int, dst []byte, index *FieldPositions) CompactFieldFacts {
	if p == nil || ctx == nil {
		return CompactFieldFacts{Status: Invalid}
	}
	tb := ctx.trackBuf
	if from < 0 {
		from = 0
	}
	if from > len(tb) {
		from = len(tb)
	}
	if to < from {
		to = from
	}
	if to > len(tb) {
		to = len(tb)
	}
	r := p.StartIndexed(dst, index)
	r.Feed(tb[from:to], true)
	return r.Facts()
}

// TrimEdgeBytes returns the first two and last two bytes of ctx's active track
// after ASCII whitespace trimming, along with the trimmed length.
func (c *ActionCtx) TrimEdgeBytes() (first, second, prevLast, last byte, trimLen int, ok bool) {
	if c == nil {
		return 0, 0, 0, 0, 0, false
	}
	b := c.trackBuf
	lo, hi := 0, len(b)
	for lo < hi && trimWSLUT[b[lo]] {
		lo++
	}
	for hi > lo && trimWSLUT[b[hi-1]] {
		hi--
	}
	trimLen = hi - lo
	if trimLen == 0 {
		return 0, 0, 0, 0, 0, false
	}
	first = b[lo]
	last = b[hi-1]
	if trimLen >= 2 {
		second = b[lo+1]
		prevLast = b[hi-2]
	}
	return first, second, prevLast, last, trimLen, true
}
