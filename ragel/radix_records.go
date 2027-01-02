package ragel

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"io"
	"math/bits"
	"sync"
)

// RadixRecords attaches bounded, independent records to a language head.
// Widths[k] is the number of encoded symbols in the prefix matched by
// output k. The triggering prefix lives in a fixed lookbehind. Symbols
// after it are consumed as they arrive. No observer receives body bytes.
type RadixRecords struct {
	// Boundary subscribes to classes on either side of a record and
	// an optional anchored continuation after its last symbol.
	Boundary *RecordBoundary
	// AliasFrom, when present, is ignored in the primary spelling
	// but may stand for AliasTo inside a record. The optional lane
	// shares the entire prefix up to the first ambiguous symbol.
	AliasFrom, AliasTo byte
	// StopPair denotes a digit which, when doubled, ends the record
	// before either digit. A single occurrence retains its value.
	StopPair byte
	// Direct activates on the intersection of the first two LanguageSpec
	// Head classes. The direct and decoded spellings share the reducer.
	Direct                           uint32
	MaxDirect                        int
	Views                            uint16
	Widths                           [64]uint8
	Records, MaxEncoded, MaxExpanded int
	Ignore                           [4]uint64
	Decode                           *BinaryLexicon
	Gzip, Zlib                       bool
}
type RecordBoundary struct {
	Interior      *RecordInterior
	Before, After [4]uint64
	Tail          *ASCIIClassifier
}

type radixRecordPlan struct {
	interior *interiorPlan
	RadixRecords
	mask uint64
}

func compileRadixRecords(s RadixRecords, n int) (*radixRecordPlan, error) {
	if s.AliasFrom != 0 {
		if s.Ignore[s.AliasFrom>>6]&(1<<(s.AliasFrom&63)) == 0 || pathSextet(s.AliasTo) >= 64 ||
			s.Ignore[s.AliasTo>>6]&(1<<(s.AliasTo&63)) != 0 || s.AliasTo == s.StopPair {
			return nil, errors.New("ragel: invalid radix alias")
		}
	} else if s.AliasTo != 0 {
		return nil, errors.New("ragel: alias requires an ignored symbol")
	}
	if s.StopPair != 0 && (pathSextet(s.StopPair) >= 64 || s.Ignore[s.StopPair>>6]&(1<<(s.StopPair&63)) != 0) {
		return nil, errors.New("ragel: invalid radix terminator")
	}
	if s.Direct != 0 && (s.MaxDirect < 2 || s.MaxDirect > 16384) {
		return nil, errors.New("ragel: invalid direct record limit")
	}
	if s.Views == 0 || s.Views>>n != 0 || s.Records <= 0 || s.Records > 3 || s.MaxEncoded < 4 || s.MaxEncoded > 5464 || s.MaxExpanded < 0 || s.MaxExpanded > 8192 || s.Decode == nil || (s.Gzip || s.Zlib) && s.MaxExpanded == 0 {
		return nil, errors.New("ragel: invalid radix record limits")
	}
	p := &radixRecordPlan{RadixRecords: s}
	if s.Boundary != nil {
		b := *s.Boundary
		if b.Tail != nil && (len(b.Tail.next) < 2 || b.Tail.output[1] != 0) {
			return nil, errors.New("ragel: invalid record suffix")
		}
		p.Boundary = &b
	}
	for k, w := range s.Widths {
		if w > 32 || int(w) > s.MaxEncoded {
			return nil, errors.New("ragel: invalid record lookbehind")
		}
		if w != 0 {
			p.mask |= 1 << k
		}
	}
	if p.mask == 0 {
		return nil, errors.New("ragel: no record heads")
	}
	if p.Boundary != nil {
		q, err := compileInterior(p.Boundary.Interior, p.Widths, p.mask)
		if err != nil {
			return nil, err
		}
		p.interior = q
		p.Boundary.Interior = nil
	}
	return p, nil
}

// RecordCodec is the transform that produced an expanded record.
// Consumers can retain this provenance without opening the input again.
type RecordCodec uint8

const (
	NoRecordCodec RecordCodec = iota
	RecordGzip
	RecordZlib
)

type RadixRecord struct {
	// Before/After refer to the whole spelling outside [Start,End).
	// Tail holds accepted prefixes of the immediately following text.
	Before, After       bool
	Tail                uint64
	Codec               RecordCodec
	Start, End, Symbols int
	Decoded, Expanded   BinaryFacts
	Status              GrammarStatus
}
type recordWindow struct {
	interior               interiorState
	firstBefore, lastAfter int
	direct                 *radixRecordScan
	prefix                 [32]byte
	scan, alias            *radixRecordScan
}
type radixRecordScan struct {
	tails      [3]uint16
	live       uint8
	entries    [3]RadixRecord
	used       int
	active     bool
	deferred   int
	shared     [3]recordShare
	body       binaryObserver
	rem, carry byte
	magic      [3]byte
	codec      RecordCodec
	packed     []byte
}

type recordShare struct{ symbols, decoded int }

func (q *radixRecordScan) reset() {
	clear(q.packed)
	*q = radixRecordScan{packed: q.packed[:0]}
}
func (s *languageCursor) recordLane(i int) *radixRecordScan {
	q := s.bank[i]
	if q == nil {
		q = new(radixRecordScan)
		s.bank[i] = q
	} else {
		q.reset()
	}
	return q
}
func (s *languageCursor) forkRecords(i int, z *recordWindow) {
	p := s.plan.records
	if p == nil || p.Views&(1<<i) == 0 {
		z.scan = nil
		z.alias = nil
		z.direct = nil
		return
	}
	if src := z.direct; src != nil {
		q := s.recordLane(i + 16)
		buf := q.packed
		*q = *src
		q.packed = append(buf, src.packed...)
		z.direct = q
	}
	if src := z.alias; src != nil {
		q := s.recordLane(i + 32)
		buf := q.packed
		*q = *src
		q.packed = append(buf, src.packed...)
		z.alias = q
	}
	if src := z.scan; src != nil {
		q := s.recordLane(i)
		buf := q.packed
		*q = *src
		q.packed = append(buf, src.packed...)
		z.scan = q
	}
}
func (s *languageCursor) observeRecords(i int, w *recordWindow, b byte, at int, hits uint64) {
	p := s.plan.records
	if spec := p.Boundary; spec != nil {
		bit := uint64(1) << (b & 63)
		if w.firstBefore == 0 && spec.Before[b>>6]&bit != 0 {
			w.firstBefore = at + 1
		}
		if spec.After[b>>6]&bit != 0 {
			w.lastAfter = at + 1
		}
		if q := w.scan; q != nil && q.live != 0 {
			q.putTails(spec.Tail, b)
		}
		if a := w.alias; a != nil && a.live != 0 {
			a.putTails(spec.Tail, b)
		}
	}
	if p.interior != nil {
		hits = w.interior.filter(p.interior, b, hits)
	}
	w.prefix[at&31] = b
	q := w.scan
	if q != nil && q.active {
		if p.AliasFrom != 0 {
			s.aliasStep(i, w, b, at)
		}
		if q.advance(p, b, at) {
			return
		}
		q.finish(p)
	}
	matches := hits & p.mask
	if matches == 0 {
		return
	}
	start := at + 1 - int(p.Widths[bits.TrailingZeros64(matches)])
	if start < 0 || q != nil && start < q.entries[q.used-1].End {
		return
	}
	if q != nil && q.used >= p.Records {
		q.entries[q.used-1].Status |= Truncated
		return
	}
	if q == nil {
		q = s.recordLane(i)
		w.scan = q
	}
	q.body = binaryObserver{}
	q.active = true
	q.rem, q.carry, q.codec = 0, 0, 0
	clear(q.packed)
	q.packed = q.packed[:0]
	q.entries[q.used] = RadixRecord{Start: start, End: start}
	q.used++
	for j := start; j <= at; j++ {
		if !q.advance(p, w.prefix[j&31], j) {
			q.finish(p)
			return
		}
	}
}

// aliasStep advances the alternative only on a real divergence. The
// decoder, term and framing cursors are copied at the fork. No prefix is
// re-fed. A later record cannot inherit the previous record's matches.
func (s *languageCursor) aliasStep(i int, w *recordWindow, b byte, at int) {
	p, q, a := s.plan.records, w.scan, w.alias
	if b == p.AliasFrom {
		if a == nil || a.used != q.used {
			if a == nil {
				a = s.recordLane(i + 32)
				w.alias = a
			}
			k := q.used - 1
			a.used, a.active = q.used, true
			a.entries[k] = q.entries[k]
			a.body, a.rem, a.carry, a.magic, a.codec, a.deferred = q.body, q.rem, q.carry, q.magic, q.codec, q.deferred
			clear(a.packed)
			a.packed = append(a.packed[:0], q.packed...)
			a.shared[k] = recordShare{q.entries[k].Symbols, q.body.facts.Bytes}
		}
		b = p.AliasTo
	}
	if a != nil && a.active && !a.advance(p, b, at) {
		a.finish(p)
	}
}

// A pending separator belongs to the suffix only if the next
// committed digit does not extend this record. Keep a tentative
// transition for it and discard it on a successful extension.
func (q *radixRecordScan) advance(p *radixRecordPlan, b byte, at int) bool {
	more := q.step(p, b, at)
	if p.Boundary == nil || p.Boundary.Tail == nil {
		return more
	}
	j := q.used - 1
	f := &q.entries[j]
	if f.End >= at {
		f.Tail = 0
		q.live &^= 1 << j
		if !more || f.End == at {
			q.live |= 1 << j
			q.tails[j] = 1
			if f.End == at {
				q.stepTail(p.Boundary.Tail, b, j)
			}
		}
	}
	return more
}
func (q *radixRecordScan) putTails(p *ASCIIClassifier, b byte) {
	for a := q.live; a != 0; a &= a - 1 {
		q.stepTail(p, b, bits.TrailingZeros8(a))
	}
}
func (q *radixRecordScan) stepTail(p *ASCIIClassifier, b byte, j int) {
	var next uint16
	if b < 128 {
		next = p.next[q.tails[j]][b]
	}
	if next == 0 {
		q.live &^= 1 << j
		return
	}
	q.tails[j] = next
	q.entries[j].Tail |= p.output[next]
}

func (q *radixRecordScan) step(p *radixRecordPlan, b byte, at int) bool {
	if p.StopPair != 0 {
		if q.deferred != 0 {
			pos := q.deferred - 1
			q.deferred = 0
			if b == p.StopPair || !q.digit(p, p.StopPair, pos) {
				return false
			}
		}
		if b == p.StopPair {
			q.deferred = at + 1
			return true
		}
	}
	return q.digit(p, b, at)
}
func (q *radixRecordScan) digit(p *radixRecordPlan, b byte, at int) bool {
	f := &q.entries[q.used-1]
	if p.Ignore[b>>6]&(1<<(b&63)) != 0 {
		return true
	}
	if b == '=' {
		f.End = at + 1
		return false
	}
	digit := pathSextet(b)
	if digit >= 64 {
		return false
	}
	if f.Symbols >= p.MaxEncoded {
		f.Status |= Truncated
		return false
	}
	f.Symbols++
	f.End = at + 1
	n := q.rem + 6
	v := uint16(q.carry)<<6 | uint16(digit)
	if n >= 8 {
		n -= 8
		c := byte(v >> n)
		q.putDecoded(p, c)
	}
	q.rem, q.carry = n, byte(v)
	return true
}
func (q *radixRecordScan) finish(p *radixRecordPlan) {
	if !q.active {
		return
	}
	f := &q.entries[q.used-1]
	if q.deferred != 0 {
		if q.digit(p, p.StopPair, q.deferred-1) {
			f.Tail = 0
			q.live &^= 1 << (q.used - 1)
		}
		q.deferred = 0
	}
	f.Decoded = q.body.facts
	if q.codec != 0 && f.Decoded.Bytes >= 8 {
		f.Codec = q.codec
		f.Expanded = expandRecord(p, q.codec, q.packed, &f.Status)
	}
	q.active = false
}

type recordInflater struct {
	source bytes.Reader
	gz     gzip.Reader
	fl     io.ReadCloser
	buf    [512]byte
}

var inflaterPool = sync.Pool{New: func() any { return new(recordInflater) }}

func validDeflateStart(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	b0 := b[0]
	switch (b0 >> 1) & 3 {
	case 0:
		return len(b) >= 5 && b[1]^b[3] == 0xff && b[2]^b[4] == 0xff
	case 1:
		return true
	case 2:
		return len(b) >= 2 && (b0>>3)&0x1f <= 29 && b[1]&0x1f <= 29
	default:
		return false
	}
}

func expandRecord(p *radixRecordPlan, codec RecordCodec, src []byte, status *GrammarStatus) BinaryFacts {
	if codec == RecordGzip {
		if len(src) < 10 || src[3]&0xe0 != 0 || (src[3] == 0 && !validDeflateStart(src[10:])) {
			*status |= Invalid
			return BinaryFacts{}
		}
	} else if !validDeflateStart(src) {
		*status |= Invalid
		return BinaryFacts{}
	}
	z := inflaterPool.Get().(*recordInflater)
	z.source.Reset(src)
	var r io.Reader
	if codec == RecordGzip {
		if e := z.gz.Reset(&z.source); e != nil {
			*status |= Invalid
			z.source.Reset(nil)
			inflaterPool.Put(z)
			return BinaryFacts{}
		}
		z.gz.Multistream(false)
		r = &z.gz
	} else {
		if z.fl == nil {
			z.fl = flate.NewReader(&z.source)
		} else if e := z.fl.(flate.Resetter).Reset(&z.source, nil); e != nil {
			*status |= Invalid
			z.source.Reset(nil)
			inflaterPool.Put(z)
			return BinaryFacts{}
		}
		r = z.fl
	}
	var out binaryObserver
	maxRead := 0
	for out.facts.Bytes < p.MaxExpanded {
		n, e := r.Read(z.buf[:min(len(z.buf), p.MaxExpanded-out.facts.Bytes)])
		if n > maxRead {
			maxRead = n
		}
		for _, b := range z.buf[:n] {
			out.put(p.Decode, b)
		}
		if e == io.EOF {
			if codec == RecordGzip {
				_ = z.gz.Close()
			} else {
				_ = z.fl.Close()
			}
			z.source.Reset(nil)
			clear(z.buf[:maxRead])
			inflaterPool.Put(z)
			return out.facts
		}
		if e != nil || n == 0 {
			*status |= Invalid
			if codec == RecordGzip {
				_ = z.gz.Close()
			} else {
				_ = z.fl.Close()
			}
			z.source.Reset(nil)
			clear(z.buf[:maxRead])
			inflaterPool.Put(z)
			return out.facts
		}
	}
	*status |= Truncated
	if codec == RecordGzip {
		_ = z.gz.Close()
	} else {
		_ = z.fl.Close()
	}
	z.source.Reset(nil)
	clear(z.buf[:maxRead])
	inflaterPool.Put(z)
	return out.facts
}

// RecordEvidence selects by track, spelling and ordinal. An empty committed
// set differs from an unknown or unsubscribed spelling.
func (a FlowActions) RecordEvidence(t TrackKind, view, ordinal int) (RadixRecord, int, bool) {
	if a.Status() != 0 || a.state.partitioned || t > TrackDecoded || view < 0 || ordinal < 0 {
		return RadixRecord{}, 0, false
	}
	z, ok := a.recordView(t, view)
	if !ok {
		return RadixRecord{}, 0, false
	}
	c := z.scan
	if c == nil {
		return RadixRecord{}, 0, true
	}
	if ordinal >= c.used {
		return RadixRecord{}, c.used, true
	}
	return z.bounded(c.entries[ordinal]), c.used, true
}

// AlternateRecord returns a distinct committed spelling only when the
// declared ambiguity was observed inside this exact record.
func (a FlowActions) AlternateRecord(t TrackKind, view, ordinal int) (RadixRecord, bool) {
	if a.Status() != 0 || a.state.partitioned || t > TrackDecoded || view < 0 || ordinal < 0 {
		return RadixRecord{}, false
	}
	z, ok := a.recordView(t, view)
	if !ok || z.alias == nil || ordinal >= z.alias.used || z.alias.entries[ordinal].Symbols == 0 {
		return RadixRecord{}, false
	}
	return z.bounded(z.alias.entries[ordinal]), true
}

func (z *recordWindow) bounded(r RadixRecord) RadixRecord {
	r.Before = z.firstBefore != 0 && z.firstBefore <= r.Start
	r.After = z.lastAfter > r.End
	return r
}

// RecordStats accounts only once for aliased lexical views. A short
// analytical prefix, a rejected codec and a missing field are distinct.
// These facts describe optional views and never grant a complete verdict.
type RecordStats struct {
	Records, Alternates, Symbols, Decoded, Expanded int
	Status                                          GrammarStatus
}

func (a FlowActions) RecordStats() (stats RecordStats) {
	if a.Status() != 0 || a.state.partitioned || a.state.plan.languages == nil {
		return
	}
	for _, r := range a.state.lang {
		if r == nil || !r.closed || r.plan.records == nil {
			continue
		}
		for active := r.active & r.plan.records.Views; active != 0; active &= active - 1 {
			z := &r.cells[bits.TrailingZeros16(active)].records
			for _, q := range [...]*radixRecordScan{z.direct, z.scan, z.alias} {
				if q == nil {
					continue
				}
				for k := 0; k < q.used; k++ {
					f := &q.entries[k]
					if q == z.alias {
						if f.Symbols == 0 {
							continue
						}
						stats.Alternates++
					} else {
						stats.Records++
					}
					stats.Symbols += f.Symbols - q.shared[k].symbols
					stats.Decoded += f.Decoded.Bytes - q.shared[k].decoded
					stats.Expanded += f.Expanded.Bytes
					stats.Status |= f.Status | f.Decoded.Operands.Status | f.Expanded.Operands.Status
				}
			}
		}
	}
	return
}

func (q *radixRecordScan) putDecoded(p *radixRecordPlan, c byte) {
	q.body.put(p.Decode, c)
	idx := q.body.facts.Bytes - 1
	if idx < 3 {
		q.magic[idx] = c
	}
	if idx == 2 {
		x, y := q.magic[0], q.magic[1]
		if p.Gzip && x == 31 && y == 139 && c == 8 {
			q.codec = RecordGzip
			q.packed = append(q.packed, q.magic[:]...)
		} else if p.Zlib && x&15 == 8 && x <= 120 && y&32 == 0 && (int(x)*256+int(y))%31 == 0 {
			q.codec = RecordZlib
			q.packed = append(q.packed, c)
		}
	} else if q.codec != 0 {
		q.packed = append(q.packed, c)
	}
}
func (s *languageCursor) directRecord(i int, z *recordWindow, at int, head uint64, b byte) {
	p := s.plan.records
	if at == 1 && uint32(head&(head>>32))&p.Direct != 0 {
		q := s.recordLane(i + 16)
		q.used = 1
		q.active = true
		q.putDecoded(p, z.prefix[0])
		z.direct = q
	}
	if q := z.direct; q != nil {
		f := &q.entries[0]
		if at >= p.MaxDirect {
			f.Status |= Truncated
			return
		}
		f.Symbols, f.End = at+1, at+1
		q.putDecoded(p, b)
	}
}

// DirectRecord reports whether the requested view was subscribed and
// whether its prefix started a direct record.
func (a FlowActions) DirectRecord(t TrackKind, view int) (RadixRecord, bool, bool) {
	z, ok := a.recordView(t, view)
	if !ok || a.state.lang[t].plan.records.Direct == 0 {
		return RadixRecord{}, false, false
	}
	if z.direct == nil {
		return RadixRecord{}, false, true
	}
	return z.direct.entries[0], true, true
}
func (a FlowActions) recordView(t TrackKind, view int) (*recordWindow, bool) {
	if a.Status() != 0 || a.state.partitioned || t > TrackDecoded || view < 0 {
		return nil, false
	}
	st := a.state.langRawState
	if t == TrackDecoded {
		st = a.state.langDecState
	}
	if !(view == 0 && st == langStateRecordsOnly) {
		a.state.ensureLanguage(t, view)
	}
	r := a.state.lang[t]
	if r == nil || !r.closed || r.plan.records == nil || view >= len(r.cells) || r.plan.records.Views&(1<<view) == 0 {
		return nil, false
	}
	for r.active&(1<<view) == 0 {
		view = r.plan.nodes[view].Parent
	}
	return &r.cells[view].records, true
}
