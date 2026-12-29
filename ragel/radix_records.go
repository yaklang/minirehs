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
	Views                            uint16
	Widths                           [64]uint8
	Records, MaxEncoded, MaxExpanded int
	Ignore                           [4]uint64
	Decode                           *BinaryLexicon
	Gzip, Zlib                       bool
}
type radixRecordPlan struct {
	RadixRecords
	mask uint64
}

func compileRadixRecords(s RadixRecords, n int) (*radixRecordPlan, error) {
	if s.Views == 0 || s.Views>>n != 0 || s.Records <= 0 || s.Records > 3 || s.MaxEncoded < 4 || s.MaxEncoded > 5464 || s.MaxExpanded < 0 || s.MaxExpanded > 8192 || s.Decode == nil || (s.Gzip || s.Zlib) && s.MaxExpanded == 0 {
		return nil, errors.New("ragel: invalid radix record limits")
	}
	p := &radixRecordPlan{RadixRecords: s}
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
	return p, nil
}

type RadixRecord struct {
	Start, End, Symbols int
	Decoded, Expanded   BinaryFacts
	Status              GrammarStatus
}
type recordWindow struct {
	prefix [32]byte
	scan   *radixRecordScan
}
type radixRecordScan struct {
	entries    [3]RadixRecord
	used       int
	active     bool
	body       binaryObserver
	rem, carry byte
	magic      [3]byte
	codec      byte
	packed     []byte
}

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
		return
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
	w.prefix[at&31] = b
	q := w.scan
	if q != nil && q.active {
		if q.step(p, b, at) {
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
		if !q.step(p, w.prefix[j&31], j) {
			q.finish(p)
			return
		}
	}
}

func (q *radixRecordScan) step(p *radixRecordPlan, b byte, at int) bool {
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
		q.body.put(p.Decode, c)
		idx := q.body.facts.Bytes - 1
		if idx < 3 {
			q.magic[idx] = c
		}
		if idx == 2 {
			x, y := q.magic[0], q.magic[1]
			if p.Gzip && x == 31 && y == 139 && c == 8 {
				q.codec = 1
				q.packed = append(q.packed, q.magic[:]...)
			} else if p.Zlib && x&15 == 8 && x <= 120 && y&32 == 0 && (int(x)*256+int(y))%31 == 0 {
				q.codec = 2
				q.packed = append(q.packed, c)
			}
		} else if q.codec != 0 {
			q.packed = append(q.packed, c)
		}
	}
	q.rem, q.carry = n, byte(v)
	return true
}
func (q *radixRecordScan) finish(p *radixRecordPlan) {
	if !q.active {
		return
	}
	f := &q.entries[q.used-1]
	f.Decoded = q.body.facts
	if q.codec != 0 && f.Decoded.Bytes >= 8 {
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

func expandRecord(p *radixRecordPlan, codec byte, src []byte, status *GrammarStatus) BinaryFacts {
	z := inflaterPool.Get().(*recordInflater)
	z.source.Reset(src)
	defer func() { z.source.Reset(nil); clear(z.buf[:]); inflaterPool.Put(z) }()
	var r io.Reader
	if codec == 1 {
		if e := z.gz.Reset(&z.source); e != nil {
			*status |= Invalid
			return BinaryFacts{}
		}
		z.gz.Multistream(false)
		r = &z.gz
	} else {
		if z.fl == nil {
			z.fl = flate.NewReader(&z.source)
		} else if e := z.fl.(flate.Resetter).Reset(&z.source, nil); e != nil {
			*status |= Invalid
			return BinaryFacts{}
		}
		r = z.fl
	}
	defer func() {
		if codec == 1 {
			_ = z.gz.Close()
		} else {
			_ = z.fl.Close()
		}
	}()
	var out binaryObserver
	for out.facts.Bytes < p.MaxExpanded {
		n, e := r.Read(z.buf[:min(len(z.buf), p.MaxExpanded-out.facts.Bytes)])
		for _, b := range z.buf[:n] {
			out.put(p.Decode, b)
		}
		if e == io.EOF {
			return out.facts
		}
		if e != nil || n == 0 {
			*status |= Invalid
			return out.facts
		}
	}
	*status |= Truncated
	return out.facts
}

// RecordEvidence selects by track, spelling and ordinal. An empty committed
// set differs from an unknown or unsubscribed spelling.
func (a FlowActions) RecordEvidence(t TrackKind, view, ordinal int) (RadixRecord, int, bool) {
	if a.Status() != 0 || a.state.partitioned || t > TrackDecoded || view < 0 || ordinal < 0 {
		return RadixRecord{}, 0, false
	}
	r := a.state.lang[t]
	if r == nil || !r.closed || r.plan.records == nil || view >= len(r.cells) || r.plan.records.Views&(1<<view) == 0 {
		return RadixRecord{}, 0, false
	}
	for r.active&(1<<view) == 0 {
		view = r.plan.nodes[view].Parent
	}
	c := r.cells[view].records.scan
	if c == nil {
		return RadixRecord{}, 0, true
	}
	if ordinal >= c.used {
		return RadixRecord{}, c.used, true
	}
	return c.entries[ordinal], c.used, true
}

// RecordStats accounts only once for aliased lexical views. A short
// analytical prefix, a rejected codec and a missing field are distinct.
// These facts describe optional views and never grant a complete verdict.
type RecordStats struct {
	Records, Symbols, Decoded, Expanded int
	Status                              GrammarStatus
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
			q := r.cells[bits.TrailingZeros16(active)].records.scan
			if q == nil {
				continue
			}
			for k := 0; k < q.used; k++ {
				f := &q.entries[k]
				stats.Records++
				stats.Symbols += f.Symbols
				stats.Decoded += f.Decoded.Bytes
				stats.Expanded += f.Expanded.Bytes
				stats.Status |= f.Status | f.Decoded.Operands.Status | f.Expanded.Operands.Status
			}
		}
	}
	return
}
