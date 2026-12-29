package ragel

import (
	"errors"
	"math/bits"
	"unicode/utf8"
)

// SpanValues subscribes to bounded values following term hits. Widths
// refers to the same IDs as LanguageSpan.After. Separators terminate one
// value component without changing its parent span. Numeric labels, an
// anchored classifier and Unicode classes advance on the same input.
type SpanValues struct {
	// SplitOnce denotes an alternative split whose later occurrences
	// belong to the component. A repeated Split retains the last suffix.
	SplitOnce, ASCII [4]uint64

	Views                    uint16
	Widths                   [64]uint8
	Before, Split, Terminate [4]uint64
	Classes                  *ASCIIClassifier
	RuneClasses              []HostRuneRange
	Max                      int
}

type SpanComponent struct {
	OutsideASCIIClass        bool
	LeadingZeroPort, Percent bool
	Width, Colons            int
	Classes, Runes           uint64
	Number                   IPv4Numbers
	Shape                    AddressShape
	Status                   GrammarStatus
	First, Last              byte
	Port, PortWidth          int
}
type SpanValue struct {
	FirstSplit, LastSplit bool
	Start, End            int
	Count                 int
	Parts                 [3]SpanComponent
	Status                GrammarStatus
	Fragment              bool
}
type spanValues struct {
	rows  [5]SpanValue
	count int
	state spanNumber
}

type spanNumber struct {
	num   IPv4NumberReader
	shape AddressReader
	form  uint16
	point [4]byte
	used  uint8
}

func compileSpanValues(s *SpanValues, spec *LanguageSpec) (*SpanValues, error) {
	if s == nil {
		return nil, nil
	}
	if s.Max <= 0 || s.Max > 5 || s.Classes == nil || len(s.Classes.next) < 2 || s.Views&1 == 0 || s.Views>>(len(spec.Views)+1) != 0 || len(s.RuneClasses) > 32 {
		return nil, errors.New("ragel: invalid span value subscription")
	}
	for j, x := range spec.Views {
		if s.Views&(2<<j) != 0 && (x.Parent < 0 || x.Parent > j || s.Views&(1<<x.Parent) == 0) {
			return nil, errors.New("ragel: span path missing prefix")
		}
	}
	for mask := spec.Span.After; mask != 0; mask &= mask - 1 {
		n := s.Widths[bits.TrailingZeros64(mask)]
		if n == 0 || n >= 64 {
			return nil, errors.New("ragel: invalid span opener width")
		}
	}
	p := *s
	for _, c := range s.RuneClasses {
		if c.Lo < 128 || c.Hi < c.Lo || c.Hi > utf8.MaxRune || c.Bit < 0 || c.Bit >= 64 {
			return nil, errors.New("ragel: invalid span rune range")
		}
	}
	p.RuneClasses = append([]HostRuneRange(nil), s.RuneClasses...)
	return &p, nil
}

func (r *languageCursor) spanLane(i int) *spanValues {
	q := r.spans[i]
	if q == nil {
		q = new(spanValues)
		r.spans[i] = q
	} else {
		*q = spanValues{}
	}
	return q
}
func (r *languageCursor) spanSymbol(i int, z *languageFork, b byte, hits uint64) {
	s := &r.plan.span
	p := s.Values
	q := z.values
	open := hits & s.After
	if open != 0 && z.reject&(uint64(1)<<(p.Widths[bits.TrailingZeros64(open)]-1)) != 0 {
		open = 0
	}
	z.reject = z.reject<<1 | ((p.Before[b>>6] >> (b & 63)) & 1)
	if q != nil && q.count > 0 {
		v := &q.rows[q.count-1]
		if v.End == 0 {
			if s.Stops[b>>6]&(1<<(b&63)) != 0 || open != 0 {
				q.finish(v, z.facts.Bytes-1)
			} else {
				q.put(p, v, b)
			}
		}
	}
	if open == 0 {
		return
	}
	if q == nil {
		q = r.spanLane(i)
		z.values = q
	}
	if q.count == p.Max {
		q.rows[q.count-1].Status |= Truncated
		return
	}
	v := &q.rows[q.count]
	q.count++
	v.Start = z.facts.Bytes
	v.Count = 1
	q.state = spanNumber{form: 1}
}

func (q *spanValues) finish(v *SpanValue, end int) {
	if v.End != 0 {
		return
	}
	v.End = end
	q.state.close(&v.Parts[v.Count-1])
}
func (q *spanValues) put(p *SpanValues, v *SpanValue, b byte) {
	if v.Fragment || v.Status&Overflow != 0 {
		return
	}
	bit := uint64(1) << (b & 63)
	if p.Terminate[b>>6]&bit != 0 {
		v.Fragment = true
		return
	}
	f := &v.Parts[v.Count-1]
	once := p.SplitOnce[b>>6]&bit != 0
	if once && !v.FirstSplit || p.Split[b>>6]&bit != 0 {
		q.state.close(f)
		if once {
			v.FirstSplit = true
		} else if v.LastSplit {
			if v.FirstSplit && v.Count == 3 {
				v.Parts[1] = SpanComponent{Status: Invalid}
			}
			*f = SpanComponent{}
			q.state = spanNumber{form: 1}
			return
		} else {
			v.LastSplit = true
		}
		q.state = spanNumber{form: 1}
		v.Count++
		return
	}
	t := &q.state
	if f.Width == 0 {
		f.First = b
	}
	f.Width++
	if b == '%' {
		f.Percent = true
	}
	f.Last = b
	t.shape.put(b)
	if b < 128 && p.ASCII[b>>6]&bit == 0 {
		f.OutsideASCIIClass = true
	}
	if b < 128 {
		if t.used != 0 {
			f.Status |= Invalid
			t.used = 0
		}
		if t.form != 0 {
			t.form = p.Classes.next[t.form][b]
			f.Classes = p.Classes.output[t.form]
		}
	} else {
		t.form = 0
		f.Classes = 0
		t.point[t.used] = b
		t.used++
		if utf8.FullRune(t.point[:t.used]) {
			x, k := utf8.DecodeRune(t.point[:t.used])
			ok := false
			for _, c := range p.RuneClasses {
				if x >= c.Lo && x <= c.Hi {
					f.Runes |= 1 << c.Bit
					ok = true
				}
			}
			if !ok || k != int(t.used) {
				f.Status |= Invalid
			}
			t.used = 0
		}
	}
	if b == ':' {
		f.Colons++
		return
	}
	if f.Colons == 0 {
		if t.num.f.Status&Invalid == 0 {
			t.num.push(b)
		}
	} else if f.Colons == 1 {
		if f.PortWidth == 0 {
			f.LeadingZeroPort = b == '0'
		}
		f.PortWidth++
		if b-'0' > 9 || f.Port > 6553 {
			f.Port = 65536
		} else {
			f.Port = f.Port*10 + int(b-'0')
		}
	}
}
func (t *spanNumber) close(f *SpanComponent) {
	f.Number = t.num.Facts()
	f.Shape = t.shape.Facts()
	if t.used != 0 {
		f.Status |= Partial
	}
}

// SpanValue returns a detached result. Positions are offsets in the
// selected spelling. No matching or decoding is performed on access.
func (a FlowActions) SpanValue(tr TrackKind, view, index int) (SpanValue, int, bool) {
	if a.Status() != 0 || a.state.partitioned || tr > TrackDecoded || view < 0 || index < 0 {
		return SpanValue{}, 0, false
	}
	r := a.state.lang[tr]
	if r == nil || !r.closed || view >= len(r.cells) || r.plan.span.Values == nil || r.plan.span.Values.Views&(1<<view) == 0 {
		return SpanValue{}, 0, false
	}
	for r.active&(1<<view) == 0 {
		view = r.plan.nodes[view].Parent
	}
	q := r.cells[view].values
	if q == nil {
		return SpanValue{}, 0, true
	}
	if index >= q.count {
		return SpanValue{}, q.count, true
	}
	return q.rows[index], q.count, true
}
