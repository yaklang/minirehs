package ragel

// A layout is valid only during the commit of its owning column. A
// directory element can be committed one symbol after its last delimiter.
// Offsets count the path component, not the scheme or authority.
type seriesLayout struct {
	pieces     *pathColumnsRuntime
	path       PathReader
	reference  ReferenceReader
	parts      []PathSegment
	folded     []byte
	offset     int
	prev, last byte
	limited    bool
}

const maxSeriesParts = 1024
const maxSeriesRendered = 65536

func (s *seriesLayout) reset(p *seriesRule) {
	s.prev, s.last, s.offset, s.limited = 0, 0, -1, false
	s.pieces = nil
	s.parts = s.parts[:0]
	s.folded = s.folded[:0]
	if p.Locator != nil {
		s.reference = p.Locator.Start()
	} else {
		_ = s.path.Reset(p.Path, 0)
	}
}
func (s *seriesLayout) retain(part PathSegment) {
	if len(s.parts) == maxSeriesParts {
		s.limited = true
		return
	}
	s.parts = append(s.parts, part)
}
func (s *seriesLayout) component(b byte, at int) {
	if s.offset < 0 {
		s.offset = at
	}
	var part PathSegment
	ready := s.path.put(b, &part)
	if ready {
		s.retain(part)
	}
	if a := s.pieces; a != nil {
		a.step(&s.path, b, at, part, ready)
	}
	if len(s.folded) == maxSeriesRendered {
		s.limited = true
		return
	}
	if 'A' <= b && b <= 'Z' {
		b += 'a' - 'A'
	}
	s.folded = append(s.folded, b)
}
func (s *seriesLayout) finish() bool {
	var tail PathSegment
	if _, ok, err := s.path.Next(nil, true, &tail); err != nil {
		s.limited = true
	} else if ok {
		s.retain(tail)
		if a := s.pieces; a != nil {
			a.close(tail)
		}
	}
	return !s.limited
}
func (o FlowOutput) PathLayout() (facts PathFacts, offset, count int, ok bool) {
	if o.field == nil || o.field.series == nil || o.field.series.rule.Path == nil {
		return
	}
	v := o.field.series.layout
	return v.path.Facts(), v.offset, len(v.parts), !v.limited && v.path.done && v.offset >= 0
}
func (o FlowOutput) PathElement(i int) (PathSegment, bool) {
	if _, _, n, ok := o.PathLayout(); !ok || uint(i) >= uint(n) {
		return PathSegment{}, false
	}
	return o.field.series.layout.parts[i], true
}

// AppendPathLabel renders exactly one committed component, only for the
// route display. Consumers cannot request an arbitrary interval.
func (o FlowOutput) AppendPathLabel(dst []byte, i int) []byte {
	if e, ok := o.PathElement(i); ok {
		return append(dst, o.field.series.layout.folded[e.Start:e.End]...)
	}
	return dst
}

// Locator is independent of the input and its owner after delivery.
func (o FlowOutput) Locator() (f ReferenceFacts, prev, last byte, ok bool) {
	if o.field == nil || o.field.series == nil || o.field.series.rule.Locator == nil {
		return
	}
	v := o.field.series.layout
	return v.reference.Facts(), v.prev, v.last, true
}
