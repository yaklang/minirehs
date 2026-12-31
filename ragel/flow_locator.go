package ragel

// ResolvedReference is detached at commit. Offsets inside Syntax and
// Endpoint belong to View. The outer interval remains the physical owner.
// An unrecognised scheme is not an incomplete transport.
type ResolvedReference struct {
	Syntax   ReferenceFacts
	Endpoint SeriesAtom
	Name     AtomKey
	Width    int
	View     GrammarView
}

var resolvedHost = seriesRule{SeriesRule: SeriesRule{Kind: SeriesAuthority}}

type resolvedReference struct {
	reader  ReferenceReader
	address endpointMember
	width   int
	ready   bool
	result  ResolvedReference
}

func (q *resolvedReference) finish(f *flowField) {
	src := f.actionSource()
	if f.id.Discontinuous || f.effective.source.selected || q.width != src.Bytes || src.Transform != 0 {
		return
	}
	q.reader.Feed(nil, true)
	v := q.reader.Facts()
	q.result = ResolvedReference{Syntax: v, Width: q.width, View: src.View}
	if v.Start >= 0 && v.End > v.Start && v.Status == 0 && v.End <= q.width {
		var atoms SeriesFacts
		q.address.start = max(v.Start, v.At+1)
		q.address.end = v.End
		q.result.Endpoint = q.address.finish(&resolvedHost, &atoms)
		q.result.Name = atoms.Name
	} else {
		q.result.Endpoint.Invalid = true
	}
	q.ready = true
}

// Resolved returns a copy and never reads the underlying field or parser.
func (o FlowOutput) Resolved(p *ReferencePlan) (ResolvedReference, bool) {
	if o.field != nil && o.field.effective != nil {
		if q := o.field.effective.locator; q != nil && q.ready && q.reader.plan == p {
			return q.result, true
		}
	}
	return ResolvedReference{}, false
}
