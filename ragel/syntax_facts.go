package ragel

// Observation identifies a computed value borrowed until the current
// delivery ends. There is no mutable reference to the producer. An
// unavailable feature and an observed all-zero value are distinct.
type Observation[T any] struct{ item *T }

func (o Observation[T]) Present() bool { return o.item != nil }

// Read copies a present observation to caller storage and returns dst.
// Missing observations leave dst unchanged and return nil.
func (o Observation[T]) Read(dst *T) *T {
	if o.item == nil {
		return nil
	}
	*dst = *o.item
	return dst
}

// Copy returns a caller-owned value or nil for a missing observation.
func (o Observation[T]) Copy() *T {
	if o.item == nil {
		return nil
	}
	v := *o.item
	return &v
}

// SyntaxColumn is the output of a completed grammar on one spelling.
// A declared field may refer to the raw grammar independently of the
// generic decoded and transfer tracks.
type SyntaxColumn struct {
	Summary    Observation[SyntaxSummary]
	Sequence   Observation[SyntaxSequence]
	Footprint  Observation[SyntaxFootprint]
	SQL        Observation[SQLRelations]
	Markup     Observation[MarkupRelationSet]
	Script     Observation[JavaScriptRelationSet]
	Resources  Observation[ResourceRelationSet]
	Attributes Observation[HTMLAttributeSet]
	XML        Observation[XMLContentSet]
	Inner      Observation[InnerSummary]
	standalone StandaloneJavaScript
}

// Standalone binds the independent script branch to caller-owned storage.
func (v *SyntaxColumn) Standalone(dst *JavaScriptRelationSet) StandaloneJavaScript {
	a := v.standalone
	if a.Relations != nil {
		*dst = *a.Relations
		a.Relations = dst
	}
	return a
}

// SyntaxFacts holds only result references, a coordinate index and a
// histogram. In particular it has no input window, decoder, track runtime,
// rule callbacks or scanner. Keep it within one region delivery.
type SyntaxFacts struct {
	Raw, Decoded, Base64, Field SyntaxColumn
	Profile                     Observation[FieldProfile]
	Shared                      bool
	field                       *FieldSyntax
	source                      sourceMap
	freq                        *[256]uint16
	mask                        [4]uint64
}

// Histogram supplies the exact committed raw extent and a copy of the
// occurrence bank. The caller checks for counter saturation.
func (f *SyntaxFacts) Histogram(counts *[256]uint16, mask *[4]uint64) int {
	if f.freq == nil {
		return 0
	}
	*counts = *f.freq
	*mask = f.mask
	return f.source.norm.raw
}

func (f *SyntaxFacts) TrackRawRange(track TrackKind, from, to int) (int, int, bool) {
	return f.source.TrackRawRange(track, from, to)
}

func (f *SyntaxFacts) Base64Boundary() (int, bool) { return f.source.transfer.boundary() }

func (f *SyntaxFacts) TrackAlignment(k TrackKind) (a SyntaxAlignment, ok bool) {
	var fp *SyntaxFootprint
	switch k {
	case TrackRaw:
		fp = f.Raw.Footprint.item
	case TrackDecoded:
		fp = f.Decoded.Footprint.item
	case TrackBase64:
		fp = f.Base64.Footprint.item
	default:
		return
	}
	ok = a.align(f.Raw.Footprint.item, fp, nil, f.source, k)
	return
}
func (f *SyntaxFacts) FieldAlignment() (a SyntaxAlignment, ok bool) {
	ok = a.align(f.Raw.Footprint.item, f.Field.Footprint.item, f.field, sourceMap{}, TrackRaw)
	return
}

// Mapping copies the field descriptor. The private continuation pages
// of its coordinate index have the lifetime of the grammar observation.
// The summary pointer always addresses caller storage.
func (f *SyntaxFacts) Mapping(dst *FieldSyntax, t *SyntaxSummary) *FieldSyntax {
	if f.field == nil {
		return nil
	}
	*dst = *f.field
	dst.Summary = f.Field.Summary.Read(t)
	return dst
}

func (sc *Scratch) syntaxColumn(track TrackKind) (c SyntaxColumn) {
	if c.Summary.item = sc.TrackSyntax(track); c.Summary.item == nil {
		return
	}
	g := sc.trackPtr(track).grammar
	c.Sequence.item, c.Footprint.item = g.Sequence(), g.Footprint()
	c.SQL.item, c.Markup.item = g.SQLRelations(), g.MarkupRelations()
	c.Script.item, c.standalone = g.JavaScriptRelations(), g.StandaloneJavaScript()
	c.Resources.item, c.Attributes.item = g.ResourceRelations(), g.HTMLAttributes()
	c.XML.item, c.Inner.item = g.XMLContent(), g.InnerSyntax()
	return
}

// ReadSyntax gathers active outputs without invoking a parser. Reusing dst
// clears all bindings, including absent tracks and disabled subscriptions.
func (sc *Scratch) ReadSyntax(dst *SyntaxFacts) bool {
	*dst = SyntaxFacts{}
	if sc == nil {
		return false
	}
	dst.Raw = sc.syntaxColumn(TrackRaw)
	if !dst.Raw.Summary.Present() {
		return false
	}
	dst.source = sc.sourceMap()
	dst.freq, dst.mask = &sc.Stats.Freq, sc.Stats.RawByteMask
	dst.Decoded = sc.syntaxColumn(TrackDecoded)
	dst.Base64 = sc.syntaxColumn(TrackBase64)
	dst.Profile.item = sc.FieldProfile()
	if dst.field = sc.FieldSyntax(); dst.field != nil {
		dst.Shared = dst.field.Summary == dst.Raw.Summary.item
		c := &dst.Field
		c.Summary.item = dst.field.Summary
		g := sc.rawTrack.grammar
		c.Sequence.item, c.Footprint.item = g.FieldSequence(), g.FieldFootprint()
		c.SQL.item, c.Markup.item = g.FieldSQLRelations(), g.FieldMarkupRelations()
		c.Script.item, c.standalone = g.FieldJavaScriptRelations(), g.FieldStandaloneJavaScript()
		c.Resources.item, c.Attributes.item = g.FieldResourceRelations(), g.FieldHTMLAttributes()
		c.XML.item, c.Inner.item = g.FieldXMLContent(), g.FieldInnerSyntax()
	}
	return true
}

// ReadSyntax observes only already committed grammar tracks.
func (f RegionFacts) ReadSyntax(dst *SyntaxFacts) bool { return f.current().ReadSyntax(dst) }

// SelectOriginal drops a supplemental interpretation. The raw profile
// must be from this same delivery. No decoder or grammar can be started
// from this handle. A foreign observation fails without changing f.
func (f *SyntaxFacts) SelectOriginal(r *Interpretations) bool {
	if f == nil || r == nil || !r.Present(FieldIdentity) || r.columns[FieldIdentity].Summary != f.Raw.Summary.item {
		return false
	}
	f.field = nil
	f.Shared = false
	f.Field = SyntaxColumn{}
	f.Profile.item = r.columns[FieldIdentity].Profile
	return true
}
