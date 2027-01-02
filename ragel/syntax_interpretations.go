package ragel

// Interpretations collects the configured spelling alternatives from one
// completed region. It contains only grammar results, including unsuccessful
// attempts. Suffix offsets belong to the source region, not the child view.
// Consume it before reusing that region.
type Interpretations struct {
	columns [FieldHTMLReferences + 1]FieldView
	present FieldSet
	offset  uint32
}

// InterpretationStorage receives a single alternative. It is independent
// of the scanner and can be reused immediately after the projection. A
// mapping with overflow pages still borrows its private coordinate index.
type InterpretationStorage struct {
	summary            SyntaxSummary
	mapping            FieldSyntax
	profile            FieldProfile
	grams              FieldGrams
	sequence           SyntaxSequence
	footprint          SyntaxFootprint
	sql                SQLRelations
	markup             MarkupRelationSet
	script, standalone JavaScriptRelationSet
}

func (r *Interpretations) Offset() uint32 { return r.offset }
func (r *Interpretations) Present(mode FieldEncoding) bool {
	return mode <= FieldHTMLReferences && r.present&(1<<mode) != 0
}
func (r *Interpretations) SharesRaw(mode FieldEncoding) bool {
	return r.Present(mode) && r.columns[0].Summary != nil && r.columns[mode].Summary == r.columns[0].Summary
}

// Read returns only the features needed by interpretation consumers.
// The returned pointers refer to dst, never to writable grammar state.
// No new alternative, decoder, matching or reduction is activated.
func (r *Interpretations) Read(mode FieldEncoding, dst *InterpretationStorage) (v FieldView, ok bool) {
	if !r.Present(mode) {
		return
	}
	a := &r.columns[mode]
	v.Summary = copyObservation(a.Summary, &dst.summary)
	if a.Mapping != nil {
		v.Mapping = copyObservation(a.Mapping, &dst.mapping)
		v.Mapping.Summary = nil
		if a.Mapping.Summary == a.Summary {
			v.Mapping.Summary = v.Summary
		}
	}
	v.Profile = copyObservation(a.Profile, &dst.profile)
	v.Grams = copyObservation(a.Grams, &dst.grams)
	v.Sequence = copyObservation(a.Sequence, &dst.sequence)
	v.Footprint = copyObservation(a.Footprint, &dst.footprint)
	v.SQLRelations = copyObservation(a.SQLRelations, &dst.sql)
	v.MarkupRelations = copyObservation(a.MarkupRelations, &dst.markup)
	v.JavaScriptRelations = copyObservation(a.JavaScriptRelations, &dst.script)
	v.StandaloneJavaScript = a.StandaloneJavaScript
	v.StandaloneJavaScript.Relations = copyObservation(a.StandaloneJavaScript.Relations, &dst.standalone)
	return v, true
}

func copyObservation[T any](src, dst *T) *T {
	if src == nil {
		return nil
	}
	*dst = *src
	return dst
}

func (sc *Scratch) ReadInterpretations(dst *Interpretations, suffix bool) {
	*dst = Interpretations{}
	if sc == nil || sc.rawTrack.lexer.limit == 0 {
		return
	}
	for i := FieldIdentity; i <= FieldHTMLReferences; i++ {
		var ok bool
		if suffix {
			var from uint32
			dst.columns[i], from, ok = sc.SuffixView(i)
			if i == FieldIdentity {
				dst.offset = from
			}
		} else {
			dst.columns[i], ok = sc.FieldView(i)
		}
		if ok {
			dst.present |= 1 << i
		}
	}
}

func (f RegionFacts) ReadInterpretations(dst *Interpretations, suffix bool) {
	f.current().ReadInterpretations(dst, suffix)
}
