package ragel

// SyntaxStorage retains the committed observations of one occurrence.
// It owns coordinate tables, including edit overflow pages. It has no
// grammar state, input or means of starting a scan. Do not copy storage
// after use. Results stay valid until the next Capture on this storage.
type SyntaxStorage struct {
	columns   [4]*syntaxStorageColumn
	field     FieldSyntax
	profile   FieldProfile
	frequency [256]uint16
	from, to  []int32
}

type syntaxStorageColumn struct {
	summary            SyntaxSummary
	sequence           SyntaxSequence
	footprint          SyntaxFootprint
	sql                SQLRelations
	markup             MarkupRelationSet
	script, standalone JavaScriptRelationSet
	resources          ResourceRelationSet
	attributes         HTMLAttributeSet
	xml                XMLContentSet
	inner              InnerSummary
}

func keepObservation[T any](src Observation[T], dst *T) Observation[T] {
	return Observation[T]{item: src.Read(dst)}
}

func (s *SyntaxStorage) column(index int, src *SyntaxColumn) SyntaxColumn {
	if !src.Summary.Present() {
		return SyntaxColumn{}
	}
	d := s.columns[index]
	if d == nil {
		d = new(syntaxStorageColumn)
		s.columns[index] = d
	}
	return SyntaxColumn{
		Summary:    keepObservation(src.Summary, &d.summary),
		Sequence:   keepObservation(src.Sequence, &d.sequence),
		Footprint:  keepObservation(src.Footprint, &d.footprint),
		SQL:        keepObservation(src.SQL, &d.sql),
		Markup:     keepObservation(src.Markup, &d.markup),
		Script:     keepObservation(src.Script, &d.script),
		Resources:  keepObservation(src.Resources, &d.resources),
		Attributes: keepObservation(src.Attributes, &d.attributes),
		XML:        keepObservation(src.XML, &d.xml),
		Inner:      keepObservation(src.Inner, &d.inner),
		standalone: src.Standalone(&d.standalone),
	}
}

// Capture makes the active columns independent of the supplying cursor.
// A missing column remains missing. Dense maps use the observed prefix;
// compressed endpoints can also refer to pages at the end of the table.
func (s *SyntaxStorage) Capture(src *SyntaxFacts) SyntaxFacts {
	if src == nil || !src.Raw.Summary.Present() {
		return SyntaxFacts{}
	}
	x := SyntaxFacts{
		Raw: s.column(0, &src.Raw), Decoded: s.column(1, &src.Decoded),
		Base64: s.column(2, &src.Base64), Field: s.column(3, &src.Field),
		Shared: src.Shared, Profile: keepObservation(src.Profile, &s.profile),
		source: src.source, mask: src.mask,
	}
	if x.Shared {
		x.Field.Summary = x.Raw.Summary
	}
	if src.field != nil {
		s.field.copyFrom(src.field)
		s.field.Summary = x.Field.Summary.item
		x.field = &s.field
	}
	x.freq = copyObservation(src.freq, &s.frequency)
	m := &x.source.norm
	if !m.active || m.width == 0 {
		m.normRawFrom, m.normRawTo = nil, nil
	} else {
		from, to := m.normRawFrom, m.normRawTo
		if !m.bitmapNorm && !m.compressed {
			from = from[:m.width]
			to = to[:m.width]
		}
		s.from = append(s.from[:0], from...)
		s.to = append(s.to[:0], to...)
		m.normRawFrom, m.normRawTo = s.from, s.to
	}
	return x
}

// InterpretationSetStorage owns the Read results for one occurrence and
// preserves identity sharing, rejected transforms and the suffix origin.
// As with SyntaxStorage, only Capture invalidates the previous result.
type InterpretationSetStorage struct {
	views [FieldHTMLReferences + 1]*storedInterpretation
}
type storedInterpretation struct {
	data  InterpretationStorage
	index FieldSyntax
}

func (s *InterpretationSetStorage) Capture(src *Interpretations) Interpretations {
	if src == nil {
		return Interpretations{}
	}
	x := Interpretations{offset: src.offset, present: src.present}
	for i := FieldIdentity; i <= FieldHTMLReferences; i++ {
		if !src.Present(i) {
			continue
		}
		d := s.views[i]
		if d == nil {
			d = new(storedInterpretation)
			s.views[i] = d
		}
		v, _ := src.Read(i, &d.data)
		if i != FieldIdentity && src.SharesRaw(i) {
			v.Summary = x.columns[0].Summary
		}
		if v.Mapping != nil {
			d.index.copyFrom(v.Mapping)
			d.index.Summary = nil
			if v.Mapping.Summary != nil {
				d.index.Summary = v.Summary
			}
			d.data.mapping = FieldSyntax{}
			v.Mapping = &d.index
		}
		x.columns[i] = v
	}
	return x
}

// ReadSyntax borrows syntax from the same committed action column. A
// partitioned root has no independent grammar. Use its interval actions.
func (a FlowActions) ReadSyntax(dst *SyntaxFacts) bool {
	if a.Status() != 0 || a.state.partitioned {
		*dst = SyntaxFacts{}
		return false
	}
	return a.state.lane.ReadSyntax(dst)
}

// ReadInterpretations returns only previously subscribed field views.
func (a FlowActions) ReadInterpretations(dst *Interpretations, suffix bool) {
	if a.Status() != 0 || a.state.partitioned {
		*dst = Interpretations{}
		return
	}
	a.state.lane.ReadInterpretations(dst, suffix)
}
