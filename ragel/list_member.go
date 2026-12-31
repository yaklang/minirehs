package ragel

import "errors"

// ListFormEvidence is a detached statement about exactly one spelling.
// A selected empty value can be known. An inactive key and a value past
// the projection limit are both unknown but have different overflow bits.
type ListFormEvidence struct {
	Flags           uint64
	Known, Overflow bool
}

type memberProjection struct {
	terms *listActions
	limit int
}

// WithMemberForms subscribes to the complete key and the selected member.
// Selection follows the list name plan. Ordinary assignments select the
// value, matched names and entries without a usable key select the full
// pair. The right boundary is always ListPair.End. A key ends at Equal.
//
// If values already publish forms, the same classifier, word filter and
// windows must supply both outputs. The cursor carries a possible pair
// across the key until assignment resolves the selection. No key, pair or
// value spelling has to be retained or replayed. Bind value windows
// and substring outputs before specializing the member plan.
func (g *ListProgram) WithMemberForms(terms *ListProgram, limit int) (*ListProgram, error) {
	if g == nil || g.fields == nil || terms == nil || terms.fields == nil || terms.fields.forms == nil || g.members != nil || limit <= 0 {
		return nil, errors.New("ragel: invalid list member subscription")
	}
	p := g.fields
	if p.forms != nil && (p != terms.fields || p.limit == 0 || p.limit > limit || p.formLimit != 0 && p.formLimit < p.limit) {
		return nil, errors.New("ragel: incompatible list value and member projections")
	}
	out := *g
	out.members = &memberProjection{terms: terms.fields, limit: limit}
	return &out, nil
}

// listSpelling contains the only value recognizer state, including when
// two consumers request the regular value and the selected spelling.
type listSpelling struct {
	formState uint16
	marks     windowCursor
	words     listWordState
}

func (s *listSpelling) step(p *listActions, i int, b byte) {
	if s.formState != 0 {
		s.formState = p.forms.stepOff(s.formState, b)
	}
	s.marks.step(p.windows, i, b)
	if p.contains != nil {
		if b < 128 {
			s.words.step(p.contains, b)
		} else {
			s.words.active = 0
		}
	}
}
func (s *listSpelling) result(m *memberProjection, n int) ListFormEvidence {
	if n > m.limit {
		return ListFormEvidence{Overflow: true}
	}
	p := m.terms
	v := ListValue{FormsKnown: true, Forms: p.forms.outOff(s.formState) | s.marks.bits}
	s.words.publish(p.contains, &v)
	return ListFormEvidence{Flags: v.Forms, Known: true}
}

// MemberForms returns detached results for the last successful Next.
// It is independent of ListEvent so consumers that do not subscribe
// keep the same event schema and pay no additional delivery copy.
func (r *ListReader) MemberForms() (key, selected ListFormEvidence) {
	if r == nil || !r.memberReady {
		return
	}
	return r.pair.keySpelling, r.pair.selectedSpelling
}

// MemberForms has the same lifetime and selection as ListReader.MemberForms.
func (c *ListCursor) MemberForms() (key, selected ListFormEvidence) {
	if c == nil {
		return
	}
	return c.r.MemberForms()
}

// MemberForms is a detached receipt from the enclosing list. An
// unsubscribed role never inherits the preceding member's forms.
func (o FlowOutput) MemberForms() (key, selected ListFormEvidence) {
	if o.field == nil || o.field.item == nil {
		return
	}
	return o.field.formKey, o.field.formSelected
}
