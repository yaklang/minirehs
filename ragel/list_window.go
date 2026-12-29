package ragel

import "errors"

// WithValueWindows binds positional observations to the value framing
// cursor. Their output is part of Value.Forms, under the same lifetime,
// raw spelling and completeness contract.
func (g *ListProgram) WithValueWindows(p *FieldWindows) (*ListProgram, error) {
	if g == nil || g.members != nil || g.fields == nil || g.fields.forms == nil || g.fields.windows != nil || p == nil || len(p.jobs) == 0 {
		return nil, errors.New("ragel: invalid List windows")
	}
	for _, mask := range g.fields.forms.output {
		if mask&p.bits != 0 {
			return nil, errors.New("ragel: conflicting List window output")
		}
	}
	if t := g.fields.contains; t != nil && t.output&p.bits != 0 {
		return nil, errors.New("ragel: conflicting List word and window")
	}
	out, fields := *g, *g.fields
	fields.windows = p
	out.fields = &fields
	return &out, nil
}

// ProjectSpelling applies the declared projections to an already framed
// private view. It does not interpret separators as new field boundaries.
// It shares the alphabet, class machine and declared positional outputs
// in one walk. Do not use it to classify a Value with known Forms.
func (g *ListProgram) ProjectSpelling(data []byte) (uint64, [4]uint64) {
	var mask [4]uint64
	if g == nil || g.fields == nil || g.fields.forms == nil {
		for _, c := range data {
			mask[c>>6] |= 1 << (c & 63)
		}
		return 0, mask
	}
	p := g.fields
	q := p.forms
	marks := p.windows.start()
	var words listWordState
	var state uint16 = 1
	for i, c := range data {
		mask[c>>6] |= 1 << (c & 63)
		if state != 0 {
			state = q.next[state][c]
		}
		marks.step(p.windows, i, c)
		if p.contains != nil {
			if c < 128 {
				words.step(p.contains, c)
			} else {
				words.active = 0
			}
		}
	}
	v := ListValue{FormsKnown: true, Forms: q.output[state] | marks.bits}
	words.publish(p.contains, &v)
	return v.Forms, mask
}
