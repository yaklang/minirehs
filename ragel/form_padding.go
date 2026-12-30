package ragel

import "errors"

// WithAssignmentPadding excludes the specified padding at the two outer
// edges of a collection from Assignment, without changing the wire pairs,
// their offsets, Name, Copy, or any other form facts. Interior whitespace
// remains significant, including bytes next to a field separator.
// Rebinding WithAssignments resets this option.
func (p *FormPlan) WithAssignmentPadding(alphabet [256]bool) (*FormPlan, error) {
	if p == nil || p.assignment == nil || alphabet['='] || alphabet['&'] {
		return nil, errors.New("ragel: invalid assignment padding")
	}
	q := *p
	q.padded = true
	for i, on := range alphabet {
		q.value[i] &^= formActionPadding
		if on {
			q.value[i] |= formActionPadding
		}
	}
	q.rebuildNative()
	return &q, nil
}

// AssignmentEdges is valid with the most recently committed pair.
// Leading is nonzero only at collection start, Trailing only at EOF.
// Tags include the removed padding. EndTokens additionally reports the
// untrimmed final component's token bits (e.g. a pending fragment that
// was followed only by padding). A suffix made entirely of padding after
// the last '&' contributes no logical field.
type AssignmentEdges struct {
	Leading, Trailing int
	Tags              uint16
	EndTokens         uint64
}

func (c *FormCursor) AssignmentEdges() AssignmentEdges { return c.edge.AssignmentEdges }
func (r *FormReader) AssignmentEdges() AssignmentEdges { return r.edge.AssignmentEdges }

type assignmentEdgeState struct {
	AssignmentEdges
	lo, hi int
	saved  assignmentState
}

// A cut in a padding run cannot commit it prematurely. Save one transition
// state, not the input or a list of bytes. Another component byte keeps
// the live state, while EOF selects the already computed prefix.
func (c *formScan) notePadding(at int, value uint16) {
	e := &c.edge
	if at != e.hi || e.hi == 0 {
		e.lo = at
		e.saved = c.assignment
		e.saved.facts.ValueTags = value
	}
	e.hi = at + 1
}

func (c *formScan) finishPadding(p *AssignmentPlan, pair *FormPair) {
	e := &c.edge
	if e.hi == 0 || e.hi != pair.End {
		return
	}
	e.Trailing = e.hi - e.lo
	a := &c.assignment.facts
	e.Tags |= a.KeyTags | a.ValueTags
	e.EndTokens = a.KeyTokens | a.ValueTokens
	c.assignment = e.saved
	if pair.Equal < 0 {
		c.assignment.finishKey(p, e.lo-pair.Start-e.Leading, false)
	}
}
