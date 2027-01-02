package ragel

import (
	"errors"
)

// WithObjectForms returns a new grammar which also publishes Value and
// ExtraForms for complete ASCII values with a single encoded object opener.
// The extra classifier sees one strict percent layer, preserving both
// kinds of plus. Malformed escapes leave ExtraKnown false. These are
// lexical facts, independent of the assignment hint. The original grammar,
// other openers, fragments and name-selected pairs retain their contracts.
// The object limit must fit both value budgets. No input is retained.
func (g *ListProgram) WithObjectForms(extra *ASCIIClassifier) (*ListProgram, error) {
	if g == nil || g.fields == nil || g.extra != nil || extra == nil || len(extra.next) < 2 {
		return nil, errors.New("ragel: invalid List object projection")
	}
	p := g.fields
	if p.objects == nil || p.forms == nil || p.limit < 6 || p.limit < p.objects.limit ||
		(p.formLimit != 0 && p.formLimit < p.limit) {
		return nil, errors.New("ragel: incompatible List object budgets")
	}
	out := *g
	out.object = listPercentForms(extra)
	return &out, nil
}

type listPercentDFA struct {
	next   [][256]uint16
	output []uint64 // complete states only
}

// Reserve zero for an invalid escape. Rows 1..N represent completed
// symbols (including the lexical sink). Intern equivalent pending rows:
// different hex spellings with identical continuations share one state.
// This consumes no decoded storage and does not run a decoder per field.
func listPercentForms(q *ASCIIClassifier) *listPercentDFA {
	// With at most 1025 source rows and 17 pending rows per source,
	// even the unmerged machine fits uint16.
	n := len(q.next)
	u := &listPercentDFA{next: make([][256]uint16, n+1), output: make([]uint64, n+1)}
	pending := make(map[[256]uint16]uint16)
	intern := func(row [256]uint16) uint16 {
		if id, ok := pending[row]; ok {
			return id
		}
		id := uint16(len(u.next))
		pending[row] = id
		u.next = append(u.next, row)
		return id
	}
	// Preserve row 1 as the initial state, moving the lexical sink to N.
	for k := 1; k <= n; k++ {
		src := k % n
		u.output[k] = q.output[src]
		row := q.next[src]
		for i, to := range row {
			if to == 0 {
				row[i] = uint16(n)
			}
		}
		var head [256]uint16
		for hi := 0; hi < 16; hi++ {
			var tail [256]uint16
			for c := 0; c < 128; c++ {
				if lo := syntaxBytes[c].hex; lo < 16 {
					tail[c] = row[hi*16+int(lo)]
				}
			}
			id := intern(tail)
			for c := 0; c < 128; c++ {
				if int(syntaxBytes[c].hex) == hi {
					head[c] = id
				}
			}
		}
		row['%'] = intern(head)
		u.next[k] = row
	}
	return u
}

func (d *listPercentDFA) publish(e *ListEvent, state uint16) {
	if state != 0 && int(state) < len(d.output) {
		e.ExtraKnown = true
		e.ExtraForms = d.output[state]
	}
}
