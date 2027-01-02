package ragel

import "errors"

// PhraseWindow projects a half-open subrange without retaining it. The
// first complete anchored After starts a window. Empty After selects the
// start of the lexical spelling. A byte in Before commits its end without
// including the delimiter. Otherwise it ends at the production boundary.
// Pattern, length and an optional qualified label sequence are conjunctive.
type PhraseWindow struct {
	// Trim limits a width-only window to the first and last byte other
	// than SP and HTAB. Interior whitespace still counts at full width.
	Trim                   bool
	After, Before, Pattern string
	Min, Max               int
	Qualified              bool
}

const phraseWindows = 4

type phraseWindow struct {
	trim     bool
	start    uint64
	stop     [256]bool
	m        *ASCIIClassifier
	min, max uint16
	name     bool
}

type windowMark struct {
	lo, hi, q      uint16
	label          labelShape
	active, closed bool
}

func (w *phraseWindow) configure(s PhraseWindow, limit int) error {
	if s.Trim && (s.Pattern != "" || s.Qualified) {
		return errors.New("ragel: invalid window trim")
	}
	w.trim = s.Trim
	if s.Max == 0 {
		s.Max = limit
	}
	if s.Min < 0 || s.Max < s.Min || s.Max > limit || len(s.Before) > 128 {
		return errors.New("ragel: invalid phrase window bounds")
	}
	for i := 0; i < len(s.Before); i++ {
		if s.Before[i] >= 128 {
			return errors.New("ragel: invalid phrase window stop")
		}
		w.stop[s.Before[i]] = true
	}
	w.min, w.max, w.name = uint16(s.Min), uint16(s.Max), s.Qualified
	return nil
}

func (s *phraseCursor) putLexical(p *PhrasePlan, row *phraseRow, b byte) {
	if s.q != 0 {
		s.q = row.forms.stepOff(s.q, b)
	}
	for k := range row.extra {
		if s.qHi[k] != 0 {
			s.qHi[k] = row.extra[k].forms.stepOff(s.qHi[k], b)
		}
	}
	s.width++
	if s.q != 0 && len(row.windows) != 0 {
		s.advanceWindows(row, b)
	}
	if s.word.quote == 0 && (row.early != 0 || len(row.extra) != 0) && s.alive(row) {
		s.crossEarly(p, row, b)
	}
}

func (s *phraseCursor) advanceWindows(row *phraseRow, b byte) {
	s.usedMarks = true
	out := row.forms.outOff(s.q)
	for i := range row.windows {
		w, x := &row.windows[i], &s.marks[i]
		if x.closed {
			continue
		}
		if !x.active {
			if w.start == 0 {
				x.active, x.q = true, w.m.initOff()
			} else {
				if out&w.start != 0 {
					x.active, x.q, x.lo, x.hi = true, w.m.initOff(), s.width, s.width
				}
				continue
			}
		}
		if w.stop[b] {
			x.closed = true
			continue
		}
		if w.trim && (b == ' ' || b == '\t') {
			if x.hi == x.lo {
				x.lo = s.width
				x.hi = s.width
			}
			continue
		}
		x.hi = s.width
		if w.name {
			x.label.push(b)
		}
		if w.m != nil && x.q != 0 {
			x.q = w.m.stepOff(x.q, b)
		}
	}
}

func (s *phraseCursor) selected(row *phraseRow, required uint8) bool {
	for i := range row.windows {
		if required&(1<<i) == 0 {
			continue
		}
		w, x := &row.windows[i], &s.marks[i]
		n := x.hi - x.lo
		if !x.active || n < w.min || n > w.max || w.name && !x.label.qualified(n) || w.m != nil && w.m.outOff(x.q) == 0 {
			return false
		}
	}
	return true
}

// Window exposes offsets only for a committed production on the current
// reader. Window offsets exclude a stripped pair of quotes. For a suffix
// entry they are relative to that entry, not to its enclosing message.
func (r *PhraseReader) Window(i int) (start, end int, ok bool) {
	if r.plan == nil || len(r.plan.rows) == 0 || i < 0 {
		return 0, 0, false
	}
	s := &r.cursor
	row := &r.plan.rows[s.row]
	if i >= len(row.windows) || s.facts(r.plan).Output == 0 || !s.selected(row, 1<<i) {
		return 0, 0, false
	}
	x := &s.marks[i]
	at := int(s.n) - int(s.width)
	if s.word.quoting&WordQuoted != 0 && s.word.closed {
		at--
	}
	return at + int(x.lo), at + int(x.hi), true
}
