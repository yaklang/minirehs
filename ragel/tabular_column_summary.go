package ragel

// TabularSpec projects rectangular rows while a field's symbols are being
// consumed. Cell and Quoted are closed languages for the cell contents.
// No search, materialization or restart is needed at a row boundary.
type TabularSpec struct {
	Cell, Quoted        *ASCIIClassifier
	Separator, Quote    byte
	MaxRows, MaxColumns int
}
type TableSummary struct {
	Rows, Columns int
	Quoted        bool
	Status        GrammarStatus
}
type tableState struct {
	TableSummary
	col                    int
	state                  uint16
	in, after, cr, atStart bool
}

func (s TabularSpec) valid() bool {
	return s.Cell != nil && s.Cell.output[1] == 0 && s.Quoted != nil && s.Quoted.output[1] == 0 &&
		s.MaxRows > 0 && s.MaxColumns > 0 && s.Separator >= 32 && s.Quote >= 32 && s.Quote != s.Separator
}
func (f *tableState) commitField(s *TabularSpec, end bool) {
	if f.in || (!f.after && s.Cell.output[f.state] == 0) {
		f.Status = Invalid
		return
	}
	f.col++
	if f.col > s.MaxColumns {
		f.Status = Overflow
		return
	}
	f.after = false
	f.state = 1
	if end {
		if f.Rows == 0 {
			f.Columns = f.col
		}
		if f.Columns != f.col {
			f.Status = Invalid
			return
		}
		if f.Rows >= s.MaxRows {
			f.Status = Overflow
			return
		}
		f.Rows++
		f.col = 0
		f.atStart = true
	}
}
func (f *tableState) put(s *TabularSpec, b byte) {
	if f.Status != 0 {
		return
	}
	if f.cr {
		f.cr = false
		if b != '\n' {
			f.Status = Invalid
			return
		}
	}
	if f.in {
		if b == s.Quote {
			if s.Quoted.output[f.state] == 0 {
				f.Status = Invalid
				return
			}
			f.in, f.after = false, true
		} else {
			f.state = s.Quoted.next[f.state][b]
			if f.state == 0 {
				f.Status = Invalid
			}
		}
		return
	}
	switch b {
	case '\r':
		f.cr = true
	case '\n':
		f.commitField(s, true)
	case s.Separator:
		f.commitField(s, false)
		f.atStart = false
	default:
		if f.after {
			f.Status = Invalid
			return
		}
		if b == s.Quote {
			if f.state != 1 {
				f.Status = Invalid
				return
			}
			f.in, f.Quoted = true, true
		} else {
			f.state = s.Cell.next[f.state][b]
			if f.state == 0 {
				f.Status = Invalid
			}
		}
		f.atStart = false
	}
}
func (f *tableState) finish(s *TabularSpec) TableSummary {
	if f.Status == 0 {
		if f.cr || f.in || (f.atStart && f.Rows == 0) {
			f.Status = Invalid
		} else if !f.atStart {
			f.commitField(s, true)
		}
	}
	if f.Status != 0 {
		return TableSummary{Status: f.Status}
	}
	return f.TableSummary
}
