package ragel

// Fence recognition is intentionally local. Whitespace can shift a
// marker by at most three bytes. Ignore the info string. It is untrusted
// metadata, never evidence of the language inside the block.
type innerFence struct {
	line, from         uint32
	count, width       uint16
	mark               byte
	info, cr, occupied bool
}

// A possible closing delimiter is just a run of identical tokens. When
// it turns out to be code, commit each delayed token exactly once.
func (x *innerState) flushMarks() {
	f := &x.fence
	for i := uint32(0); i < uint32(f.count); i++ {
		at := f.from + i
		x.push(syntaxToken{key: uint64(f.mark), from: at, to: at + 1})
	}
	f.count = 0
}

func (x *innerState) fenced(s *SyntaxState, t syntaxToken) bool {
	f := &x.fence
	line := f.line
	nl := t.key == '\r' || t.key == '\n'
	first := !f.occupied && t.from-line <= 3
	f.occupied = !nl
	if nl {
		f.line = t.to
	}
	if x.kind == InnerCodeFence {
		if f.cr {
			f.cr = false
			if t.key == '\n' && t.from == x.start {
				x.start = t.to
				return true
			}
		}
		if t.key == uint64(f.mark) {
			if f.count != 0 && t.from == f.from+uint32(f.count) {
				f.count++
				return true
			}
			if f.count == 0 && first {
				f.count = 1
				f.from = t.from
				return true
			}
		}
		if f.count != 0 {
			if nl && f.count >= f.width {
				x.close(line, true)
				*f = innerFence{line: t.to}
				return true
			}
			x.flushMarks()
		}
		x.push(t)
		return true
	}
	if x.kind != 0 {
		return false
	}
	if !f.info && f.count != 0 {
		if t.key == uint64(f.mark) && t.from == f.from+uint32(f.count) {
			f.count++
			return true
		}
		if f.count >= 3 {
			f.info = true
			f.width = f.count
		}
		f.count = 0
	}
	if f.info {
		if nl {
			x.begin(InnerCodeFence, t.to)
			f.cr = t.key == '\r'
			f.info = false
		} else if f.mark == '`' && t.key == '`' {
			*f = innerFence{line: line, occupied: true}
		}
		return true
	}
	if (t.key == '`' || t.key == '~') && first && !s.json.quoted && s.markup.mode == markText && s.markup.depth == 0 {
		f.mark, f.count, f.from = byte(t.key), 1, t.from
		return true
	}
	return false
}
