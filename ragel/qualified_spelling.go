package ragel

import (
	"unicode"
	"unicode/utf8"
)

// lowerSketch uses Go's lower-case mapping, including one replacement
// character per malformed input byte. The folded bytes are never retained.
type lowerSketch struct {
	hash uint64
	tail [utf8.UTFMax]byte
	n    int
}

func (s *lowerSketch) push(c byte) {
	if s.n == 0 && c < utf8.RuneSelf {
		s.hash = spellingNext(s.hash, asciiLowerLUT[c])
		return
	}
	s.tail[s.n] = c
	s.n++
	for s.n > 0 && utf8.FullRune(s.tail[:s.n]) {
		s.pop()
	}
}
func (s *lowerSketch) pop() {
	r, n := utf8.DecodeRune(s.tail[:s.n])
	var tmp [utf8.UTFMax]byte
	size := utf8.EncodeRune(tmp[:], unicode.ToLower(r))
	for _, v := range tmp[:size] {
		s.hash = spellingNext(s.hash, v)
	}
	s.n = copy(s.tail[:], s.tail[n:s.n])
}
func (s lowerSketch) sum() uint64 {
	for s.n != 0 {
		s.pop()
	}
	return s.hash
}

// Independent checkpoints for outer whitespace and a joined value. In
// particular a quoted value can lose padding only when its owner clips
// an unfinished final token. Neither operation feeds a prefix twice.
type mimeSpelling struct {
	live, unpad, comma spellingCheckpoint
	lower, padding     bool
}
type spellingCheckpoint struct {
	word   spellingState
	folded lowerSketch
	n      int
}

func (m *mimeSpelling) reset(p *SpellingPlan, plan *MIMEPlan, id uint16) {
	m.lower = plan.entries[id].FoldedPrefix != ""
	m.padding = false
	m.comma.n = 0
	m.live = spellingCheckpoint{word: p.start()}
	if m.lower {
		m.live.folded.hash = plan.seeds[id]
	}
}
func (m *mimeSpelling) push(p *SpellingPlan, c byte, pad bool) {
	if pad && !m.padding {
		m.unpad = m.live
	}
	m.padding = pad
	m.live.word.push(p, c)
	if m.lower {
		m.live.folded.push(c)
	}
	m.live.n++
}
func (m *mimeSpelling) publish(p *SpellingPlan, plan *MIMEPlan, e *MIMEParameter) {
	n := e.ValueEnd - e.ValueStart
	result := &m.live
	switch {
	case n == 0:
		m.reset(p, plan, e.ID)
	case n == m.live.n:
	case m.padding && n == m.unpad.n:
		result = &m.unpad
	case plan.entries[e.ID].CommaList && n == m.comma.n:
		result = &m.comma
	default:
		e.Status |= Partial
		return
	}
	e.Spelling = result.word.finish(p)
	if m.lower {
		e.FoldedHash = result.folded.sum()
	}
}
