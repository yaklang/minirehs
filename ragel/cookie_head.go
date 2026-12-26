package ragel

// A compact Cookie head advances the name, orphan header and unassigned
// fragment machines with a single transition. The low byte selects the
// next row. The upper bits are observations for the current byte. A
// larger product uses the ordinary incremental interpreter from byte zero.
type cookieHeadPlan struct {
	next   [][256]uint16
	words  []uint64
	sticky uint64
}

const (
	headContains uint16 = 1 << (8 + iota)
	headExact
	headOrphan
	headInvalid
	headWord
	headSpace
	headColon
	headNUL
)

func compileCookieHead(p *CookiePlan, f *GrammarPlan, words []Word) *cookieHeadPlan {
	dict := compileCookieWords(f, words)
	if dict == nil {
		return nil
	}
	type step struct {
		name, word uint64
		header     uint16
		first      bool
	}
	m := p.names
	d := new(cookieHeadPlan)
	d.sticky, _ = dict.outputs(dict.everywhere)
	start := step{first: true}
	if p.orphans != nil {
		start.header = 1
	}
	ids := map[step]uint16{start: 0}
	states := []step{start}
	for i := 0; i < len(states); i++ {
		s := states[i]
		facts, _ := dict.outputs(s.word)
		d.words = append(d.words, facts)
		var row [256]uint16
		name := s.name<<1&^m.anchored | m.starts
		fragment := s.word<<1&^dict.starts | dict.repeat
		if s.first {
			name |= m.anchored
			fragment |= dict.starts
		}
		for j := range row {
			b := byte(j)
			if b == ';' || b == '=' {
				continue
			}
			sym := &m.key[b]
			t := step{name: name & sym.positions, word: fragment & dict.accept[b]}
			var flags uint16
			if s.header != 0 {
				t.header = p.orphans.next[s.header][b]
				if p.orphans.output[t.header] != 0 {
					flags |= headOrphan
				}
			}
			if sym.invalid != 0 {
				flags |= headInvalid
			}
			if t.name&m.hit != 0 {
				flags |= headContains
			}
			if t.name&m.exact != 0 {
				flags |= headExact
			}
			if t.word&dict.everywhere != 0 {
				flags |= headWord
			}
			if cookieSpace(b) {
				flags |= headSpace
			}
			if b == 0 {
				flags |= headNUL
			}
			if b == ':' {
				flags |= headColon
			}
			id, ok := ids[t]
			if !ok {
				if len(states) >= 256 {
					return nil
				}
				id = uint16(len(states))
				states = append(states, t)
				ids[t] = id
			}
			row[j] = id | flags
		}
		d.next = append(d.next, row)
	}
	return d
}

// Only the assignment delimiter selects name facts. A bare fragment
// instead learns the word set at its final non-space byte. This keeps
// a match in pending whitespace from crossing either boundary.
func (p *cookieHeadPlan) read(raw []byte, a int, names *NamePlan, out *CookiePair, e *CookieEvent, wire *cookieWire) (i int, h uint32) {
	h = 2166136261
	var state, seen, trimmed uint16
	var sticky, committed uint64
	var shape uint32
	end, colon := a, -1
	for i = a; i < len(raw); i++ {
		b := raw[i]
		if b == '=' || b == ';' || wire != nil && b == '\n' {
			break
		}
		state = p.next[byte(state)][b]
		seen |= state
		shape += names.key[b].shape
		h = (h ^ uint32(b)) * 16777619
		if state&(headWord|headSpace|headColon) != 0 {
			if state&headWord != 0 {
				sticky |= p.words[byte(state)] & p.sticky
			}
			if state&headSpace != 0 {
				continue
			}
			if state&headColon != 0 && trimmed&headOrphan != 0 {
				colon = i
			}
		}
		end, trimmed, committed = i+1, state, sticky
	}
	if wire != nil && seen&headNUL != 0 {
		wire.nul = true
	}
	if i < len(raw) && raw[i] == '=' {
		out.NameShape = shape
		out.NameMatch = seen&headContains != 0 || state&headExact != 0
		out.BadName = seen&headInvalid != 0 || i == a
	} else {
		out.End = end
		out.OrphanHeader = !out.First && colon > a && end > colon+1
		e.FragmentWords = committed | p.words[byte(trimmed)]
	}
	return
}
