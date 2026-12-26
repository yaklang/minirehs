package ragel

import "encoding/binary"

// cookieSteps folds two printable value transitions into one. Code zero
// marks a boundary or a byte requiring individual handling. Two byte pairs
// share a nonzero code only if their transitions agree in every state.
type cookieSteps struct {
	next [][128]uint16
	code [128][128]byte
}

// Merge identical single-byte columns first. Then intern composed
// columns, retaining the original DFA state IDs for arbitrary tails.
// At most 93 printable non-delimiter symbols and 127 composed columns
// are retained. A more diverse grammar uses the single-byte DFA.
func compileCookieSteps(q *ASCIIClassifier) *cookieSteps {
	buf := make([]byte, 2*len(q.next))
	ids := make(map[string]byte)
	// The first byte with a given column represents all its aliases.
	var repr [128]byte
	for c := byte('!'); c < 127; c++ {
		if c == ';' {
			continue
		}
		for i := range q.next {
			binary.LittleEndian.PutUint16(buf[2*i:], q.next[i][c])
		}
		a := ids[string(buf)]
		if a == 0 {
			a = c
			ids[string(buf)] = a
		}
		repr[c] = a
	}
	clear(ids)
	s := &cookieSteps{next: make([][128]uint16, len(q.next))}
	for i, a := range repr {
		if a == 0 {
			continue
		}
		for j, b := range repr {
			if b == 0 {
				continue
			}
			if code := s.code[a][b]; code != 0 {
				s.code[i][j] = code
				continue
			}
			for k := range q.next {
				binary.LittleEndian.PutUint16(buf[2*k:], q.next[q.next[k][a]][b])
			}
			id := ids[string(buf)]
			if id == 0 {
				if len(ids)+1 >= len(s.next[0]) {
					return nil
				}
				id = byte(len(ids) + 1)
				ids[string(buf)] = id
				for k := range q.next {
					s.next[k][id] = binary.LittleEndian.Uint16(buf[2*k:])
				}
			}
			s.code[i][j] = id
		}
	}
	return s
}

// Aliases share a DFA transition but must still contribute their own
// raw bytes to the exact presence mask.
var cookieMasks = func() (m [128][2]uint64) {
	for i := range m {
		m[i][i>>6] = uint64(1) << (i & 63)
	}
	return m
}()
