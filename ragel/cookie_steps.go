package ragel

import "encoding/binary"

// cookieSteps folds two printable value transitions into one. Code zero
// marks a boundary or a byte requiring individual handling. Two byte pairs
// share a nonzero code only if their transitions agree in every state.
type cookieSteps struct {
	next   []uint16
	stride int
	code   [128][128]byte
}

// Merge identical single-byte columns first. Then intern composed
// columns, retaining the original DFA state IDs for arbitrary tails.
// At most 93 printable non-delimiter symbols and 255 composed columns
// are retained. A more diverse grammar uses the single-byte DFA.
// Lay out just the distinct columns. This keeps small grammars compact
// and avoids falling off the block path when a plan needs the high bit.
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
	s := new(cookieSteps)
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
				if len(ids) == 255 {
					return nil
				}
				id = byte(len(ids) + 1)
				ids[string(buf)] = id
			}
			s.code[i][j] = id
		}
	}
	s.stride = len(ids) + 1
	s.next = make([]uint16, s.stride*len(q.next))
	for col, id := range ids {
		for k := range q.next {
			s.next[k*s.stride+int(id)] = uint16(col[2*k]) | uint16(col[2*k+1])<<8
		}
	}
	return s
}

func (s *cookieSteps) step(state uint16, code byte) uint16 {
	return s.next[int(state)*s.stride+int(code)]
}

// Aliases share a DFA transition but must still contribute their own
// raw bytes to the exact presence mask.
var cookieMasks = func() (m [128][2]uint64) {
	for i := range m {
		m[i][i>>6] = uint64(1) << (i & 63)
	}
	return m
}()
