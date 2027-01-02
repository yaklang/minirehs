package ragel

import "errors"

// ExactWords is an anchored, byte-exact dictionary. A match identifies one
// spelling by its one-based declaration index, with the first index winning
// for duplicates. Unlike a GrammarPlan's 64 independent facts, exactly one
// output is possible, so this plan also supports larger vocabularies.
type ExactWords struct {
	class   [256]uint16
	width   int
	max     int
	lengths uint64
	next    []uint16
	out     []uint16
}

// CompileExactWords builds a compact-alphabet trie. State zero is a dead
// end. Empty vocabularies are valid, empty spellings are not. The source
// and transition budgets bound build memory even for binary alphabets.
func CompileExactWords(words []string) (*ExactWords, error) {
	return compileExactWords(words, nil)
}

// CompileExactIDs lets disjoint dictionaries share a result namespace.
// The first declaration wins for a duplicate spelling. Zero denotes a
// miss and cannot be assigned to a dictionary entry.
func CompileExactIDs(words []string, ids []uint16) (*ExactWords, error) {
	if len(ids) != len(words) {
		return nil, errors.New("ragel: mismatched dictionary IDs")
	}
	for _, id := range ids {
		if id == 0 {
			return nil, errors.New("ragel: zero dictionary ID")
		}
	}
	return compileExactWords(words, ids)
}

func compileExactWords(words []string, ids []uint16) (*ExactWords, error) {
	const maxEdges = 1 << 22
	if len(words) > 65535 {
		return nil, errors.New("ragel: too many exact words")
	}
	p := &ExactWords{width: 1}
	left := 1 << 20
	for _, w := range words {
		if len(w) == 0 || len(w) > 65534 || len(w) > left {
			return nil, errors.New("ragel: invalid exact word size or source budget exceeded")
		}
		left -= len(w)
		p.max = max(p.max, len(w))
		p.lengths |= uint64(1) << (len(w) & 63)
		for i := 0; i < len(w); i++ {
			b := w[i]
			if p.class[b] == 0 {
				p.class[b] = uint16(p.width)
				p.width++
			}
		}
	}
	p.out = make([]uint16, 2)
	p.next = make([]uint16, 2*p.width)
	for i, w := range words {
		q := uint16(1)
		for j := 0; j < len(w); j++ {
			idx := int(q)*p.width + int(p.class[w[j]])
			q = p.next[idx]
			if q == 0 {
				if len(p.out) >= 1<<16 || len(p.next)+p.width > maxEdges {
					return nil, errors.New("ragel: exact word state budget exceeded")
				}
				q = uint16(len(p.out))
				p.next[idx] = q
				p.out = append(p.out, 0)
				p.next = append(p.next, make([]uint16, p.width)...)
			}
		}
		if p.out[q] == 0 {
			p.out[q] = uint16(i + 1)
			if ids != nil {
				p.out[q] = ids[i]
			}
		}
	}
	return p, nil
}

func (p *ExactWords) advance(q uint16, data []byte) uint16 {
	for _, b := range data {
		q = p.next[int(q)*p.width+int(p.class[b])]
		if q == 0 {
			break
		}
	}
	return q
}

// Lookup returns zero on a miss. Length rejection is only an admission
// check. Every match follows all exact transitions up to the field end.
func (p *ExactWords) Lookup(data []byte) int {
	if p == nil || len(data) > p.max || p.lengths&(uint64(1)<<(len(data)&63)) == 0 {
		return 0
	}
	return int(p.out[p.advance(1, data)])
}

// ExactWordReader owns the state for a single field. It holds no input.
type ExactWordReader struct {
	plan  *ExactWords
	state uint16
	done  bool
}

func (p *ExactWords) Start() ExactWordReader { return ExactWordReader{plan: p, state: 1} }

// Feed publishes an index only at EOF. A miss is an ordinary result,
// not a parse error. A field that has already mismatched needs no more
// input. A new Start is required at every transport boundary.
func (r *ExactWordReader) Feed(data []byte, final bool) (int, GrammarStatus) {
	if r.plan == nil || len(r.plan.out) < 2 || r.done {
		return 0, Invalid
	}
	if r.state != 0 {
		r.state = r.plan.advance(r.state, data)
	}
	if !final {
		if r.state == 0 {
			return 0, Partial
		}
		return 0, Partial | Pending
	}
	r.done = true
	return int(r.plan.out[r.state]), 0
}
