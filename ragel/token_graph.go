package ragel

import "errors"

// TokenGraphSpec declares a grammar over complete, maximal lexemes and
// single punctuation bytes. Space ends a lexeme and is otherwise ignored.
// The entry is Nodes[0]. MaxBytes includes the triggering prefix.
type TokenGraphSpec struct {
	Lexemes           *LexemePlan
	Space             string
	MaxBytes, MaxWord int
	Nodes             []TokenNode
}

type TokenNode struct {
	Name   string
	Result int32 // zero rejects EOF
	Edges  []TokenEdge
}

// TokenEdge selects either a punctuation byte in On or a lexeme whose
// classifier output intersects Any but not Except. Mark records the start
// of a possible byte-identical tail immediately after a punctuation edge.
type TokenEdge struct {
	On, To      string
	Any, Except uint64
	Mark        bool
}

// TokenGraph holds one DFA transition table for all word classes. The
// second table combines equivalent accepting states into token columns.
// Neither the token spelling nor a prefix of the field is buffered.
type TokenGraph struct {
	lexer                     *LexemePlan
	symbol                    [256]uint16
	column                    []uint16
	stride, maxBytes, maxWord int
	next                      []uint16
	result                    []int32
}

const (
	tokenGap           = 1
	tokenLetter        = 2
	tokenStart         = 3
	tokenMarked uint16 = 1 << 15
)

func CompileTokenGraph(s TokenGraphSpec) (*TokenGraph, error) {
	if s.Lexemes == nil || s.Lexemes.class == nil || len(s.Nodes) == 0 || len(s.Nodes) > 255 || s.MaxBytes <= 0 || s.MaxBytes > 1<<24 || s.MaxWord <= 0 || s.MaxWord > s.MaxBytes {
		return nil, errors.New("ragel: invalid token graph or budget")
	}
	p := &TokenGraph{lexer: s.Lexemes, maxBytes: s.MaxBytes, maxWord: s.MaxWord, result: make([]int32, len(s.Nodes)+1)}
	for i := range p.symbol {
		if p.lexer.Accepts(byte(i)) {
			p.symbol[i] = tokenLetter
		}
	}
	for i := 0; i < len(s.Space); i++ {
		c := s.Space[i]
		if p.symbol[c] == tokenLetter {
			return nil, errors.New("ragel: token gap overlaps alphabet")
		}
		p.symbol[c] = tokenGap
	}
	ids := make(map[string]uint16, len(s.Nodes))
	p.stride = tokenStart
	for i, r := range s.Nodes {
		if r.Name == "" || ids[r.Name] != 0 || len(r.Edges) > 256 {
			return nil, errors.New("ragel: invalid token node")
		}
		ids[r.Name] = uint16(i + 1)
		p.result[i+1] = r.Result
		for _, t := range r.Edges {
			if (t.On == "") == (t.Any == 0) || t.On != "" && t.Except != 0 || t.On == "" && t.Mark {
				return nil, errors.New("ragel: invalid token transition")
			}
			for j := 0; j < len(t.On); j++ {
				sym := &p.symbol[t.On[j]]
				if *sym == tokenLetter || *sym == tokenGap {
					return nil, errors.New("ragel: punctuation overlaps token or gap")
				}
				if *sym == 0 {
					*sym = uint16(p.stride)
					p.stride++
				}
			}
		}
	}
	classes := make(map[uint64]uint16)
	p.column = make([]uint16, len(s.Lexemes.class.output))
	for i, mask := range s.Lexemes.class.output {
		if mask == 0 {
			continue
		}
		if classes[mask] == 0 {
			classes[mask] = uint16(p.stride)
			p.stride++
		}
		p.column[i] = classes[mask]
	}
	if len(p.result)*p.stride > 65536 {
		return nil, errors.New("ragel: token graph too large")
	}
	p.next = make([]uint16, len(p.result)*p.stride)
	for i, r := range s.Nodes {
		row := p.next[(i+1)*p.stride : (i+2)*p.stride]
		for _, t := range r.Edges {
			to := ids[t.To]
			if to == 0 {
				return nil, errors.New("ragel: unknown token target")
			}
			if t.Mark {
				to |= tokenMarked
			}
			set := func(x uint16) bool {
				if row[x] != 0 && row[x] != to {
					return false
				}
				row[x] = to
				return true
			}
			for j := 0; j < len(t.On); j++ {
				if !set(p.symbol[t.On[j]]) {
					return nil, errors.New("ragel: conflicting punctuation transitions")
				}
			}
			if t.Any != 0 {
				for mask, k := range classes {
					if mask&t.Any != 0 && mask&t.Except == 0 && !set(k) {
						return nil, errors.New("ragel: conflicting word transitions")
					}
				}
			}
		}
	}
	return p, nil
}

// OnTokenPrefix starts a bounded token graph only after the shared prefix
// machine accepts. If tail is requested, that observation is the unchanged
// suffix width after the last marked single-source-byte separator. A zero
// width is never proof of a nonempty suffix. The Base64 track has no direct byte alignment.
func (b *Builder) OnTokenPrefix(name string, p *TokenGraph, mode PrefixMode, tracks TrackMask, fold bool, result RegID, tail *RegID, prefixes ...string) error {
	if name == "" || p == nil || p.lexer == nil || len(prefixes) == 0 || tracks == 0 || tracks&^TrackMaskAll != 0 || mode > PrefixTrimSOI || int(result) >= b.numRegs {
		return errors.New("ragel: invalid token graph binding")
	}
	for _, k := range prefixes {
		if len(k) == 0 || len(k) > p.maxBytes {
			return errors.New("ragel: invalid token prefix")
		}
	}
	binding := tokenGraphCursor{p: p, result: result}
	if tail != nil {
		if *tail == result || int(*tail) >= b.numRegs {
			return errors.New("ragel: invalid aligned token tail")
		}
		binding.tail = *tail
		binding.observe = true
	}
	id := b.RegisterTrackState(name, false, func() TrackState { c := binding; return &c })
	b.OnPrefixTrackGuarded(mode, tracks, fold, PrefixGuard{MaxLen: p.maxBytes}, func(c *ActionCtx) { c.EnterSubMachine(id) }, prefixes...)
	return nil
}

type tokenGraphCursor struct {
	p                *TokenGraph
	result, tail     RegID
	observe          bool
	node, lex        uint16
	n, start, origin int
}

func (q *tokenGraphCursor) Reset() {
	q.node, q.lex, q.n = 1, 1, 0
	q.start, q.origin = 0, 0
}

func (q *tokenGraphCursor) endWord() {
	q.node = q.p.next[int(q.node)*q.p.stride+int(q.p.column[q.lex])]
	q.lex, q.n = 1, 0
}

func (q *tokenGraphCursor) Step(c *ActionCtx, ch byte) bool {
	p := q.p
	if c.mFrom >= p.maxBytes {
		q.node = 0
		return false
	}
	if q.start > 0 && c.trackKind == TrackDecoded {
		// Only compare the current coordinate. In particular, a decoded plus,
		// a shortened escape or a folded letter cannot certify an exact tail.
		r := q.origin + c.mFrom - q.start
		if uint(r) >= uint(len(c.raw)) || c.raw[r] != ch {
			q.start = 0
		}
	}
	sym := p.symbol[ch]
	if sym == tokenLetter {
		q.n++
		if q.n > p.maxWord {
			q.node = 0
			return false
		}
		q.lex = p.lexer.class.next[q.lex][ch]
		if q.lex == 0 {
			q.node = 0
			return false
		}
		return true
	}
	if q.n != 0 {
		q.endWord()
	}
	if sym != tokenGap {
		next := p.next[int(q.node)*p.stride+int(sym)]
		if next&tokenMarked != 0 && q.observe && c.trackKind != TrackBase64 {
			q.start = 0
			if c.rawTo == c.rawFrom+1 {
				q.start, q.origin = c.mTo, c.rawTo
			}
		}
		q.node = next &^ tokenMarked
	}
	return q.node != 0
}

func (q *tokenGraphCursor) OnEOF(c *ActionCtx) {
	if q.node == 0 || c.TrackLen() > q.p.maxBytes {
		return
	}
	if q.n != 0 {
		q.endWord()
	}
	if v := q.p.result[q.node]; v != 0 {
		c.SetReg(q.result, v)
		if q.start > 0 && c.TrackLen()-q.start == c.RawLen()-q.origin {
			c.SetReg(q.tail, int32(c.TrackLen()-q.start))
		}
	}
}
