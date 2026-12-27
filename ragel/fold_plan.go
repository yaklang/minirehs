package ragel

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// FoldEdge matches an absent neighbor. Other bits are caller-defined byte
// classes. The left neighbor is the preceding output byte. The right one
// is the first byte of the next input symbol, before any mapping.
const FoldEdge uint32 = 1 << 31

// FoldRule is an ordered alternative for one nonzero SymbolValue.Class.
// Zero masks are wildcards. After requires an accepting prefix of the
// current output word. An empty Output elides the symbol. Reject and a
// missing alternative both terminate this derived view with Invalid.
type FoldRule struct {
	Class       byte
	Left, Right uint32
	After       uint64
	Output      string
	Tags        uint64
	Reject      bool
}

// FoldSpec defines a bounded UTF-8 to ASCII projection. Class zero emits
// the mapped byte verbatim (including NUL). ASCII defaults to identity.
// Words is optional; it supplies the classifier for After and ChangedWords.
// Limit bounds input and output separately, in bytes.
type FoldSpec struct {
	Symbols *SymbolMap
	ASCII   [128]byte
	Classes [256]uint32
	Words   *LexemePlan
	Rules   []FoldRule
	Limit   int
}

// FoldPlan is immutable. No transport unescaping or implicit case folding
// is performed on the supplied input.
type FoldPlan struct {
	symbols *SymbolPlan
	ascii   [128]byte
	classes [256]uint32
	words   *LexemePlan
	rules   [256][]FoldRule
	look    [256]bool
	limit   int
}

func CompileFoldPlan(s FoldSpec) (*FoldPlan, error) {
	if s.Symbols == nil || s.Limit <= 0 || len(s.Rules) > 512 ||
		s.Words != nil && s.Words.class == nil {
		return nil, errors.New("ragel: invalid fold specification")
	}
	for _, c := range s.Classes {
		if c&FoldEdge != 0 {
			return nil, errors.New("ragel: reserved fold boundary bit")
		}
	}
	symbols, err := CompileSymbolPlan(s.Symbols, SymbolOptions{})
	if err != nil {
		return nil, err
	}
	p := &FoldPlan{symbols: symbols, ascii: s.ASCII, classes: s.Classes, words: s.Words, limit: s.Limit}
	for _, r := range s.Rules {
		if r.Class == 0 || len(r.Output) > utf8.UTFMax || r.After != 0 && s.Words == nil ||
			r.Reject && (r.Output != "" || r.Tags != 0) {
			return nil, errors.New("ragel: invalid fold rule")
		}
		for i := 0; i < len(r.Output); i++ {
			if r.Output[i] >= utf8.RuneSelf {
				return nil, errors.New("ragel: non-ASCII fold output")
			}
		}
		r.Output = strings.Clone(r.Output)
		p.rules[r.Class] = append(p.rules[r.Class], r)
		p.look[r.Class] = p.look[r.Class] || r.Right != 0
	}
	return p, nil
}

// FoldResult describes the committed prefix. Only Status == 0 authorizes
// using it as a complete view. ChangedBreak denotes a changed, emitted
// separator in the declared word alphabet. Elisions mark the current word
// (or the following word if at a boundary). Tags come solely from rules.
type FoldResult struct {
	Read, Bytes           int
	Status                GrammarStatus
	Changed, ChangedBreak bool
	ChangedWords, Tags    uint64
}

// FoldReader belongs to one input view. It retains at most one incomplete
// UTF-8 unit or one decoded unit awaiting its right neighbor. It never
// retains an input chunk. The caller owns dst and the optional projection.
type FoldReader struct {
	p                     *FoldPlan
	dst                   []byte
	out                   *FoldProjection
	spelling              *LexicalCursor
	seen                  [4]uint64
	result                FoldResult
	word                  LexemeMatch
	inWord, altered, done bool
	prev                  byte
	tail                  [utf8.UTFMax]byte
	n                     int
	wait                  SymbolValue
	width                 int
}

// Start begins a fresh field. dst must not alias input chunks. Its length
// is the available output capacity. A projection may be reused after EOF.
func (p *FoldPlan) Start(dst []byte, out *FoldProjection) FoldReader {
	r := FoldReader{p: p, dst: dst, out: out}
	if p != nil && p.words != nil {
		r.word = LexemeMatch{plan: p.words, state: 1}
	}
	if out != nil {
		out.reset()
		if out.Base < 0 || p != nil && out.Base > int(^uint(0)>>1)-p.limit ||
			out.Token != nil && out.Lexemes != nil && out.Lexemes.class == nil {
			r.result.Status = Invalid
		}
	}
	return r
}

// Apply is the contiguous adapter for Feed.
func (p *FoldPlan) Apply(dst, src []byte, out *FoldProjection) FoldResult {
	r := p.Start(dst, out)
	return r.Feed(src, true)
}

// Feed may stop at every byte boundary. A non-final cut is never treated
// as a right edge. Malformed UTF-8 rejects the view even if the symbol
// map would otherwise give the malformed byte a replacement.
func (r *FoldReader) Feed(chunk []byte, final bool) FoldResult {
	if r.p == nil || r.done {
		z := r.result
		z.Status |= Invalid
		return z
	}
	if r.result.Status&(Invalid|Overflow) != 0 {
		return r.result
	}
	r.result.Status = 0
	if left := r.p.limit - r.result.Read - r.n - r.width; len(chunk) > left {
		// The bounded prefix has the same ownership at every cut. A
		// right guard cannot inspect a byte beyond it or treat it as EOF.
		r.advance(chunk[:left], false)
		if r.result.Status&Invalid == 0 {
			r.result.Status = Overflow
		}
		return r.result
	}
	return r.advance(chunk, final)
}

func (r *FoldReader) advance(chunk []byte, final bool) FoldResult {
	for len(chunk) != 0 || final && (r.n != 0 || r.width != 0) {
		var sym SymbolValue
		var width int
		switch {
		case r.width != 0:
			sym, width = r.wait, r.width
			r.width = 0
		case r.n != 0:
			for len(chunk) > 0 && !utf8.FullRune(r.tail[:r.n]) {
				r.tail[r.n] = chunk[0]
				r.n++
				chunk = chunk[1:]
			}
			if !final && !utf8.FullRune(r.tail[:r.n]) {
				return r.partial()
			}
			unit := r.p.symbols.decode(r.tail[:r.n], 0)
			if unit.End == 1 {
				r.result.Status = Invalid
				return r.result
			}
			sym, width = unit.SymbolValue, unit.End
			r.n = 0
		case chunk[0] < utf8.RuneSelf:
			c := chunk[0]
			sym, width = SymbolValue{Byte: c, Class: r.p.ascii[c]}, 1
			chunk = chunk[1:]
		default:
			if !final && len(chunk) < utf8.UTFMax && !utf8.FullRune(chunk) {
				r.n = copy(r.tail[:], chunk)
				return r.partial()
			}
			unit := r.p.symbols.decode(chunk, 0)
			if unit.End == 1 {
				r.result.Status = Invalid
				return r.result
			}
			sym, width = unit.SymbolValue, unit.End
			chunk = chunk[width:]
		}
		if sym.Class == 0 {
			if sym.Byte >= utf8.RuneSelf {
				r.result.Status = Invalid
				return r.result
			}
			if !r.room(1) {
				return r.result
			}
			r.emit(sym.Byte, width, width != 1)
		} else {
			if !final && len(chunk) == 0 && r.p.look[sym.Class] {
				r.wait, r.width = sym, width
				return r.partial()
			}
			if !r.rewrite(sym, width, chunk) {
				return r.result
			}
		}
		r.result.Read += width
	}
	if !final {
		return r.partial()
	}
	r.done = true
	if r.inWord && r.altered {
		r.result.ChangedWords |= r.word.Classes()
	}
	if r.out != nil {
		r.out.finish(r.result)
	}
	return r.result
}

func (r *FoldReader) partial() FoldResult {
	r.result.Status = Partial
	if r.n != 0 || r.width != 0 {
		r.result.Status |= Pending
	}
	return r.result
}

func (r *FoldReader) room(n int) bool {
	if n > len(r.dst)-r.result.Bytes || n > r.p.limit-r.result.Bytes {
		r.result.Status = Overflow
		return false
	}
	return true
}

func (r *FoldReader) rewrite(sym SymbolValue, width int, tail []byte) bool {
	left, right := FoldEdge, FoldEdge
	if r.result.Bytes != 0 {
		left = r.p.classes[r.prev]
	}
	if r.p.look[sym.Class] && len(tail) != 0 {
		right = r.p.classes[tail[0]]
	}
	for _, a := range r.p.rules[sym.Class] {
		if a.Left != 0 && left&a.Left == 0 || a.Right != 0 && right&a.Right == 0 ||
			a.After != 0 && (!r.inWord || r.word.Classes()&a.After == 0) {
			continue
		}
		if a.Reject {
			break
		}
		if !r.room(len(a.Output)) {
			return false
		}
		r.result.Tags |= a.Tags
		if a.Output == "" {
			r.altered = true
			r.result.Changed = true
			if r.out != nil {
				r.out.elide(r.result.Bytes, r.result.Read, width)
			}
			return true
		}
		changed := width != 1 || len(a.Output) != 1 || a.Output[0] != sym.Byte
		for i := 0; i < len(a.Output); i++ {
			r.emit(a.Output[i], width, changed)
		}
		return true
	}
	r.result.Status = Invalid
	return false
}

func (r *FoldReader) emit(c byte, width int, changed bool) {
	pos := r.result.Bytes
	r.dst[pos] = c
	if r.spelling != nil {
		r.spelling.Push(c)
		r.seen[c>>6] |= 1 << (c & 63)
	}
	r.prev = c
	r.result.Changed = r.result.Changed || changed
	if w := r.p.words; w != nil {
		if w.Accepts(c) {
			r.inWord = true
			if r.word.state != 0 {
				r.word.state = w.class.next[r.word.state][c]
			}
			r.altered = r.altered || changed
		} else {
			if r.inWord && r.altered {
				r.result.ChangedWords |= r.word.Classes()
			}
			r.result.ChangedBreak = r.result.ChangedBreak || changed
			r.word.state = 1
			r.inWord, r.altered = false, false
		}
	}
	if r.out != nil {
		r.out.accept(c, pos, r.result.Read, width, changed, r.word)
	}
	r.result.Bytes++
}
