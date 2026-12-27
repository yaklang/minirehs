package ragel

import (
	"errors"
	"math/bits"
	"slices"
)

// LexicalPlan binds a declaration to the existing stream's AC and
// prefix/suffix machines. A standalone field uses the same WordIDs and
// grammar states. The envelope excludes outer ASCII whitespace. Terms
// must start and end with a non-whitespace byte, so trimming cannot
// introduce or lose interior matches.
type LexicalPlan struct {
	words         []Word
	lex           grammarLexicon
	runs          []WordRun
	caseSensitive bool
}

// WordRun extends the first matching prefix or substring over a byte
// alphabet. The first nonmember terminates it (and is not included).
// No run bytes are kept. An empty alphabet captures just the head.
// Up to two independent runs can be retained per plan.
type WordRun struct {
	Head     WordID
	Alphabet [4]uint64
}

// WordRange includes the head. Positions are relative to the submitted
// track, including its leading whitespace. Stopped distinguishes a
// delimiter from EOF. The zero range means the head was not seen.
type WordRange struct {
	Start, End int
	Stopped    bool
}

type LexicalFacts struct {
	Words   uint64
	Classes Class
	Runs    [2]WordRange
}

func (f LexicalFacts) Has(id WordID) bool { return f.Words&idBit(uint64(id)) != 0 }

func CompileLexicalPlan(words []Word, runs ...WordRun) (*LexicalPlan, error) {
	p := new(LexicalPlan)
	if len(words) == 0 || len(runs) > len(LexicalFacts{}.Runs) {
		return nil, errors.New("ragel: invalid lexical plan size")
	}
	if err := p.lex.compile(words); err != nil {
		return nil, err
	}
	for _, w := range words {
		p.caseSensitive = p.caseSensitive || !w.FoldASCII
		if trimWSLUT[w.Text[0]] || trimWSLUT[w.Text[len(w.Text)-1]] {
			return nil, errors.New("ragel: lexical anchor includes outer space")
		}
	}
	for _, r := range runs {
		const letters = uint64(0x3ffffff) << 1
		if (r.Alphabet[1]^(r.Alphabet[1]>>32))&letters != 0 {
			p.caseSensitive = true
		}
		if idBit(uint64(r.Head))&(p.lex.modes[WordContains]|p.lex.modes[WordPrefix]) == 0 {
			return nil, errors.New("ragel: run requires a prefix or substring head")
		}
	}
	p.words = slices.Clone(words)
	p.runs = slices.Clone(runs)
	return p, nil
}

type lexicalBinding struct {
	plan *LexicalPlan
	bank uint8
	ids  [2]SubMachineID
}

// ObserveLexicon adds passive outputs. Only a matching head wakes
// the bounded continuation. It starts on the next byte and parks on
// the first delimiter. It cannot change rule flags or enter a parser.
func (b *Builder) ObserveLexicon(p *LexicalPlan) {
	if p == nil || len(p.words) == 0 {
		panic("ragel: missing lexical plan")
	}
	for _, v := range b.lexical {
		if v.plan == p {
			return
		}
		if slices.Equal(v.plan.words, p.words) && slices.Equal(v.plan.runs, p.runs) {
			v.plan = p
			b.lexical = append(b.lexical, v)
			return
		}
	}
	v := lexicalBinding{plan: p, bank: b.reserveFacts(1)}
	var delim [4]uint64
	for i := 0; i < 256; i++ {
		if !grammarIdent(byte(i)) {
			delim[i>>6] |= 1 << (i & 63)
		}
	}
	for _, w := range p.words {
		flag := FlagID(int(v.bank)*64 + int(w.ID) - 1)
		var e Expr
		switch w.Match {
		case WordPrefix:
			b.PrefixFlag(PrefixTrimSOI, w.FoldASCII, flag, w.Text)
		case WordSuffix:
			b.TrimSuffixFlag(w.FoldASCII, flag, w.Text)
		case WordExact:
			b.ExactTrimFlag(w.FoldASCII, flag, w.Text)
		case WordContains, WordBoundary:
			if w.FoldASCII {
				e = b.LitI(w.Text)
			} else {
				e = b.Lit(w.Text)
			}
			if w.Match == WordBoundary {
				e = b.GuardPrevBoundary(delim, b.GuardNextBoundary(delim, e))
			}
			b.RuleFlag(flag, e)
		}
		for j, r := range p.runs {
			if r.Head != w.ID {
				continue
			}
			id := b.RegisterTrackState("lexical extent", false, func() TrackState { return &wordExtent{alphabet: r.Alphabet} })
			v.ids[j] = id
			start := func(c *ActionCtx) {
				if c.tr.subEnteredMask&(1<<id) != 0 {
					return
				}
				c.EnterSubMachine(id)
				s := c.tr.subs[id].(*wordExtent)
				s.r = WordRange{Start: c.MatchStart(), End: c.MatchEnd()}
			}
			if w.Match == WordPrefix {
				b.OnPrefix(PrefixTrimSOI, w.FoldASCII, start, w.Text)
			} else {
				b.OnMatch(e, start)
			}
		}
	}
	b.lexical = append(b.lexical, v)
}

type wordExtent struct {
	alphabet [4]uint64
	r        WordRange
}

func (s *wordExtent) Reset() { s.r = WordRange{} }
func (s *wordExtent) Step(ctx *ActionCtx, b byte) bool {
	if ctx.MatchStart() < s.r.End {
		return true
	}
	return s.r.advance(&s.alphabet, b)
}
func (s *wordExtent) OnEOF(*ActionCtx) {}
func (r *WordRange) advance(a *[4]uint64, b byte) bool {
	if a[b>>6]&(uint64(1)<<(b&63)) == 0 {
		r.Stopped = true
		return false
	}
	r.End++
	return true
}

// Lexical reads already committed outputs. Never infer a negative result
// on a different plan, a deferred lane or a missing view.
func (v LiteralProjection) Lexical(p *LexicalPlan) (f LexicalFacts, known bool) {
	t := v.track
	if p == nil || t == nil || t.prog == nil || v.foldedOnly && p.caseSensitive {
		return
	}
	for _, b := range t.prog.lexical {
		if b.plan != p {
			continue
		}
		if t.dirtyFlagWords&(1<<b.bank) != 0 {
			f.Words = t.flags[b.bank]
			f.Classes = p.lex.classify(f.Words)
			for j := range p.runs {
				id := b.ids[j]
				if t.subEnteredMask&(1<<id) != 0 {
					f.Runs[j] = t.subs[id].(*wordExtent).r
				}
			}
		}
		return f, true
	}
	return
}

// Read projects one independent span with no existing stream. Track
// positions are kept even for a trimmed field. Runs include trailing
// whitespace only if it belongs to the continuation alphabet.
func (p *LexicalPlan) Read(src []byte) LexicalFacts {
	return p.ReadWithMask(src, nil)
}

// ReadWithMask is the standalone reader with an optional complete
// alphabet, accumulated only when the caller does not already have it.
func (p *LexicalPlan) ReadWithMask(src []byte, mask *[4]uint64) LexicalFacts {
	var x LexicalCursor
	x.Reset(p)
	if mask != nil {
		*mask = [4]uint64{}
	}
	for _, c := range src {
		if mask != nil {
			mask[c>>6] |= 1 << (c & 63)
		}
		x.Push(c)
	}
	result, _, _ := x.Facts()
	return result
}

// LexicalCursor subscribes to a single spelling, regardless of physical
// cuts or decoder buffering. It retains no source bytes or mutable plan
// state. Reset before binding to a new field.
type LexicalCursor struct {
	plan             *LexicalPlan
	state            wordState
	result           LexicalFacts
	lastSuffix       uint64
	active           uint8
	width, lead, end int
}

func (x *LexicalCursor) Reset(p *LexicalPlan) { *x = LexicalCursor{plan: p} }

// Push consumes one committed symbol. Whitespace following a potential
// terminal match is provisional until another non-blank symbol arrives.
func (x *LexicalCursor) Push(c byte) {
	if x.plan == nil {
		return
	}
	i := x.width
	x.width++
	if x.active != 0 {
		x.extend(c)
	}
	if trimWSLUT[c] {
		if i == x.lead {
			x.lead++
			return
		}
	} else {
		x.end = i + 1
	}
	p := x.plan
	if p.lex.ac[0] == nil && p.lex.modes[WordBoundary]|p.lex.modes[WordExact] == 0 {
		next, hit, _ := p.lex.ac[1].step(int(x.state.ac[1]), c)
		x.state.ac[1] = next
		hit &^= x.result.Words
		if !trimWSLUT[c] {
			x.lastSuffix = hit & p.lex.modes[WordSuffix]
		}
		if hit == 0 {
			return
		}
		direct := hit & p.lex.modes[WordContains]
		for prefix := hit & p.lex.modes[WordPrefix]; prefix != 0; prefix &= prefix - 1 {
			k := bits.TrailingZeros64(prefix)
			if i+1-x.lead == int(p.lex.size[k]) {
				direct |= 1 << k
			}
		}
		if direct != 0 {
			x.accept(direct)
		}
		return
	}
	direct := x.state.textStep(&p.lex, c, i-x.lead, x.result.Words)
	if !trimWSLUT[c] {
		x.lastSuffix = x.state.suffix
	}
	if direct != 0 {
		x.accept(direct)
	}
}

func (x *LexicalCursor) extend(c byte) {
	for a := x.active; a != 0; a &= a - 1 {
		j := bits.TrailingZeros8(a)
		if !x.result.Runs[j].advance(&x.plan.runs[j].Alphabet, c) {
			x.active &^= 1 << j
		}
	}
}
func (x *LexicalCursor) accept(direct uint64) {
	x.result.Words |= direct
	for i, r := range x.plan.runs {
		if direct&idBit(uint64(r.Head)) == 0 {
			continue
		}
		x.result.Runs[i] = WordRange{Start: x.width - int(x.plan.lex.size[r.Head-1]), End: x.width}
		x.active |= 1 << i
	}
}

// Facts closes the current prefix without modifying the cursor.
// The two offsets delimit the trimmed field, in view coordinates.
func (x *LexicalCursor) Facts() (LexicalFacts, int, int) {
	if x == nil || x.plan == nil {
		return LexicalFacts{}, 0, 0
	}
	f := x.result
	f.Words |= x.state.right | x.lastSuffix
	f.Classes = x.plan.lex.classify(f.Words)
	return f, x.lead, max(x.lead, x.end)
}
