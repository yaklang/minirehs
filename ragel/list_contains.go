package ragel

import (
	"errors"
	"math/bits"
)

// WithValueContains adds a case-folded substring output to the raw
// value machine. It shares the delimiter cursor, including dictionary state. The bit is valid exactly when FormsKnown
// holds, independently of admission decisions and percent spellings.
// Terms must be nonempty graphic ASCII, excluding the field separator.
// The packed dictionary has 64 positions including one stop per term.
func (g *ListProgram) WithValueContains(bit uint64, words ...string) (*ListProgram, error) {
	if g == nil || g.members != nil || g.fields == nil || g.fields.forms == nil || g.fields.contains != nil || g.fields.windows != nil && g.fields.windows.bits&bit != 0 || len(words) == 0 || bits.OnesCount64(bit) != 1 {
		return nil, errors.New("ragel: invalid value word declaration")
	}
	for _, mask := range g.fields.forms.output {
		if mask&bit != 0 {
			return nil, errors.New("ragel: conflicting value word bit")
		}
	}
	names, err := CompileNamePlan(NameSpec{Contains: words})
	if err != nil {
		return nil, err
	}
	p := &listContains{output: bit}
	var pos int
	for i, term := range words {
		if len(term)+1 > 64-pos {
			return nil, errors.New("ragel: value word position limit")
		}
		p.begin |= 1 << pos

		src := bits.TrailingZeros64(names.words[i]) - len(term) + 1
		for n := range len(term) {
			c := term[n]
			if c < '!' || c > '~' || g.fields.table[c]&listSplit != 0 {
				return nil, errors.New("ragel: invalid value word symbol")
			}
			// Use the name compiler's ASCII equivalence classes.
			for x := range p.byteStep {
				if names.key[x].positions&(1<<(src+n)) != 0 {
					p.byteStep[x] |= 1 << (pos + n)
				}
			}
		}
		pos += len(term)
		p.last |= 1 << (pos - 1)
		pos++
	}
	out := *g
	field := *g.fields
	field.contains = p
	out.fields = &field
	return &out, nil
}

type listContains struct {
	begin, last, output uint64

	byteStep [128]uint64
}
type listWordState struct{ active, seen uint64 }

func (x *listWordState) step(p *listContains, c byte) {
	x.active = (x.active<<1 | p.begin) & p.byteStep[c&127]
	x.seen |= x.active
}
func (x listWordState) publish(p *listContains, out *ListValue) {
	if p != nil && out.FormsKnown && x.seen&p.last != 0 {
		out.Forms |= p.output
	}
}
