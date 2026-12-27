package ragel

import (
	"bytes"
	"errors"
	"math/bits"
	"slices"
	"unicode"
)

// LiteralRange summarizes complete occurrences of a single literal.
// FirstEnd is exclusive, LastStart is inclusive. A zero FirstEnd means
// absent. These extrema answer prefix and suffix queries, not interior ones.
type LiteralRange struct {
	FirstEnd, LastStart int
}

func (r LiteralRange) InPrefix(end int) bool   { return r.FirstEnd != 0 && r.FirstEnd <= end }
func (r LiteralRange) InSuffix(start int) bool { return r.FirstEnd != 0 && r.LastStart >= start }

// LiteralBounds uses declaration order. Coordinates belong to the original
// spelling of this track, without trimming or mapping to another track.
type LiteralBounds [4]LiteralRange

// LiteralTerm describes a byte substring. FoldASCII folds A-Z only.
type LiteralTerm struct {
	Text      string
	FoldASCII bool
}

// LiteralBoundsPlan shares the main AC when bound. Independent spans
// use a single Shift-And register for all terms, including mixed case modes.
type LiteralBoundsPlan struct {
	terms      []LiteralTerm
	pos        literalPositions
	sensitive  bool
	singleRoot bool
	root       byte
}

// CompileLiteralBounds accepts one to four non-empty literals totalling
// at most 64 bytes. A folded term must not cause LitI to expand a non-ASCII
// case pair: the standalone bit positions would no longer be equivalent.
func CompileLiteralBounds(terms ...LiteralTerm) (*LiteralBoundsPlan, error) {
	if len(terms) == 0 || len(terms) > len(LiteralBounds{}) {
		return nil, errors.New("ragel: invalid literal bounds count")
	}
	p := &LiteralBoundsPlan{terms: slices.Clone(terms)}
	for i, w := range terms {
		if len(w.Text) == 0 || len(w.Text) > 64-bits.Len64(p.pos.ends) {
			return nil, errors.New("ragel: invalid literal bounds width")
		}
		if w.FoldASCII {
			for _, r := range w.Text {
				if r > unicode.MaxASCII && unicode.SimpleFold(r) != r {
					return nil, errors.New("ragel: literal bounds require ASCII-only case folding")
				}
			}
		}
		p.pos.appendWord(w.Text, i, w.FoldASCII)
		p.sensitive = p.sensitive || !w.FoldASCII
	}
	// Only skip at the root and only when exactly one input byte can
	// start any term. A partial match always consumes the very next byte.
	for c, mask := range p.pos.accept {
		if mask&p.pos.starts != 0 {
			if p.singleRoot {
				p.singleRoot = false
				break
			}
			p.singleRoot, p.root = true, byte(c)
		}
	}
	return p, nil
}

// ObserveLiteralBounds attaches only match outputs. There are no per-byte
// callbacks, rule flags, registers, or submachines. Rebinding a plan is a no-op.
func (b *Builder) ObserveLiteralBounds(p *LiteralBoundsPlan) {
	if p == nil || len(p.terms) == 0 {
		panic("ragel: missing literal bounds plan")
	}
	if slices.Contains(b.bounds, p) {
		return
	}
	slot := len(b.bounds)
	b.bounds = append(b.bounds, p)
	for i, w := range p.terms {
		var e Expr
		if w.FoldASCII {
			e = b.LitI(w.Text)
		} else {
			e = b.Lit(w.Text)
		}
		b.OnMatch(e, func(c *ActionCtx) {
			t := c.tr
			if len(t.bounds) == 0 {
				t.bounds = t.bounds[:cap(t.bounds)]
				clear(t.bounds)
			}
			t.bounds[slot][i].add(c.MatchStart(), c.MatchEnd())
		})
	}
}

func (r *LiteralRange) add(start, end int) {
	if r.FirstEnd == 0 {
		r.FirstEnd = end
	}
	r.LastStart = start
}

// Bounds borrows only complete, bound observations. A folded-only
// projection cannot establish exact spelling.
func (v LiteralProjection) Bounds(p *LiteralBoundsPlan) (LiteralBounds, bool) {
	t := v.track
	if t == nil || t.prog == nil || p == nil || v.foldedOnly && p.sensitive {
		return LiteralBounds{}, false
	}
	i := slices.Index(t.prog.bounds, p)
	if i < 0 {
		return LiteralBounds{}, false
	}
	if len(t.bounds) == 0 {
		return LiteralBounds{}, true
	}
	return t.bounds[i], true
}

// ReadMargins reads at most the first head and last tail bytes, visiting
// overlaps once. For a gap restart at the suffix, retaining absolute offsets.
// Results are valid only for prefixes/suffixes inside the selected margins.
func (p *LiteralBoundsPlan) ReadMargins(src []byte, head, tail int) (out LiteralBounds) {
	end := min(len(src), max(0, head))
	start := len(src) - min(len(src), max(0, tail))
	if end >= start {
		p.read(src, 0, &out)
	} else {
		p.read(src[:end], 0, &out)
		p.read(src[start:], start, &out)
	}
	return
}

func (p *LiteralBoundsPlan) read(src []byte, base int, out *LiteralBounds) {
	var state uint64
	for i := 0; i < len(src); i++ {
		if p.singleRoot && state == 0 {
			skip := bytes.IndexByte(src[i:], p.root)
			if skip < 0 {
				return
			}
			i += skip
			state = p.pos.starts
		} else {
			state = (state<<1 | p.pos.starts) & p.pos.accept[src[i]]
		}
		for hits := state & p.pos.ends; hits != 0; hits &= hits - 1 {
			k := p.pos.result[bits.TrailingZeros64(hits)]
			end := base + i + 1
			out[k].add(end-len(p.terms[k].Text), end)
		}
	}
}
