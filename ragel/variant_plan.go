package ragel

import (
	"errors"
	"math/bits"
	"sync"
)

// VariantSpec describes readers of a single source stream. Base and Extra
// use separate 16-bit namespaces. Search accepts a prefix of any run of
// ASCII; First accepts the body of the first delimited pair, including its
// padding. The application owns the languages and chooses how to combine
// the outputs. Limits are in bytes of the immediate parent spelling.
type VariantSpec struct {
	// SourceLimit bounds activation by original field width for each
	// role. A zero entry subscribes at all widths, including oversize
	// edge windows. Suppressed roles report unavailable.
	SourceLimit [MaxFieldRoles]int
	// Zero leaves all roles subscribed to both spellings. A restricted
	// role can never request the other spelling after field commit.
	FormOnly, LiteralOnly                                 uint64
	FoldTriggers                                          [4]uint64
	Base, Extra                                           *LiteralMask
	Form, Literal                                         *PercentPlan
	Fold                                                  *FoldPlan
	Escape                                                *EscapePlan
	Search, First                                         *ASCIIClassifier
	Start, End                                            [2]byte
	Ident                                                 [4]uint64
	Quote, OptionalLead                                   byte
	Window, Tail, MinPrefix, MinWidth                     int
	Limit, Rewrite, SearchLimit, FirstLimit, MinPattern   int
	Radix, InnerRadix, MinQuoted, MaxQuoted, MinPrintable int
}

type VariantPlan struct {
	spec     VariantSpec
	soloOnce sync.Once
	soloAC   acDFA
}

func CompileVariantPlan(s VariantSpec) (*VariantPlan, error) {
	for _, limit := range s.SourceLimit {
		if limit < 0 {
			return nil, errors.New("ragel: negative variant source width")
		}
	}
	for _, m := range [...]*LiteralMask{s.Base, s.Extra} {
		if m == nil || len(m.terms) == 0 || m.maxLen > 128 {
			return nil, errors.New("ragel: invalid variant dictionary")
		}
		for _, v := range m.terms {
			if v.Bit >= 16 {
				return nil, errors.New("ragel: variant output exceeds 16 bits")
			}
		}
	}
	if s.FormOnly&s.LiteralOnly != 0 || s.Form == nil || s.Literal == nil || s.Form.options != (PercentOptions{PlusAsSpace: true, AllowMalformed: true, PreserveEscapedNUL: true}) ||
		s.Literal.options != (PercentOptions{AllowMalformed: true, PreserveEscapedNUL: true}) ||
		s.Fold == nil || s.Fold.words != nil || s.Fold.limit < 1 || s.Fold.limit > 512 || s.Escape == nil || !s.Escape.keep || !s.Escape.byteOnly ||
		s.Search == nil || s.First == nil || s.MinPattern < 1 || s.SearchLimit < s.MinPattern || s.FirstLimit < s.MinPattern ||
		s.MinPrefix < 1 || s.MinWidth < s.MinPrefix || s.Limit < s.MinWidth || s.Limit > viewScratchCap || s.Window < 1 || s.Window > s.Tail ||
		s.Tail < s.MinWidth || s.Tail > s.Limit || s.Rewrite < 1 || s.Rewrite > s.Tail || s.Radix < 8 || s.Radix > s.Tail ||
		s.InnerRadix < 8 || s.InnerRadix > s.Radix || s.MinQuoted < 8 || s.MaxQuoted < s.MinQuoted || s.MaxQuoted > s.Radix ||
		s.MinPrintable < 0 || s.MinPrintable > 100 {
		return nil, errors.New("ragel: invalid variant chain or budget")
	}
	return &VariantPlan{spec: s}, nil
}

// ObserveVariants joins an existing continuation. A continued view and
// a variant of that view share both decoding and AC transitions.
func (b *Builder) ObserveVariants(p *VariantPlan) error {
	if p == nil || (b.viewTerms.variants != nil && b.viewTerms.variants != p) || b.viewTerms.continuePlan == nil ||
		b.viewTerms.continuePlan.options != p.spec.Form.options || b.viewTerms.pctLimit < p.spec.Limit || b.viewTerms.continueLimit > p.spec.Tail {
		return errors.New("ragel: missing or incompatible variant source")
	}
	b.viewTerms.variants = p
	return nil
}

// VariantHits records the two disjoint dictionaries without imposing
// decision policy. Pattern bits are reported only for complete patterns.
type VariantHits struct {
	Base, Extra   uint16
	Search, First uint64
}
type RadixHits struct {
	Decoded         bool
	Primary, Nested VariantHits
}
type VariantLayer struct {
	Bytes          int
	Direct, Folded VariantHits
	Transfer       RadixHits
}
type VariantFacts struct {
	Bytes                             int
	Direct, Folded, Unescaped, Elided VariantHits
	Tail, TailDecoded                 VariantHits
	Padded, Shortened                 bool
	Transfer, WithoutLead             RadixHits
	Layers                            [4]VariantLayer
}

// Projection returns only committed facts, by value. Expired, incomplete
// and unsubscribed views do not synthesize empty successful observations.
func (p *VariantPlan) Projection(o RegionOutput, k TrackKind, form bool) (VariantFacts, bool) {
	sc := o.lane
	if p == nil || sc == nil || o.delivery == nil || o.delivery.activeLane != sc || sc.variants == nil ||
		sc.Stats.FastScalarCertified || sc.Stats.ZeroSignalCertified || sc.rawTrack.prog == nil || sc.rawTrack.prog.viewTerms.variants != p ||
		o.width != sc.Stats.BytesTotal || o.width <= 0 {
		return VariantFacts{}, false
	}
	c := &sc.variants.raw
	if k == TrackDecoded {
		if !sc.Stats.HasDecoded || sc.Stats.NormLen == 0 {
			return VariantFacts{}, false
		}
		c = &sc.variants.decoded
	} else if k != TrackRaw {
		return VariantFacts{}, false
	}
	if !c.sealed || c.base.n != o.Meta().Length(k) || form && c.literalOnly || !form && c.formOnly {
		return VariantFacts{}, false
	}
	return c.result(&p.spec, form), true
}

// A suffix need only remember the rightmost origin for each output.
// Shorter overlapping words ending in the same state dominate longer
// words with the same bit. Rows are shared through AC failure links.
type variantOutput struct {
	mask   uint32
	length [32]uint8
}

func (o *variantOutput) accept(i, n int) {
	if o.length[i] == 0 || n < int(o.length[i]) {
		o.length[i] = uint8(n)
	}
	o.mask |= 1 << i
}
func (o *variantOutput) inherit(s *variantOutput) {
	for m := s.mask; m != 0; m &= m - 1 {
		i := bits.TrailingZeros32(m)
		o.accept(i, int(s.length[i]))
	}
}
func variantBits(u uint32) VariantHits { return VariantHits{Base: uint16(u), Extra: uint16(u >> 16)} }
func (v *VariantHits) merge(w VariantHits) {
	v.Base |= w.Base
	v.Extra |= w.Extra
	v.Search |= w.Search
	v.First |= w.First
}

type variantMatch struct {
	state int
	found uint32
}

func (m *variantMatch) step(a *acDFA, b byte) {
	i := m.state*a.stride + int(a.alphaMap[b])
	if a.use32 {
		m.state = int(a.trans32[i] & 0x7fffffff)
	} else {
		m.state = int(a.trans16[i] & 0x7fff)
	}
	m.join(a, m.state)
}
func (m *variantMatch) join(a *acDFA, state int) {
	m.state = state
	if x := a.variants[state]; x != nil {
		m.found |= x.mask
	}
}
