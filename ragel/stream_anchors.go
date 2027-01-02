package ragel

import (
	"errors"
	"math/bits"
	"slices"
	"strings"
)

// Anchor is a passive prefix output. Mode distinguishes byte zero from
// the first non-space byte. A literal may end in whitespace. Each bit
// can be produced by several alternatives on the same committed track.
type Anchor struct {
	Text      string
	Bit       uint8
	Mode      PrefixMode
	FoldASCII bool
}

// AnchorPlan is immutable. A subscription restricted to one view must
// not be treated as a negative result on any other view.
type AnchorPlan struct {
	terms     []Anchor
	tracks    TrackMask
	width     uint8
	sensitive bool
}

type anchorBinding struct {
	plan        *AnchorPlan
	base, shift uint8
}

func CompileAnchors(tracks TrackMask, terms ...Anchor) (*AnchorPlan, error) {
	if tracks == 0 || tracks&^TrackMaskAll != 0 || len(terms) == 0 {
		return nil, errors.New("ragel: expected anchor tracks and terms")
	}
	p := &AnchorPlan{tracks: tracks}
	seen := make(map[Anchor]bool, len(terms))
	for _, term := range terms {
		if term.Text == "" || term.Bit >= 64 || term.Mode > PrefixTrimSOI ||
			term.Mode == PrefixTrimSOI && trimWSLUT[term.Text[0]] {
			return nil, errors.New("ragel: invalid anchor")
		}
		if term.FoldASCII {
			// Canonicalize ASCII only. Unicode folding changes byte
			// boundaries and is a distinct projection.
			buf := []byte(term.Text)
			for i, c := range buf {
				if c >= 'A' && c <= 'Z' {
					buf[i] = c + 32
				}
			}
			term.Text = string(buf)
		}
		if seen[term] {
			continue
		}
		seen[term] = true
		p.terms = append(p.terms, term)
		p.sensitive = p.sensitive || !term.FoldASCII
		p.width = max(p.width, term.Bit+1)
	}
	slices.SortFunc(p.terms, func(a, b Anchor) int {
		if a.Bit != b.Bit {
			return int(a.Bit) - int(b.Bit)
		}
		if a.Mode != b.Mode {
			return int(a.Mode) - int(b.Mode)
		}
		if a.FoldASCII != b.FoldASCII {
			if a.FoldASCII {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Text, b.Text)
	})
	return p, nil
}

// ObserveAnchors joins the existing SOI tries. There is no per-byte
// callback and no independent lookup after the stream has advanced.
func (b *Builder) ObserveAnchors(p *AnchorPlan) error {
	if p == nil || len(p.terms) == 0 {
		return errors.New("ragel: missing anchor plan")
	}
	for _, v := range b.anchors {
		if v.plan == p {
			return nil
		}
		if v.plan.tracks == p.tracks && slices.Equal(v.plan.terms, p.terms) {
			v.plan = p
			b.anchors = append(b.anchors, v)
			return nil
		}
	}
	base, shift, ok := b.packFacts(p.width)
	if !ok {
		return errors.New("ragel: anchor output budget exceeded")
	}
	b.ensureMachine(MachineMain)
	m := &b.machines[MachineMain]
	for _, term := range p.terms {
		m.prefixes = append(m.prefixes, prefixRuleSpec{
			mode: term.Mode, tracks: p.tracks, caseless: term.FoldASCII, hasFlag: true,
			flag: FlagID(int(base)*64 + int(shift) + int(term.Bit)), lits: []string{term.Text},
		})
	}
	b.anchors = append(b.anchors, anchorBinding{p, base, shift})
	return nil
}

// AnchorFlagIDs resolves the compiled passive FlagIDs for bits set in bitMask
// of an AnchorPlan previously registered via ObserveAnchors.
func (b *Builder) AnchorFlagIDs(p *AnchorPlan, bitMask uint64) []FlagID {
	if p == nil || bitMask == 0 {
		return nil
	}
	for _, v := range b.anchors {
		if v.plan == p {
			var out []FlagID
			for m := bitMask & ((uint64(1) << p.width) - 1); m != 0; m &= m - 1 {
				bit := bits.TrailingZeros64(m)
				out = append(out, FlagID(int(v.base)*64+int(v.shift)+bit))
			}
			return out
		}
	}
	return nil
}

// Anchors reads only an already compiled and subscribed result. Width,
// case and track ownership are checked by the projection and binding.
func (v LiteralProjection) Anchors(p *AnchorPlan) (uint64, bool) {
	t := v.track
	if p == nil || t == nil || t.prog == nil || v.foldedOnly && p.sensitive || p.tracks&(1<<t.trackKind) == 0 {
		return 0, false
	}
	for _, f := range t.prog.anchors {
		if f.plan == p {
			if t.dirtyFlagWords&(1<<f.base) == 0 {
				return 0, true
			}
			return (t.flags[f.base] >> f.shift) & (uint64(1)<<p.width - 1), true
		}
	}
	return 0, false
}

// AnchorHead is the independent, bounded reader for a field without a
// corresponding stream. It shares the prefix compiler and output IDs.
// It has no reference to borrowed data or to a scan workspace.
type AnchorHead struct {
	dfa    pureTrieDFA
	output []uint64
}

// CompileHead selects one origin from this declaration. For a trimmed
// origin the caller must provide the already committed first non-space
// offset. This method never adds a second executor to a Builder.
func (p *AnchorPlan) CompileHead(mode PrefixMode) (*AnchorHead, error) {
	if p == nil {
		return nil, errors.New("ragel: missing anchor plan")
	}
	var items []trieBuildItem
	for _, a := range p.terms {
		if a.Mode == mode {
			items = append(items, trieBuildItem{lit: a.Text, caseless: a.FoldASCII, out: trieOutEntry{hasFlag: true, flag: FlagID(a.Bit)}})
		}
	}
	if len(items) == 0 {
		return nil, errors.New("ragel: no terms at anchor origin")
	}
	d, err := buildPureTrieDFA(items)
	if err != nil {
		return nil, err
	}
	head := &AnchorHead{output: make([]uint64, d.numStates)}
	for i := range head.output {
		for _, o := range d.outFlat[d.outStart[i]:d.outEnd[i]] {
			head.output[i] |= 1 << o.flag
		}
	}
	d.outStart, d.outEnd, d.outFlat = nil, nil, nil
	head.dfa = d
	return head, nil
}

// Read starts at the declared origin of an independent field and stops
// as soon as its prefix is dead. It does not search later in the field.
func (h *AnchorHead) Read(atOrigin []byte) (bits uint64) {
	d := &h.dfa
	var q uint16
	for _, c := range atOrigin {
		q = uint16(d.trans[(int(q)<<d.alphaShift)|int(d.alphaMap[c])])
		if q == uint16(DeadDFAState) {
			break
		}
		bits |= h.output[q]
	}
	return
}

// ReadTrackFrom evaluates the anchor head starting at start on ctx's active track
// without exposing the track buffer to callers.
func (h *AnchorHead) ReadTrackFrom(ctx *ActionCtx, start int) uint64 {
	if h == nil || ctx == nil || start < 0 || start >= len(ctx.trackBuf) {
		return 0
	}
	return h.Read(ctx.trackBuf[start:])
}
