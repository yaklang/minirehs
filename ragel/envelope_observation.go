package ragel

import "errors"

// ObserveContainers binds a format vocabulary to the field automaton.
// Envelope outputs are passive, including on the optional escaped track.
// No transition in this projection can fire a user action. Masks, format
// tests and reference boundaries are resolved before field delivery.
func (b *Builder) ObserveContainers(plan *WireFormatPlan, escaped bool) error {
	if plan == nil || plan.spec.MaxBytes < 4 || plan.spec.MaxBytes > viewScratchCap {
		return errors.New("ragel: invalid container width")
	}
	if prev := b.viewTerms.envelope; prev != nil {
		if prev.plan == plan && prev.escaped == escaped {
			return nil
		}
		return errors.New("ragel: overlapping container plans")
	}
	if escaped && b.viewTerms.jsonLimit != 0 && b.viewTerms.jsonLimit != plan.spec.MaxBytes {
		return errors.New("ragel: incompatible container escape budget")
	}
	def, err := compileEnvelope(plan, escaped)
	if err != nil {
		return err
	}
	if plan.spec.Reference != nil {
		if err = b.ObserveReference(plan.spec.Reference); err != nil {
			return err
		}
	}
	if escaped {
		b.viewTerms.jsonLimit = plan.spec.MaxBytes
	}
	b.viewTerms.envelope = def
	return nil
}

const (
	envelopeBase        = 96 // first free passive output after views and variants
	envelopeTextLimit   = 32
	envelopePrefixLimit = 16
	envelopeLookahead   = 32
)

type envelopeProgram struct {
	plan             *WireFormatPlan
	escaped          bool
	outputs          []envelopeOutput
	embedded, braced uint32
	hexStarts        [4]uint64
	kindStart        [256]uint32
}
type envelopeKind byte

const (
	envMask envelopeKind = iota
	envSample
	envMarker
	envLead
	envTransfer
	envCompact
)

type envelopeOutput struct {
	word      string
	exact     uint64
	kind      envelopeKind
	slot, bit uint8
}

func compileEnvelope(p *WireFormatPlan, escaped bool) (*envelopeProgram, error) {
	r := &envelopeProgram{plan: p, escaped: escaped}
	if len(p.textRules) > envelopeTextLimit || len(p.hexRules) > envelopePrefixLimit || len(p.b64Prefixes) > envelopePrefixLimit {
		return nil, errors.New("ragel: too many container alternatives")
	}
	add := func(word string, k envelopeKind, i, b int) {
		v := envelopeOutput{kind: k, slot: uint8(i), bit: uint8(b), word: word}
		for j := 0; j < len(word); j++ {
			v.exact = v.exact<<8 | uint64(word[j])
		}
		r.outputs = append(r.outputs, v)
	}
	for i, m := range p.spec.Masks {
		if m == nil {
			continue
		}
		for _, t := range m.terms {
			add(t.Text, envMask, i, t.Bit)
		}
	}
	if m := p.spec.JWSSampleMask; m != nil {
		for _, t := range m.terms {
			if t.Bit < 64 {
				add(t.Text, envSample, 0, t.Bit)
			}
		}
	}
	for i := range p.textRules {
		t := &p.textRules[i]
		res := uint32(1) << i
		switch t.kind {
		case WireTextColonLenQuoted, WireTextColonLenBraced, WireTextEmbeddedColonLenQuoted:
			for c := range r.kindStart {
				if byteInMask4(&t.leadSet, byte(c)) {
					r.kindStart[c] |= res
				}
			}
			if t.kind == WireTextEmbeddedColonLenQuoted {
				r.embedded |= res
			} else if t.kind == WireTextColonLenBraced {
				r.braced |= res
			}
		case WireTextAngleMarkup:
			for _, s := range t.foldPrefixes {
				add(s, envLead, i, 0)
			}
		case WireTextMarkerSet:
			for _, v := range t.markers {
				if len(v) > 8 {
					return nil, errors.New("ragel: container marker exceeds exact history")
				}
				add(string(v), envMarker, i, 0)
			}
		}
	}
	for i, prefix := range p.b64Prefixes {
		if len(prefix.text) > 8 {
			return nil, errors.New("ragel: transfer prefix exceeds exact history")
		}
		for _, c := range prefix.text {
			if tokenSextets[c] >= 256 {
				return nil, errors.New("ragel: invalid transfer prefix")
			}
		}
		add(string(prefix.text), envTransfer, i, 0)
	}
	for i := range p.binaryRules {
		v := &p.binaryRules[i]
		if v.prefixOff < 0 || v.subOffset < 0 || v.prefixOff > envelopeLookahead-len(v.prefix) || v.byteAt >= envelopeLookahead || v.subOffset > envelopeLookahead-len(v.subBytes) {
			return nil, errors.New("ragel: signature exceeds fixed header budget")
		}
	}
	for i := range p.hexRules {
		v := &p.hexRules[i]
		if len(v.decodedPrefix) > envelopeLookahead {
			return nil, errors.New("ragel: hex header exceeds signature budget")
		}
		for j := range r.hexStarts {
			r.hexStarts[j] |= v.leadSet[j]
		}
	}
	if p.jwsEnabled {
		add(string(rfc7515ObjPrefix), envCompact, 0, 0)
	}
	if len(r.outputs)+envelopeBase > 65536 {
		return nil, errors.New("ragel: too many container outputs")
	}
	return r, nil
}

func (g *envelopeProgram) augment(a []acItem) []acItem {
	for i, t := range g.outputs {
		a = append(a, acItem{keyBytes: []byte(t.word), entry: acOutEntry{viewOnly: true, targetIdx: uint16(envelopeBase + i)}})
	}
	return a
}

// ContainerFacts is a value snapshot. Absent plans, partial delivery and
// mismatched view identities must never be interpreted as an empty match.
type ContainerFacts struct {
	Facts  WireFormatFacts
	Bytes  int
	Status GrammarStatus
}

func (p *WireFormatPlan) Containers(o RegionOutput, v ViewSpec) (ContainerFacts, bool) {
	sc := o.lane
	if p == nil || sc == nil || sc.envelopes == nil || o.delivery == nil || o.delivery.activeLane != sc || sc.rawTrack.prog == nil ||
		sc.Stats.ZeroSignalCertified || sc.Stats.FastScalarCertified || sc.Stats.BytesTotal != o.width {
		return ContainerFacts{}, false
	}
	g := sc.rawTrack.prog.viewTerms.envelope
	if g == nil || g.plan != p {
		return ContainerFacts{}, false
	}
	n := o.width
	t := &sc.envelopes.raw
	var ref *referenceLane
	switch v.Kind {
	case ViewRaw:
		if sc.references != nil {
			ref = &sc.references.raw
		}
	case ViewDecoded:
		if !sc.Stats.HasDecoded {
			return ContainerFacts{}, false
		}
		n = sc.Stats.NormLen
		t = &sc.envelopes.decoded
		if sc.references != nil {
			ref = &sc.references.decoded
		}
	case ViewJSON:
		if !g.escaped || n > p.spec.MaxBytes || v.MaxBytes > 0 && n > v.MaxBytes {
			return ContainerFacts{}, false
		}
		if sc.escaped.active {
			s, _, ok := sc.rawTrack.prog.viewTerms.materialized(sc, v, n)
			if !ok {
				return ContainerFacts{}, false
			}
			t = &sc.envelopes.escaped
			n = s.prefix + s.emitted
			ref = s.reference
		} else {
			if sc.Stats.Backslashes != 0 || v.JSONStrict && !sc.Stats.ValidUTF8 {
				return ContainerFacts{}, false
			}
			if sc.references != nil {
				ref = &sc.references.raw
			}
		}
	default:
		return ContainerFacts{}, false
	}
	if !t.sealed || n < 4 || t.values.Bytes != n || n > p.spec.MaxBytes || v.MaxBytes > 0 && n > v.MaxBytes {
		return ContainerFacts{}, false
	}
	out := t.values
	if p.spec.Reference != nil && ref != nil && t.end >= 4 {
		out.Facts.Authority = ref.decision
	}
	return out, true
}
