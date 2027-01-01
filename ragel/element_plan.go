package ragel

import (
	"errors"
	"slices"
	"sync"
)

// ElementSpec describes a bounded, quote-aware tagged language. All names,
// values and edge markers are caller vocabulary. Bit positions returned by
// the three classifiers have the roles below. Suppression is local to the
// element whose attribute matched, never to the remainder of the field.
type ElementSpec struct {
	Instruction                      string // allowed initial processing-instruction identifier
	Limit, MaxDepth                  int
	Names, Attributes, Values        *ASCIIClassifier
	InDocument, InAttributes, InBody *LiteralMask
	Markers                          []string
	AttributePairs                   *DeclBlockSpec
}

const (
	ElementMarked uint64 = 1 << iota
	ElementIgnoreAttributes
)
const (
	AttributeSignal uint64 = 1 << iota
	AttributeBinding
	AttributeLabel
	AttributeMode
	AttributePairs
)

type ElementPlan struct {
	spec     ElementSpec
	soloOnce sync.Once
	soloAC   acDFA
}

// ElementFacts is a detached summary. Marker bits refer to the caller's
// dictionary in declaration order. Positions are half-open on this view.
type ElementFacts struct {
	Start, End, BodyEnd                    int
	From, To                               int
	Head, Tail, Found                      uint16
	Balanced, Invalid, Pending, Overflow   bool
	Marked, DocumentMatch, AttributeMatch  bool
	Signal, BracedSignal, CallWithoutArrow bool
	BodyAttributes, Binding, Label         bool
	FirstSuppressed, ObjectBody            bool
	BracedCount                            uint8
	PairBits                               uint64
}

const (
	elementInDocument = iota
	elementInAttributes
	elementInBody
	elementMarkers
)

func CompileElements(s ElementSpec) (*ElementPlan, error) {
	if s.MaxDepth <= 0 {
		s.MaxDepth = 32
	}
	if len(s.Instruction) > 64 {
		return nil, errors.New("ragel: excessive instruction name")
	}
	for _, d := range []*ASCIIClassifier{s.Names, s.Attributes, s.Values} {
		if d != nil && len(d.next) < 2 {
			return nil, errors.New("ragel: empty element classifier")
		}
	}
	if s.Limit < 3 || s.Limit > 32768 || s.MaxDepth > 32 || len(s.Markers) > 16 {
		return nil, errors.New("ragel: invalid element bounds")
	}
	for _, term := range s.Markers {
		if len(term) == 0 || len(term) > 255 || scopeSpace(term[0]) || scopeSpace(term[len(term)-1]) {
			return nil, errors.New("ragel: invalid element marker")
		}
	}
	for _, m := range []*LiteralMask{s.InDocument, s.InAttributes, s.InBody} {
		if m != nil && m.maxLen > 255 {
			return nil, errors.New("ragel: scoped literal exceeds 255 bytes")
		}
	}
	s.Markers = slices.Clone(s.Markers)
	if s.AttributePairs != nil {
		d := *s.AttributePairs
		if d.Delim == ' ' || d.AllowEqFallback || d.LinePrefixClass != nil || d.ValMasks != ([4]*LiteralMask{}) {
			return nil, errors.New("ragel: invalid inline pair grammar")
		}
		if d.Delim == 0 {
			d.Delim = ':'
		}
		d.PairRules = slices.Clone(d.PairRules)
		s.AttributePairs = &d
	}
	return &ElementPlan{spec: s}, nil
}

func (p *ElementPlan) augment(a []acItem) []acItem {
	for k, m := range []*LiteralMask{p.spec.InDocument, p.spec.InAttributes, p.spec.InBody} {
		if m != nil {
			for _, term := range m.terms {
				a = scopeTerm(a, k, term.Text)
			}
		}
	}
	for k, t := range p.spec.Markers {
		a = scopeTerm(a, elementMarkers+k, t)
	}
	return a
}

// ObserveElements joins the region scanner's existing physical, normalized
// and explicitly subscribed transport views. No new decoder is created.
func (b *Builder) ObserveElements(p *ElementPlan) error {
	if p == nil {
		return errors.New("ragel: nil element plan")
	}
	u := &scopeProgram{}
	if old := b.viewTerms.scopes; old != nil {
		if old.elements != nil && old.elements != p {
			return errors.New("ragel: conflicting element grammar")
		}
		*u = *old
	}
	u.elements = p
	u.wake['<'] = true
	b.viewTerms.scopes = u
	return nil
}

// Capture requires a matching closed field. It never starts an analyzer.
func (p *ElementPlan) Capture(f RegionFacts, v ViewSpec) (ElementFacts, bool) {
	x := f.scope(v)
	if p != nil && x != nil && x.plan.elements == p && x.width > p.spec.Limit {
		return ElementFacts{Overflow: true, From: -1, To: -1}, false
	}
	if p == nil || x == nil || x.plan.elements != p || x.width < 3 || !x.elements.seen {
		return ElementFacts{}, false
	}
	return x.elements.data.out, true
}
