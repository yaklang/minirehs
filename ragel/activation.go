package ragel

import (
	"errors"
	"math/bits"
)

// Classes used by an ActivationPlan's SymbolMap. The map, escapes, word
// vocabulary, DFA and all output bits belong to the caller.
const (
	ActivationASCII byte = iota
	ActivationNatural
	ActivationSpace
	ActivationElide
	ActivationAlternate
	ActivationInvalid
)

// ActivationEffects projects independent local structures to sets of
// requested consumers. A zero mask has no effect. A match is only a reason
// to run a grammar, not a claim about the validity of the field.
type ActivationEffects struct {
	Invalid, Mixed, QuerySeparator, IndexWrite, RepeatedKey    uint32
	Option, HashSuffix, SlashArgument, DoubleCall, SingleCall  uint32
	SequenceCall, AfterSign, NestedCall, Relative, Modifier    uint32
	Attribute, QuotedTail, QuotedSign, DetachedSign, Qualified uint32
	SpacedSigns, ObjectMembers, Depth                          uint32
}

// ActivationPair registers an adjacent operator in the logical alphabet.
type ActivationPair struct {
	First, Second byte
	Emit          uint32
}

// ActivationSpec describes a fixed field automaton. States are in [0,64)
// with zero as start, classes in [0,32). WordClasses maps the low bit
// after WordShift to an input class. AttributeWords is a mask over those
// word indexes, HeadClasses over input classes and CallStates over states.
type ActivationSpec struct {
	ByteClass                      [256]uint8
	Next                           [64][32]uint8
	Emit                           [64]uint32
	Word, Space, Number            uint8
	WordClasses                    []uint8
	WordShift                      uint8
	AttributeWords                 uint64
	HeadClasses                    uint32
	CallStates                     uint64
	QualifiedState, DoubleDotState uint8
	WideTag, SlashInitial          byte
	DepthLimit                     int
	Pairs                          []ActivationPair
	Effects                        ActivationEffects
}

// ActivationPlan is immutable. Only registered operator rows occupy space.
// A field uses constant stack space, one token of lookahead and at most 32
// first-occurrence witnesses. The projection buffer is optional.
type ActivationPlan struct {
	next                                [64][32]uint8
	emit                                [64]uint32
	byteClass                           [256]uint8
	wordClass                           [64]uint8
	word, space, number, shift          uint8
	attributes                          uint64
	heads                               uint32
	calls                               uint64
	qualified, doubleDot, wide, initial byte
	depthLimit                          int
	effects                             ActivationEffects
	pairs                               [256]*[256]uint32
	source                              *LexemeProjection
}

func (p *LexemeProjection) CompileActivation(s ActivationSpec) (*ActivationPlan, error) {
	if p == nil || s.Word >= 32 || s.Space >= 32 || s.Number >= 32 ||
		s.Word == s.Space || s.Word == s.Number || s.Space == s.Number ||
		s.WordShift > 64 || len(s.WordClasses) > 64-int(s.WordShift) ||
		s.AttributeWords>>len(s.WordClasses) != 0 || s.DepthLimit < 1 ||
		s.QualifiedState >= 64 || s.DoubleDotState >= 64 {
		return nil, errors.New("ragel: invalid activation roles")
	}
	for v, c := range s.ByteClass {
		if c >= 32 || c == s.Word && !p.words.accept[v] ||
			c == s.Space && v != ' ' && v != '\t' ||
			c == s.Number && (v < '0' || v > '9') {
			return nil, errors.New("ragel: invalid activation byte class")
		}
	}
	for i := range s.Next {
		for _, v := range s.Next[i] {
			if v >= 64 {
				return nil, errors.New("ragel: invalid activation state")
			}
		}
	}
	a := &ActivationPlan{source: p, next: s.Next, emit: s.Emit, byteClass: s.ByteClass,
		word: s.Word, space: s.Space, number: s.Number, shift: s.WordShift,
		attributes: s.AttributeWords, heads: s.HeadClasses, calls: s.CallStates,
		qualified: s.QualifiedState, doubleDot: s.DoubleDotState, wide: s.WideTag,
		initial: s.SlashInitial, depthLimit: s.DepthLimit, effects: s.Effects}
	for i := range a.wordClass {
		a.wordClass[i] = s.Word
	}
	for i, c := range s.WordClasses {
		if c >= 32 {
			return nil, errors.New("ragel: invalid activation word class")
		}
		a.wordClass[i] = c
	}
	for _, pair := range s.Pairs {
		if a.pairs[pair.First] == nil {
			a.pairs[pair.First] = new([256]uint32)
		}
		a.pairs[pair.First][pair.Second] |= pair.Emit
	}
	return a, nil
}

// WordClass projects the original whole-word bitset. Ties follow declaration order.
func (p *ActivationPlan) WordClass(mask uint64) (class uint8, attribute bool) {
	mask >>= p.shift
	if mask == 0 {
		return p.word, false
	}
	i := bits.TrailingZeros64(mask)
	return p.wordClass[i], p.attributes&(1<<i) != 0
}

// ActivationHit is one transition's newly enabled outputs. Offsets are
// field-relative, on the wire for symbol input. No source bytes are retained.
type ActivationHit struct {
	Bits       uint32
	Start, End int
	Logical    string
}
