package morpheme

// Projection is a bounded relation-algebra fragment. It records only
// satisfied grammar edges. An unfinished source, list item or predicate
// never extends a previous result's span. Marks describe structural
// tokens, not arbitrary text in a value or in the surrounding document.
type Projection struct {
	RawStart, RawEnd                                         uint32
	FieldID                                                  uint16
	View                                                     ViewKind
	Edge                                                     AtomKind
	Transform                                                TransformMask
	Gap                                                      BoundaryMask
	Connector, Wildcard, List, Source, Predicate, Terminated bool
	// InlineComment distinguishes a separator with no ordinary space
	// from a spaced annotation. Gap still records both forms.
	InlineComment bool
	// Constants counts printable scalar values in one target expression.
	// Only a closed call or radix literal contributes.
	Constants uint16
	Calls     uint16
	Octets    bool
	name      [MaxVerifySpanBytes]byte
	nameLen   uint8
}

// TargetNamed compares a verified, complete identifier with a lowercase
// grammar symbol. Callers must not infer the name from an atom hash.
func (p *Projection) TargetNamed(name string) bool {
	return p.nameLen > 0 && eqFoldSlice(p.name[:p.nameLen], name)
}

func (ln *laneState) targetName(a Atom) (id [MaxVerifySpanBytes]byte, n uint8) {
	return ln.verifiedName(a, ln.symbolCount)
}

func (ln *laneState) verifiedName(a Atom, count uint8) (id [MaxVerifySpanBytes]byte, n uint8) {
	if a.SymSlot == 0 || a.SymSlot > count || a.ByteLen > MaxVerifySpanBytes || !a.IsIdentifierLike() || a.Roles&RoleVarSigil != 0 {
		return
	}
	e := &ln.symbols[a.SymSlot-1]
	if a.FieldID != e.FieldID || a.RawHash != e.RawHash || e.ByteLen != a.ByteLen {
		return
	}
	return e.InlineBytes, uint8(a.ByteLen)
}

type projectionStep uint8

const (
	projOff projectionStep = iota
	projTarget
	projTail
	projSource
	projQualifier
	projLeft
	projCompare
	projRight
	projCall
	projArgs
	projEnd
	projNumber
	projDelimiter
	projJoinName
	projJoinOpen
	projFirstArg
)

// The parser is independent of arithmetic precedence. Consecutive
// targets are reduced in place; length does not consume stack depth.
type projectionState struct {
	cur                  Projection
	groupOpen, closedEnd uint32
	grouped, callable    bool
	step                 projectionStep
	slots                [MaxGrammarIslands]Projection
	next, count          uint8
}

func (w *Workspace) EffectiveProjections() []Projection {
	p := &w.lanes[0].projection
	if w.lanes[1].active && w.derived.drv.changed {
		p = &w.lanes[1].projection
	}
	return p.slots[:p.count]
}

func (p *projectionState) last() *Projection {
	if p.count == 0 {
		return nil
	}
	return &p.slots[(int(p.next)+len(p.slots)-1)%len(p.slots)]
}

// Once the expression continues, its old prefix is not a complete
// constant series. Keep counting privately until the next term closes.
func (p *projectionState) continueTarget() {
	if prior := p.last(); prior != nil && prior.FieldID == p.cur.FieldID && prior.RawStart == p.cur.RawStart {
		prior.Constants, prior.Calls, prior.Octets = 0, 0, false
	}
}

func (p *projectionState) accept(a Atom) {
	p.cur.RawEnd, p.cur.View = a.RawEnd, a.View
	p.callable = p.step == projTail && boundName(a)
	if last := p.last(); last != nil && last.FieldID == p.cur.FieldID && last.RawStart == p.cur.RawStart {
		*last = p.cur
		return
	}
	p.slots[p.next] = p.cur
	p.next = (p.next + 1) % MaxGrammarIslands
	if int(p.count) < len(p.slots) {
		p.count++
	}
}

func (p *Projection) mark(b BoundaryEvidence, a Atom) {
	if a.Roles&(RoleProjection|RoleSetConnector|RoleSourceClause|RoleFilterClause) != 0 {
		p.Transform |= a.Transform
		if a.Flags&AtomFlagNonASCII != 0 {
			p.Transform |= TransformUnicodeCompat
		}
	} else if a.Transform&TransformControl != 0 {
		// The lexer also annotates the leading gap for a control
		// inside a token. It belongs to the value, not the clause.
		b.KindMask &^= BoundControlChar
		b.Transform &^= a.Transform
	}
	if b.KindMask&BoundCommentCandidate != 0 && b.KindMask&(BoundWhitespace|BoundLineBreak) == 0 {
		p.InlineComment = true
	}
	p.Gap |= b.EffectiveKindMask()
	p.Transform |= b.Transform
}

func (ln *laneState) observeProjection(b BoundaryEvidence, a Atom) {
	p := &ln.projection
	if b.BlocksReduction() || p.cur.FieldID != a.FieldID {
		p.step = projOff
	}
	if ln.lexer.inFenceRegion || a.Flags&AtomFlagComplete == 0 {
		p.step = projOff
		return
	}
	if a.Roles&RoleProjection != 0 {
		p.cur = Projection{FieldID: a.FieldID, RawStart: a.RawStart}
		p.grouped, p.closedEnd = false, 0
		p.step = projTarget
		p.cur.mark(b, a)
		// The current token is already in the ring. Only an immediately
		// preceding connector and its own left operand can bind here.
		i := (int(ln.ringHead) + AtomRingSize - 2) % AtomRingSize
		if ln.ringCount < 2 || b.BlocksReduction() {
			return
		}
		x := ln.atomRing[i]
		if x.Roles&RoleParenOpen != 0 && x.FieldID == a.FieldID {
			p.grouped, p.groupOpen = true, x.RawStart
		}
		if x.Roles&RoleSetConnector != 0 && x.FieldID == a.FieldID {
			p.cur.Connector = true
			p.cur.RawStart = x.RawStart
			p.cur.mark(ln.boundRing[i], x)
			if ln.ringCount < 3 || ln.boundRing[i].BlocksReduction() {
				return
			}
			x = ln.atomRing[(i+AtomRingSize-1)%AtomRingSize]
			// A projected value to the left of a set connector is
			// already owned. It cannot be an external scalar edge.
			if prior := p.last(); prior != nil && prior.FieldID == a.FieldID && prior.RawEnd == x.RawEnd {
				return
			}
		}
		if x.FieldID == a.FieldID && (x.Kind == AtomQuote || x.Flags&AtomFlagExternalClose != 0 || x.IsNumeric() && x.Kind != AtomNumberSequence) {
			p.cur.Edge, p.cur.RawStart = x.Kind, x.RawStart
			p.cur.Transform |= x.Transform
		}
		return
	}
	if p.step == projOff {
		return
	}
	if a.Roles&RoleParenClose != 0 && p.grouped && p.cur.Source && (p.step == projQualifier || p.step == projEnd) {
		// The precedence stack has to independently match this opener.
		// An adjacent sibling group cannot claim this projection.
		p.closedEnd = a.RawEnd
	}
	if a.Kind == AtomCommentBoundary && (p.step == projTail || p.step == projQualifier || p.step == projEnd) {
		p.cur.Terminated = true
		p.accept(a)
		p.step = projOff
		return
	}
	p.cur.mark(b, a)
	switch p.step {
	case projTarget:
		if a.Op == OpMul || projectionValue(a) {
			if p.cur.RawEnd == 0 {
				p.cur.name, p.cur.nameLen = ln.targetName(a)
			}
			p.cur.Wildcard = p.cur.Wildcard || a.Op == OpMul
			p.cur.List = p.cur.RawEnd != 0
			p.step = projTail
			p.accept(a)
			return
		}
	case projFirstArg:
		// An empty argument list completes a named target in any
		// position. It contributes no constants to a text expression.
		// An empty tail after a comma in a call cannot take this edge.
		if a.Roles&RoleParenClose != 0 {
			p.step = projTail
			p.accept(a)
			return
		}
		if p.cur.List || p.cur.nameLen == 0 || p.cur.Constants != 0 {
			p.step = projOff
			return
		}
		fallthrough
	case projNumber:
		if a.Kind == AtomInteger && a.Flags&AtomFlagFiniteExact != 0 && a.IntVal >= 32 && a.IntVal <= 126 && p.cur.Constants < 65535 {
			p.cur.Constants++
			p.step = projDelimiter
			return
		}
	case projDelimiter:
		if a.Op == OpComma {
			p.step = projNumber
			return
		}
		if a.Roles&RoleParenClose != 0 {
			p.cur.Calls++
			p.step = projTail
			p.accept(a)
			return
		}
	case projJoinName:
		name, n := ln.targetName(a)
		if n == p.cur.nameLen && name == p.cur.name {
			p.step = projJoinOpen
			return
		}
	case projJoinOpen:
		if a.Roles&RoleParenOpen != 0 {
			p.step = projNumber
			return
		}
	case projTail:
		if p.callable && a.Roles&RoleParenOpen != 0 {
			p.step = projFirstArg
			return
		}
		if !p.cur.List && p.cur.nameLen > 0 {
			switch {
			case a.Roles&RoleParenOpen != 0 && p.cur.Constants == 0:
				p.step = projNumber
				return
			case a.Roles&RoleQuoteSingle != 0 && a.Flags&AtomFlagHexOctets != 0 && a.RawStart == p.cur.RawEnd && p.cur.Constants == 0:
				p.cur.Octets = true
				p.cur.Constants = uint16((a.ViewEnd - a.ViewStart - 2) / 2)
				p.accept(a)
				return
			case (p.cur.Calls > 0 || p.cur.Octets) && (a.Op == OpOr && a.Roles&RoleArithOp != 0 || a.Op == OpAdd):
				p.continueTarget()
				if p.cur.Octets {
					p.step = projOff
					return
				}
				p.step = projJoinName
				return
			}
		}
		if a.Op == OpComma {
			p.step = projTarget
			return
		}
		if a.Roles&RoleSourceClause != 0 {
			p.step = projSource
			return
		}
		fallthrough
	case projQualifier:
		if a.Op == OpDot && p.cur.Source {
			p.step = projSource
			return
		}
		if a.Roles&RoleFilterClause != 0 {
			p.step = projLeft
			return
		}
	case projSource:
		if a.IsIdentifierLike() && a.Kind != AtomKeywordCandidate {
			p.cur.Source = true
			p.step = projQualifier
			p.accept(a)
			return
		}
	case projLeft:
		if projectionValue(a) {
			p.step = projCompare
			return
		}
	case projCompare:
		if a.Roles&RoleCmpOp != 0 {
			p.step = projRight
			return
		}
	case projRight:
		if a.IsIdentifierLike() && !projectionValue(a) && a.Op == OpNone && a.Roles&(RoleSetConnector|RoleFilterClause|RoleSourceClause) == 0 {
			p.step = projCall
			return
		}
		if projectionValue(a) {
			p.cur.Predicate = true
			p.step = projEnd
			p.accept(a)
			return
		}
	case projCall, projEnd:
		if a.Roles&RoleParenOpen != 0 {
			p.step = projArgs
			return
		}
	case projArgs:
		if a.Roles&RoleParenClose != 0 {
			p.cur.Predicate = true
			p.step = projEnd
			p.accept(a)
			return
		}
	}
	p.step = projOff
}

func projectionValue(a Atom) bool {
	return a.Kind == AtomStringLiteralCandidate || a.IsNumeric() && a.Kind != AtomNumberSequence ||
		a.IsIdentifierLike() && (a.Kind != AtomKeywordCandidate || a.Roles&(RoleBoolLiteral|RoleNullLiteral) != 0)
}
