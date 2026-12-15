package ragel

import "math/bits"

// SyntaxTransitions counts eight coarse classes and ordered adjacent
// pairs. The number of sequences is the sum of Counts minus the sum of
// Pairs. No token identity, text or offset outside the track is retained.
type SyntaxTransitions struct {
	Counts [8]uint32
	Pairs  [8][8]uint32
}

// Token classes describe spelling. Quotes include backticks, Group
// includes round, square and curly brackets, Separator includes dots,
// commas, colons and semicolons. A CRLF contributes two Break tokens.
const (
	TokenNameClass = iota
	TokenNumberClass
	TokenQuoteClass
	TokenGroupClass
	TokenSeparatorClass
	TokenOperatorClass
	TokenBreakClass
	TokenOtherClass
)

// Role classes describe grammar completions. Atom includes identifiers
// and parameters, Value includes literals and text. Group includes
// containers and statements. Other includes comments and delimiters.
const (
	RoleAtomClass = iota
	RoleValueClass
	RoleOperatorClass
	RoleKeywordClass
	RoleExpressionClass
	RoleGroupClass
	RoleRecoveryClass
	RoleOtherClass
)

// SyntaxSequence collects committed tokens and all emitted roles,
// including competing parses. Roles follow completion order separately
// for each language. A recovery ends that language's sequence. Embedded
// child runs and an HTTP body start fresh sequences. The token sequence
// does not break at embedded language boundaries.
//
// Disjoint role pairs have gap bins 0, 1, 2..7, 8..31 and >=32 bytes.
// Parents strictly enclose their immediate predecessor. Other pairs may
// overlap, repeat a range or complete out of source order. OperandLinks
// counts adjacent operand/operator/operand triples in source order at
// the same parser depth. This measures local continuity, not validity.
type SyntaxSequence struct {
	Tokens, Roles                       SyntaxTransitions
	ByLanguage                          [7]uint32 // SQL, HTML, JavaScript, CSS, XML, JSON, PromQL
	Gaps                                [5]uint32
	Parents, DepthChanges, OperandLinks uint32
	GapBytes, GapSquares                uint64
}

// Complexity computes entropy, joint entropy, conditional entropy
// and majority-successor accuracy using the committed counts. Entropies
// are in bits. Missing transitions have zero cost. No half-window
// distance is available.
func (t *SyntaxTransitions) Complexity() (c RoleComplexity) {
	var total, best int
	var marginal, rowCost, joint float64
	for i, n := range t.Counts {
		total += int(n)
		marginal += roleCost(int(n))
		var row, peak int
		for _, v := range t.Pairs[i] {
			row += int(v)
			peak = max(peak, int(v))
			joint += roleCost(int(v))
		}
		best += peak
		c.Pairs += row
		rowCost += roleCost(row)
	}
	if total != 0 {
		c.Entropy = max(0, (roleCost(total)-marginal)/float64(total))
	}
	if c.Pairs != 0 {
		n := float64(c.Pairs)
		c.Bigram = max(0, (roleCost(c.Pairs)-joint)/n)
		c.Conditional = max(0, (rowCost-joint)/n)
		c.Prediction = float64(best) / n
	}
	return
}

type sequenceState struct {
	out        SyntaxSequence
	last       [7]SyntaxEvent
	left       [7]bool
	tokenClass byte // previous class plus one, zero at the start
}

func (p *sequenceState) boundary() {
	p.tokenClass = 0
	p.last = [7]SyntaxEvent{}
	p.left = [7]bool{}
}

func (p *sequenceState) breakLanguage(lang SyntaxLanguage) {
	i := bits.TrailingZeros8(uint8(lang))
	p.last[i] = SyntaxEvent{}
	p.left[i] = false
}

func sequenceToken(t syntaxToken) byte {
	if t.name() {
		return TokenNameClass
	}
	if t.number() {
		return TokenNumberClass
	}
	if t.key < 256 {
		return syntaxBytes[byte(t.key)].sequence
	}
	return TokenOtherClass
}

func sequenceByte(c byte) byte {
	switch c {
	case '\'', '"', '`':
		return TokenQuoteClass
	case '(', ')', '[', ']', '{', '}':
		return TokenGroupClass
	case '.', ',', ':', ';':
		return TokenSeparatorClass
	case '=', '+', '-', '*', '/', '%', '!', '<', '>', '&', '|', '~', '^', '?':
		return TokenOperatorClass
	case '\r', '\n':
		return TokenBreakClass
	}
	return TokenOtherClass
}

var sequenceRoles = func() (classes [256]byte) {
	for i := range classes {
		classes[i] = sequenceRole(SyntaxRole(i))
	}
	return
}()

func sequenceRole(r SyntaxRole) byte {
	switch r {
	case RoleIdentifier, RoleMember, RoleKey, RoleTagName, RoleAttributeName, RoleReference, RoleParameter, RoleProperty, RoleSelector:
		return RoleAtomClass
	case RoleLiteral, RoleValue, RoleText, RoleStringContent, RoleRawText, RoleAttributeValue, RoleQuotedAttributeValue, RoleArgument, RoleDuration, RoleCDATA:
		return RoleValueClass
	case RoleOperator:
		return RoleOperatorClass
	case RoleKeyword:
		return RoleKeywordClass
	case RoleExpression, RoleTerm, RoleCall, RolePair, RoleMatcher, RoleAttribute:
		return RoleExpressionClass
	case RoleClause, RoleStatement, RoleBlock, RoleObject, RoleArray, RoleRule, RoleDeclaration, RoleGrouping, RoleElement, RoleScriptElement, RoleStyleElement, RoleArguments:
		return RoleGroupClass
	case RoleRecovery:
		return RoleRecoveryClass
	}
	return RoleOtherClass
}

func (p *sequenceState) token(t syntaxToken) {
	k := sequenceToken(t)
	p.out.Tokens.Counts[k]++
	if p.tokenClass != 0 {
		p.out.Tokens.Pairs[p.tokenClass-1][k]++
	}
	p.tokenClass = k + 1
}

func sequenceOperand(k byte) bool {
	return k == RoleAtomClass || k == RoleValueClass || k == RoleExpressionClass
}

func (p *sequenceState) event(e SyntaxEvent) {
	i := bits.TrailingZeros8(uint8(e.Language))
	q := &p.out
	q.ByLanguage[i]++
	name := sequenceRoles[e.Role]
	q.Roles.Counts[name]++
	last := p.last[i]
	if last.Language != 0 {
		old := sequenceRoles[last.Role]
		q.Roles.Pairs[old][name]++
		if e.Depth != last.Depth {
			q.DepthChanges++
		}
		ordered := e.From >= last.To && e.Depth == last.Depth
		if ordered && p.left[i] && sequenceOperand(name) {
			q.OperandLinks++
		}
		p.left[i] = ordered && sequenceOperand(old) && name == RoleOperatorClass
		if e.From >= last.To {
			gap := uint64(e.From - last.To)
			q.GapBytes += gap
			q.GapSquares += gap * gap
			switch {
			case gap == 0:
				q.Gaps[0]++
			case gap == 1:
				q.Gaps[1]++
			case gap < 8:
				q.Gaps[2]++
			case gap < 32:
				q.Gaps[3]++
			default:
				q.Gaps[4]++
			}
		} else if e.From <= last.From && last.To <= e.To && (e.From != last.From || e.To != last.To) {
			q.Parents++
		}
	}
	if e.Role == RoleRecovery {
		p.breakLanguage(e.Language)
	} else {
		p.last[i] = e
	}
}

// Sequence borrows the final observation until Reset. It returns nil
// before Finish or when SyntaxOptions.Sequence is disabled.
func (s *SyntaxState) Sequence() *SyntaxSequence {
	if s == nil || !s.done || !s.opts.Sequence || s.sequence == nil {
		return nil
	}
	return &s.sequence.out
}

// TrackSequence has the availability and lifetime of TrackSyntax.
func (sc *Scratch) TrackSequence(track TrackKind) *SyntaxSequence {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.Sequence()
}

// FieldSequence uses the decoded field prefix represented by FieldSyntax.
// Inspect its error and limit flags before interpreting a prefix.
func (s *SyntaxState) FieldSequence() *SyntaxSequence {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.Sequence()
	}
	return s.fieldTarget().Sequence()
}

// FieldSequence borrows the observation for the protocol field view.
func (sc *Scratch) FieldSequence() *SyntaxSequence {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldSequence()
}
