package ragel

// SQLComparator names the operator between two direct operands. SQLIs
// and SQLIsNot include identity tests with a literal NULL. The operator
// interval includes any intervening whitespace and comments.
type SQLComparator uint8

const (
	SQLEqual SQLComparator = iota + 1
	SQLNotEqual
	SQLLess
	SQLLessEqual
	SQLGreater
	SQLGreaterEqual
	SQLIs
	SQLIsNot
	SQLIsDistinctFrom
	SQLIsNotDistinctFrom
	SQLLike
	SQLILike
	SQLRegexp
	SQLRLike
	SQLNotLike
	SQLNotILike
	SQLNotRegexp
	SQLNotRLike
)

// SQLScopeKind describes a locally closed span. SQLNoScope indicates a
// comparison outside a recognized predicate.
type SQLScopeKind uint8

const (
	SQLNoScope SQLScopeKind = iota
	SQLWhere
	SQLHaving
	SQLJoinOn
	SQLUsing
	SQLProjection
	SQLSource
	SQLStatement
	SQLGroup
	SQLSubquery
	SQLCall
)

// SQLComparison gives half-open byte offsets in one syntax track.
// Left and Right identify the role of each operand in source order.
// FrameStart is the start of the containing group or call at Depth > 0.
// PredicateStart is defined only when Predicate != SQLNoScope.
// Linked has the same per-frame meaning as SQLComparisonFlow.Linked.
// When linked, [LinkStart,LinkEnd) spans AND or OR, and Previous
// is the zero-based index of the previous comparison in this frame.
// Previous is -1 if there is no retained predecessor.
// PrefixNot reports a leading NOT in the term, without interpreting
// negation or operator precedence.
type SQLComparison struct {
	LeftStart, LeftEnd         uint32
	OperatorStart, OperatorEnd uint32
	RightStart, RightEnd       uint32
	FrameStart, PredicateStart uint32
	LinkStart, LinkEnd         uint32
	Left, Right                SyntaxRole
	Operator                   SQLComparator
	Predicate                  SQLScopeKind
	Depth                      uint8
	Linked                     bool
	Previous                   int8
	PrefixNot                  bool
}

// SQLScope is a half-open byte range. For calls and parentheses Depth
// is the nesting level inside that scope.
type SQLScope struct {
	Start, End uint32
	Kind       SQLScopeKind
	Depth      uint8
}

// SQLComparisonGeometry aggregates direct comparisons with a complete
// byte range, including those beyond the retained evidence. Width is
// measured from the first byte of the left operand through the end of
// the right. MaxGap is the largest single gap between an operand and
// its operator. Adjacent counts tests with no gap on at least one side.
// First and Last bound the half-open range of all direct pairs. AND
// and OR only link comparisons in the same frame.
type SQLComparisonGeometry struct {
	First, Last, MaxWidth, MaxGap             uint32
	Count, Adjacent, Nested, Negated, And, Or uint16
}

func (g *SQLComparisonGeometry) observe(c *SQLComparison) {
	if g.Count == 0 || c.LeftStart < g.First {
		g.First = c.LeftStart
	}
	g.Last = max(g.Last, c.RightEnd)
	g.MaxWidth = max(g.MaxWidth, c.RightEnd-c.LeftStart)
	a, b := c.OperatorStart-c.LeftEnd, c.RightStart-c.OperatorEnd
	g.MaxGap = max(g.MaxGap, a, b)
	g.Count++
	if a == 0 || b == 0 {
		g.Adjacent++
	}
	if c.Depth > 0 {
		g.Nested++
	}
	if c.PrefixNot {
		g.Negated++
	}
	if c.Linked {
		// The grammar admits exactly two logical connectors here.
		switch c.LinkEnd - c.LinkStart {
		case 2:
			g.Or++
		case 3:
			g.And++
		}
	}
}

// SQLRelations retains the first completed direct comparisons and local
// scopes, in completion order. Separate omission counters indicate loss of
// geometry even when the aggregate counts fit. Consult SyntaxSummary.Status
// and SQLSyntax.Status for parser limits and unfinished outer constructs.
// The observer stores no input bytes and makes no judgement about intent.
type SQLRelations struct {
	Geometry                          SQLComparisonGeometry
	Comparisons                       [MaxSyntaxEvidence]SQLComparison
	Scopes                            [2 * MaxSyntaxEvidence]SQLScope
	ComparisonCount, ScopeCount       uint8
	OmittedComparisons, OmittedScopes uint32
}

// SQLRelations borrows this track's result after Finish, until Reset.
// It returns nil if collection was disabled or the track is unavailable.
func (s *SyntaxState) SQLRelations() *SQLRelations {
	if s == nil || !s.done || !s.opts.SQLRelations || s.relations == nil {
		return nil
	}
	return &s.relations.out
}

// SQLRelations uses the coordinates and lifetime of TrackSyntax.
func (sc *Scratch) SQLRelations(track TrackKind) *SQLRelations {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.SQLRelations()
}

// FieldSQLRelations uses the field view. Use FieldSyntax.RawRange to
// project its byte ranges to the original field.
func (s *SyntaxState) FieldSQLRelations() *SQLRelations {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.SQLRelations()
	}
	return s.fieldTarget().SQLRelations()
}

// FieldSQLRelations borrows the relation result for FieldSyntax.
func (sc *Scratch) FieldSQLRelations() *SQLRelations {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldSQLRelations()
}

// Keep the additional pending offsets off every non-observing parser.
type sqlRelationState struct {
	out    SQLRelations
	frames [MaxSyntaxDepth + 1]sqlRelationFrame
}

type sqlRelationFrame struct {
	leftStart, decimalFrom, decimalTo uint32
	leftEnd, opStart, opEnd           uint32
	predicateStart                    uint32
	linkStart                         uint32
	op                                SQLComparator
	predicate                         SQLScopeKind
	linkSize                          uint8
	previous                          int8
	prefixNot                         bool
}

func (r *sqlRelationState) reset() {
	// An invalid operand range can omit a comparison even when
	// neither sampling array contains any entries.
	if r.out.ScopeCount != 0 || r.out.ComparisonCount != 0 || r.out.OmittedComparisons != 0 || r.out.OmittedScopes != 0 {
		r.out = SQLRelations{}
	}
	r.frames[0] = sqlRelationFrame{}
}

func (r *sqlRelationState) push(depth uint8, inherited bool) {
	var f sqlRelationFrame
	if inherited {
		outer := &r.frames[depth]
		f.predicate, f.predicateStart = outer.predicate, outer.predicateStart
	}
	r.frames[depth+1] = f
}

func (r *sqlRelationState) clause(depth uint8, kind byte, t syntaxToken) {
	f := &r.frames[depth]
	f.predicate, f.predicateStart = SQLNoScope, 0
	if kind != sqlPredicate {
		return
	}
	f.predicateStart = t.from
	switch {
	case t.word("where"):
		f.predicate = SQLWhere
	case t.word("having"):
		f.predicate = SQLHaving
	case t.word("on"):
		f.predicate = SQLJoinOn
	case t.word("using"):
		f.predicate = SQLUsing
	}
}

func (r *sqlRelationState) scope(depth uint8, kind SQLScopeKind, start, end uint32) {
	if kind == SQLNoScope || start >= end {
		return
	}
	v := &r.out
	if int(v.ScopeCount) == len(v.Scopes) {
		v.OmittedScopes++
		return
	}
	v.Scopes[v.ScopeCount] = SQLScope{Start: start, End: end, Kind: kind, Depth: depth}
	v.ScopeCount++
}

func (r *sqlRelationState) closeClause(p *sqlParser) {
	switch p.clause {
	case sqlSelect:
		r.scope(p.depth, SQLProjection, p.clauseAt, p.end)
	case sqlPredicate:
		f := &r.frames[p.depth]
		r.scope(p.depth, f.predicate, f.predicateStart, p.end)
	}
}

func (r *sqlRelationState) begin(p *sqlParser, t syntaxToken) {
	f := &r.frames[p.depth]
	f.leftStart = p.left
	end := p.end
	if p.comparisonPrefix == sqlNotPattern {
		end = f.leftEnd
	}
	if f.decimalTo != 0 && f.decimalTo == end {
		f.leftStart = f.decimalFrom
	}
	if p.comparisonPrefix == sqlNotPattern {
		f.opEnd = t.to
		switch {
		case t.word("like"):
			f.op = SQLNotLike
		case t.word("ilike"):
			f.op = SQLNotILike
		case t.word("rlike"):
			f.op = SQLNotRLike
		case t.word("regexp"):
			f.op = SQLNotRegexp
		}
		return
	}
	f.leftEnd, f.opStart, f.opEnd = p.end, t.from, t.to
	f.op = 0
	switch t.key {
	case '=':
		f.op = SQLEqual
	case '!':
		f.op = SQLNotEqual
	case '<':
		f.op = SQLLess
		if t.to-t.from == 2 {
			f.op = SQLLessEqual
		}
	case '>':
		f.op = SQLGreater
		if t.to-t.from == 2 {
			f.op = SQLGreaterEqual
		}
	default:
		switch {
		case t.word("is"):
			f.op = SQLIs
		case t.word("like"):
			f.op = SQLLike
		case t.word("ilike"):
			f.op = SQLILike
		case t.word("regexp"):
			f.op = SQLRegexp
		case t.word("rlike"):
			f.op = SQLRLike
		}
	}
}

func (r *sqlRelationState) identity(p *sqlParser, end uint32) {
	f := &r.frames[p.depth]
	f.opEnd = end
	switch p.comparisonPrefix {
	case sqlIs:
		f.op = SQLIsNot
	case sqlIsDistinct:
		f.op = SQLIsDistinctFrom
	case sqlIsNotDistinct:
		f.op = SQLIsNotDistinctFrom
	}
}

func (r *sqlRelationState) complete(p *sqlParser) {
	v, f := &r.out, &r.frames[p.depth]
	right := p.left
	if f.decimalTo != 0 && f.decimalTo == p.end {
		right = f.decimalFrom
	}
	if f.op == 0 ||
		f.leftStart >= f.leftEnd || f.leftEnd > f.opStart || f.opStart >= f.opEnd ||
		f.opEnd > right || right >= p.end {
		v.OmittedComparisons++
		f.previous = -1
		return
	}
	c := SQLComparison{
		LeftStart: f.leftStart, LeftEnd: f.leftEnd, Left: p.pair.left,
		RightStart: right, RightEnd: p.end, Right: p.role,
		Operator: f.op, OperatorStart: f.opStart, OperatorEnd: f.opEnd,
		Depth: p.depth, FrameStart: p.start, Linked: p.pair.linked, Previous: -1, PrefixNot: f.prefixNot,
	}
	if p.pair.linked {
		c.LinkStart, c.LinkEnd = f.linkStart, f.linkStart+uint32(f.linkSize)
		c.Previous = f.previous
	}
	if p.predicateScope() {
		c.Predicate, c.PredicateStart = f.predicate, f.predicateStart
	}
	v.Geometry.observe(&c)
	if int(v.ComparisonCount) == len(v.Comparisons) {
		v.OmittedComparisons++
		f.previous = -1
		return
	}
	v.Comparisons[v.ComparisonCount] = c
	f.previous = int8(v.ComparisonCount)
	v.ComparisonCount++
}
