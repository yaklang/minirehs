package ragel

import (
	"unicode"
	"unicode/utf8"
)

// SQLExprSpec declares caller-owned keyword/function tables and folding/decoding
// plans for bounded single-expression SQL grammar evaluation without exposing
// raw track bytes to the caller.
type SQLExprSpec struct {
	MaxBytes            int
	MaxLongPrefixBytes  int
	FoldPlan            *FoldPlan
	FoldRequireTag      uint64
	PercentPlan         *PercentPlan
	PropertyFuncs       []string
	CodeFuncs           []string
	DelayFuncs          []string
	StatementVerbs      []string
	AlternateBoolTokens []string
	CaptionExcludeWords []string
}

// NumericTextOutcome classifies a bounded numeric SQL or display-caption scalar.
type NumericTextOutcome uint8

const (
	NumericTextNone NumericTextOutcome = iota
	NumericTextPredicate
	NumericTextOrdinal
	NumericTextIntOp
	NumericTextDisplay
)

// SQLScalarRole classifies a bounded SQL clause or expression scalar.
type SQLScalarRole uint8

const (
	SQLRoleNone SQLScalarRole = iota
	SQLRolePredicate
	SQLRoleOrdinal
	SQLRoleFragment
	SQLRoleInterruptedClause
)

// SQLScalarOutcome reports the structural role and whether a transformed view matched.
type SQLScalarOutcome struct {
	Role    SQLScalarRole
	Encoded bool
}

// SQLExprPlan evaluates bounded SQL subqueries, numeric predicates, ordinals,
// interrupted clauses, and folded/decoded expressions directly inside Minirehs.
type SQLExprPlan struct {
	maxBytes      int
	maxLongBytes  int
	fold          *FoldPlan
	foldTag       uint64
	percent       *PercentPlan
	propFuncs     []string
	codeFuncs     []string
	delayFuncs    []string
	stmtVerbs     []string
	altBoolTokens []string
	captionExcl   []string
}

// CompileSQLExprPlan compiles a declarative SQLExprSpec into a reusable plan.
func CompileSQLExprPlan(spec SQLExprSpec) *SQLExprPlan {
	p := &SQLExprPlan{
		maxBytes:      spec.MaxBytes,
		maxLongBytes:  spec.MaxLongPrefixBytes,
		fold:          spec.FoldPlan,
		foldTag:       spec.FoldRequireTag,
		percent:       spec.PercentPlan,
		propFuncs:     lineCloneLower(spec.PropertyFuncs),
		codeFuncs:     lineCloneLower(spec.CodeFuncs),
		delayFuncs:    lineCloneLower(spec.DelayFuncs),
		stmtVerbs:     lineCloneLower(spec.StatementVerbs),
		altBoolTokens: lineCloneLower(spec.AlternateBoolTokens),
		captionExcl:   lineCloneLower(spec.CaptionExcludeWords),
	}
	if p.maxBytes <= 0 || p.maxBytes > 512 {
		p.maxBytes = 256
	}
	if p.maxLongBytes <= 0 {
		p.maxLongBytes = 8192
	}
	return p
}

func asciiLowerString(s string) string {
	b := []byte(s)
	for i := range b {
		b[i] = asciiLowerLUT[b[i]]
	}
	return string(b)
}

// EvalNestedSelectTrack evaluates ctx's active track as a bounded SQL scalar subquery.
func (p *SQLExprPlan) EvalNestedSelectTrack(ctx *ActionCtx) bool {
	if p == nil || ctx == nil {
		return false
	}
	return p.EvalNestedSelectBytes(ctx.trackBuf)
}

// EvalNestedSelectBytes evaluates b as a bounded SQL scalar subquery.
func (p *SQLExprPlan) EvalNestedSelectBytes(b []byte) bool {
	maxN := 256
	if p != nil && p.maxBytes > 0 {
		maxN = p.maxBytes
	}
	if len(b) < 10 || len(b) > maxN {
		return false
	}
	s := sqlReader{p: b}
	if t := s; t.quotedProjection() {
		return true
	}
	s.bound = s.take("or") || s.take("and") || s.take("xor")
	if !s.expression(0) || s.queries == 0 || !s.bound {
		return false
	}
	if s.take("--") || s.take("#") {
		s.take("-")
	} else if s.take("/*") {
		s.take("*/")
	}
	s.skip()
	return s.eof()
}

// EvalNumericTextTrack evaluates ctx's active track for numeric SQL predicates,
// ordinals, integer operations, or numeric display captions without exposing bytes.
func (p *SQLExprPlan) EvalNumericTextTrack(ctx *ActionCtx, joinedKeywordFlag FlagID) NumericTextOutcome {
	if p == nil || ctx == nil {
		return NumericTextNone
	}
	buf := ctx.trackBuf
	if len(buf) < 6 {
		return NumericTextNone
	}
	st := ctx.Stats()
	mask := &st.RawByteMask
	if ctx.Track() == TrackDecoded {
		mask = &st.NormByteMask
	}
	if mask[2]|mask[3] == 0 {
		v := buf
		for len(v) > 0 && (v[0] == ' ' || v[0] >= '\t' && v[0] <= '\r') {
			v = v[1:]
		}
		if len(v) >= 8 && sqlIsDigit(v[0]) {
			if p.matchNumericView(v) {
				return NumericTextPredicate
			}
			if p.matchOrdinalView(v) {
				return NumericTextOrdinal
			}
		}
	}
	if len(buf) > p.maxBytes {
		return NumericTextNone
	}
	if mask[0]&(1<<'=') == 0 {
		if ctx.Track() == TrackRaw && sqlIsDigit(buf[0]) && sqlIsDigit(buf[len(buf)-1]) && sqlMatchIntOp(buf) {
			return NumericTextIntOp
		}
		return NumericTextNone
	}
	if sqlIsAlpha(buf[0]) && sqlIsDigit(buf[len(buf)-1]) && sqlMatchWordComparison(buf) &&
		len(ctx.raw) <= 3*p.maxBytes && !ctx.sc.TrackHasFlag(TrackRaw, joinedKeywordFlag) {
		return NumericTextDisplay
	}
	if sqlMatchNumericCaption(buf) && !p.hasCaptionExcludeWord(buf) {
		return NumericTextDisplay
	}
	return NumericTextNone
}

// EvalNumericBytes reports whether b is a bounded numeric SQL predicate (or ordinal when allowOrdinals is true).
func (p *SQLExprPlan) EvalNumericBytes(b []byte, allowOrdinals bool) bool {
	if p == nil || len(b) < 8 || len(b) > p.maxBytes || !sqlIsDigit(b[0]) {
		return false
	}
	return p.matchNumericView(b) || allowOrdinals && p.matchOrdinalView(b)
}

// FoldNumericBytes folds fullwidth ASCII and NBSP/ideographic space in b into dst
// and returns the folded length iff it changed and forms a valid numeric SQL predicate.
func (p *SQLExprPlan) FoldNumericBytes(b, dst []byte) int {
	if p == nil || len(b) == 0 || len(b) > p.maxBytes || len(b) > len(dst) {
		return 0
	}
	n := 0
	changed := false
	rem := b
	for len(rem) > 0 {
		ch := rem[0]
		if ch < utf8.RuneSelf {
			dst[n] = ch
			rem = rem[1:]
		} else {
			r, size := utf8.DecodeRune(rem)
			switch {
			case r >= 0xff01 && r <= 0xff5e:
				dst[n] = byte(r - 0xfee0)
			case r == 0x3000 || r == 0xa0 || ch == 0xa0:
				dst[n] = ' '
			default:
				return 0
			}
			changed = true
			rem = rem[size:]
		}
		n++
	}
	if !changed || !p.EvalNumericBytes(dst[:n], false) {
		return 0
	}
	return n
}

// EvalFoldedNumericTrack checks whether ctx's active track folds into a numeric SQL predicate.
func (p *SQLExprPlan) EvalFoldedNumericTrack(ctx *ActionCtx) bool {
	if p == nil || ctx == nil {
		return false
	}
	var buf [512]byte
	return p.FoldNumericBytes(ctx.trackBuf, buf[:p.maxBytes]) != 0
}

// EvalCommentPathBytes checks whether b is a route path with inline /**/ comment SQL predicate/projection.
func (p *SQLExprPlan) EvalCommentPathBytes(b []byte) bool {
	if len(b) < 12 || b[0] != '/' {
		return false
	}
	pos := 1
	for {
		segStart := pos
		allDigits := true
		for pos < len(b) {
			c := b[pos]
			if sqlIsDigit(c) {
				pos++
				continue
			}
			if sqlIsAlpha(c) || c == '_' || c == '-' {
				allDigits = false
				pos++
				continue
			}
			break
		}
		if pos == segStart {
			return false
		}
		if allDigits && pos+4 <= len(b) && b[pos] == '/' && b[pos+1] == '*' && b[pos+2] == '*' && b[pos+3] == '/' {
			pos += 4
			break
		}
		if pos >= len(b) || b[pos] != '/' {
			return false
		}
		pos++
	}
	r := sqlLex{b: b, pos: pos}
	save := r.pos
	if (r.takeWord("and") || r.takeWord("or") || r.takeWord("xor")) &&
		r.takeExact("/**/") && r.takeDigits(1, 0) && r.takeCmpOpNoSpace() && r.takeDigits(1, 0) && r.eof() {
		return true
	}
	r.pos = save
	if !r.takeWord("union") || !r.takeExact("/**/") {
		return false
	}
	if r.takeWord("all") && !r.takeExact("/**/") {
		return false
	}
	if !r.takeWord("select") || !r.takeExact("/**/") || !r.takeDigits(1, 0) {
		return false
	}
	for r.takeByte(',') {
		if !r.takeDigits(1, 0) {
			return false
		}
	}
	return r.eof()
}

// EvalSQLScalarTrack evaluates ctx's active track (with optional single-layer percent
// replay on ctx.raw and optional syntax folding) for SQL fragment/clause roles.
func (p *SQLExprPlan) EvalSQLScalarTrack(ctx *ActionCtx) SQLScalarOutcome {
	if p == nil || ctx == nil {
		return SQLScalarOutcome{}
	}
	buf := ctx.trackBuf
	if len(buf) < 3 {
		return SQLScalarOutcome{}
	}
	if len(buf) > p.maxBytes {
		if len(buf) > p.maxLongBytes {
			return SQLScalarOutcome{}
		}
		head, ok := sqlCommentEdge(buf)
		if !ok {
			return SQLScalarOutcome{}
		}
		i := 0
		for i < len(head) && sqlIsNameByte(head[i]) {
			i++
		}
		if i >= len(head) || len(buf)-i > p.maxBytes || head[i] != '\'' && head[i] != '"' {
			return SQLScalarOutcome{}
		}
		buf = buf[i:]
	}
	st := ctx.Stats()
	mask := &st.RawByteMask
	if ctx.Track() == TrackDecoded {
		mask = &st.NormByteMask
	}
	if mask[2]|mask[3] == 0 {
		if sqlIsDigit(buf[0]) && mask[0]&(1<<'\r') != 0 && sqlCarriageReturnPredicate(buf) {
			return SQLScalarOutcome{Role: SQLRolePredicate}
		}
		if sqlSplitProjection(buf, p.maxBytes) {
			return SQLScalarOutcome{Role: SQLRoleFragment}
		}
		lead := sqlOperationLead(buf)
		if lead && (p.interruptedValue(buf) || p.mixedQuery(buf) || (!sqlIsAlpha(buf[0]) || (buf[0]|32) == 'e' || (buf[0]|32) == 'c') && p.matchInterruptedSQL(buf)) {
			return SQLScalarOutcome{Role: SQLRoleFragment}
		}
		if ok, enc := p.interruptedClause(buf); ok {
			return SQLScalarOutcome{Role: SQLRoleInterruptedClause, Encoded: enc}
		}
		if ctx.Track() != TrackDecoded || st.URLEncBytes == 0 || len(ctx.raw) > 3*p.maxBytes || p.percent == nil {
			return SQLScalarOutcome{}
		}
		checkSplit := lead && (st.CommentHits != 0 || (buf[0]|32) == 's')
		if !checkSplit && st.EvasionUnicodeHits == 0 {
			return SQLScalarOutcome{}
		}
		var field [512]byte
		var decMask [4]uint64
		dec, complete := p.percent.Decode(field[:0:p.maxBytes], ctx.raw, &decMask)
		if !complete {
			return SQLScalarOutcome{}
		}
		if checkSplit && p.interruptedTransport(dec) {
			return SQLScalarOutcome{Role: SQLRoleFragment}
		}
		if st.EvasionUnicodeHits == 0 {
			return SQLScalarOutcome{}
		}
		buf = dec
	}
	role := p.EvalFoldedRoleBytes(buf)
	if role == SQLRoleNone {
		return SQLScalarOutcome{}
	}
	return SQLScalarOutcome{Role: role, Encoded: true}
}

// EvalFoldedRoleBytes applies the plan's FoldPlan to b and evaluates its SQL scalar role.
func (p *SQLExprPlan) EvalFoldedRoleBytes(b []byte) SQLScalarRole {
	if p == nil || p.fold == nil || len(b) == 0 || len(b) > p.maxBytes {
		return SQLRoleNone
	}
	var tmp [512]byte
	r := p.fold.Apply(tmp[:p.maxBytes], b, nil)
	return p.roleForFold(tmp[:], r)
}

// FoldedRoleColumn subscribes the existing bounded compatibility view
// to the source cursor. The physical spelling is never requested at EOF.
func (p *SQLExprPlan) FoldedRoleColumn() SourceClassifier {
	return &foldedRoleColumn{plan: p}
}

type foldedRoleColumn struct {
	plan   *SQLExprPlan
	reader FoldReader
	active bool
	dst    [512]byte
}

func (c *foldedRoleColumn) BeginSource(n int) {
	p := c.plan
	c.active = p != nil && p.fold != nil && n > 0 && n <= p.maxBytes && p.maxBytes <= len(c.dst)
	if c.active {
		c.reader = p.fold.Start(c.dst[:p.maxBytes], nil)
	}
}
func (c *foldedRoleColumn) ConsumeSource(b byte) {
	if c.active {
		f := c.reader.Feed([]byte{b}, false)
		if f.Status&(Invalid|Overflow) != 0 {
			c.active = false
		}
	}
}
func (c *foldedRoleColumn) EndSource() uint64 {
	if !c.active {
		return uint64(SQLRoleNone)
	}
	return uint64(c.plan.roleForFold(c.dst[:], c.reader.Feed(nil, true)))
}

func (p *SQLExprPlan) roleForFold(tmp []byte, r FoldResult) SQLScalarRole {
	if r.Status != 0 || !r.Changed {
		return SQLRoleNone
	}
	if !r.ChangedBreak && r.ChangedWords == 0 && (p.foldTag == 0 || r.Tags&p.foldTag == 0) {
		return SQLRoleNone
	}
	return p.EvalTransportRoleBytes(tmp[:r.Bytes], true)
}

// MatchNumericView reports whether b matches the numeric SQL predicate grammar.
func (p *SQLExprPlan) MatchNumericView(b []byte) bool { return p != nil && p.matchNumericView(b) }

// MatchOrdinalView reports whether b matches the numeric SQL ordinal grammar.
func (p *SQLExprPlan) MatchOrdinalView(b []byte) bool { return p != nil && p.matchOrdinalView(b) }

// MatchInterruptedSQL reports whether b matches the interrupted SQL clause grammar.
func (p *SQLExprPlan) MatchInterruptedSQL(b []byte) bool {
	return p != nil && p.matchInterruptedSQL(b)
}

// MatchMixedQuery reports whether b is a mixed-case alternating-keyword SQL query.
func (p *SQLExprPlan) MatchMixedQuery(b []byte) bool { return p != nil && p.mixedQuery(b) }

// EvalInterruptedClauseBytes checks whether b is a bounded interrupted SQL clause.
func (p *SQLExprPlan) EvalInterruptedClauseBytes(b []byte) (ok, transformed bool) {
	if p == nil {
		return false, false
	}
	return p.interruptedClause(b)
}

// HasOperationLead reports whether b starts with a valid SQL scalar operation lead.
func (p *SQLExprPlan) HasOperationLead(b []byte) bool { return sqlOperationLead(b) }

// MatchSplitProjection reports whether b is a comment/break-split UNION SELECT projection.
func (p *SQLExprPlan) MatchSplitProjection(b []byte) bool {
	return p != nil && sqlSplitProjection(b, p.maxBytes)
}

// MatchCarriageReturnPredicate reports whether b is a CR-delimited numeric SQL predicate.
func (p *SQLExprPlan) MatchCarriageReturnPredicate(b []byte) bool {
	return sqlCarriageReturnPredicate(b)
}

// EvalTransportRoleBytes classifies a bounded scalar b as a predicate, ordinal, or SQL fragment.
func (p *SQLExprPlan) EvalTransportRoleBytes(b []byte, allowAltered bool) SQLScalarRole {
	if p == nil {
		return SQLRoleNone
	}
	b = sqlTrimScalar(b)
	if len(b) > 1 && (b[0] == '-' || b[0] == '+') && sqlIsDigit(b[1]) {
		b = b[1:]
	}
	if len(b) < 4 || len(b) > p.maxBytes || !sqlOperationLead(b) {
		return SQLRoleNone
	}
	switch {
	case sqlIsDigit(b[0]) && p.matchNumericView(b):
		return SQLRolePredicate
	case sqlIsDigit(b[0]) && p.matchOrdinalView(b):
		return SQLRoleOrdinal
	default:
		clause, _ := p.interruptedClause(b)
		if clause || p.interruptedValue(b) || p.matchInterruptedSQL(b) ||
			(b[0] == '(' && p.EvalNestedSelectBytes(b)) ||
			(allowAltered && p.matchObscuredQuery(b)) {
			return SQLRoleFragment
		}
	}
	return SQLRoleNone
}

// --- Low-level character helpers (zero-alloc) ---

func sqlIsAlpha(c byte) bool    { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func sqlIsDigit(c byte) bool    { return c >= '0' && c <= '9' }
func sqlIsNameByte(c byte) bool { return sqlIsAlpha(c) || sqlIsDigit(c) || c == '_' }
func sqlIsHWS(c byte) bool      { return c == ' ' || c == '\t' || c == '\v' || c == '\f' }
func sqlIsHex(c byte) bool {
	return sqlIsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func sqlTrimScalar(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && trimWSLUT[b[i]] {
		i++
	}
	for j > i && trimWSLUT[b[j-1]] {
		j--
	}
	return b[i:j]
}

func sqlHasSuffixFold(b []byte, suf string) bool {
	if len(b) < len(suf) {
		return false
	}
	off := len(b) - len(suf)
	for i := 0; i < len(suf); i++ {
		if asciiLowerLUT[b[off+i]] != asciiLowerLUT[suf[i]] {
			return false
		}
	}
	return true
}

func sqlEqFold(a []byte, lit string) bool {
	if len(a) != len(lit) {
		return false
	}
	for i := range a {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[lit[i]] {
			return false
		}
	}
	return true
}

func sqlEqFoldBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

func sqlMatchWordList(w []byte, list []string) bool {
	for i := 0; i < len(list); i++ {
		if sqlEqFold(w, list[i]) {
			return true
		}
	}
	return false
}

// --- sqlLex: immutable-slice integer-cursor parser (guaranteed 0 heap escapes) ---

type sqlLex struct {
	b   []byte
	pos int
}

func (r *sqlLex) rem() int  { return len(r.b) - r.pos }
func (r *sqlLex) eof() bool { return r.pos >= len(r.b) }

func (r *sqlLex) skipHWS() {
	for r.pos < len(r.b) && sqlIsHWS(r.b[r.pos]) {
		r.pos++
	}
}

func (r *sqlLex) takeGapComment() bool {
	if r.rem() < 4 || r.b[r.pos] != '/' || r.b[r.pos+1] != '*' {
		return false
	}
	for i := r.pos + 2; i < len(r.b); i++ {
		c := r.b[i]
		if c == '*' {
			if i+1 < len(r.b) && r.b[i+1] == '/' {
				r.pos = i + 2
				return true
			}
			return false
		}
		if c == '/' || c == '!' || c == '+' || c == '\r' || c == '\n' {
			return false
		}
	}
	return false
}

func (r *sqlLex) takeGap() bool {
	matched := false
	for r.pos < len(r.b) {
		if sqlIsHWS(r.b[r.pos]) {
			r.pos++
			matched = true
			continue
		}
		if r.takeGapComment() {
			matched = true
			continue
		}
		break
	}
	return matched
}

func (r *sqlLex) takeSep() {
	r.skipHWS()
	if r.rem() >= 4 && r.b[r.pos] == '/' && r.b[r.pos+1] == '*' {
		for i := r.pos + 2; i < len(r.b); i++ {
			c := r.b[i]
			if c == '*' {
				if i+1 < len(r.b) && r.b[i+1] == '/' {
					r.pos = i + 2
					r.skipHWS()
				}
				return
			}
			if c == '\r' || c == '\n' {
				return
			}
		}
	}
}

func (r *sqlLex) takeJoin() bool {
	if r.takeGap() {
		return true
	}
	start := r.pos
	for r.pos < len(r.b) && (r.b[r.pos] == '\r' || r.b[r.pos] == '\n') {
		r.pos++
	}
	return r.pos > start
}

func (r *sqlLex) takeByte(c byte) bool {
	if r.pos < len(r.b) && r.b[r.pos] == c {
		r.pos++
		return true
	}
	return false
}

func (r *sqlLex) takeExact(s string) bool {
	if r.rem() < len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if r.b[r.pos+i] != s[i] {
			return false
		}
	}
	r.pos += len(s)
	return true
}

func (r *sqlLex) takeWord(s string) bool {
	if r.rem() < len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if asciiLowerLUT[r.b[r.pos+i]] != s[i] {
			return false
		}
	}
	r.pos += len(s)
	return true
}

func (r *sqlLex) takeWordCommented(s string) bool {
	save := r.pos
	for i := 0; i < len(s); i++ {
		if i > 0 {
			r.takeGapComment()
		}
		if r.eof() || asciiLowerLUT[r.b[r.pos]] != s[i] {
			r.pos = save
			return false
		}
		r.pos++
	}
	return true
}

func (r *sqlLex) takeAnyWord(list []string) bool {
	for i := 0; i < len(list); i++ {
		if r.takeWord(list[i]) {
			return true
		}
	}
	return false
}

func (r *sqlLex) takeDigits(minLen, maxLen int) bool {
	n := 0
	for r.pos+n < len(r.b) && sqlIsDigit(r.b[r.pos+n]) && (maxLen == 0 || n < maxLen) {
		n++
	}
	if n < minLen {
		return false
	}
	r.pos += n
	return true
}

func (r *sqlLex) takeNumber() bool {
	if r.rem() >= 3 && r.b[r.pos] == '0' && (r.b[r.pos+1] == 'x' || r.b[r.pos+1] == 'X') && sqlIsHex(r.b[r.pos+2]) {
		i := r.pos + 3
		for i < len(r.b) && sqlIsHex(r.b[i]) {
			i++
		}
		r.pos = i
		return true
	}
	return r.takeDigits(1, 0)
}

func (r *sqlLex) takeIdent() bool {
	if r.eof() || (!sqlIsAlpha(r.b[r.pos]) && r.b[r.pos] != '_') {
		return false
	}
	r.pos++
	for r.pos < len(r.b) && sqlIsNameByte(r.b[r.pos]) {
		r.pos++
	}
	return true
}

func (r *sqlLex) takeLiteral() bool {
	if r.eof() {
		return false
	}
	if q := r.b[r.pos]; q == '\'' || q == '"' {
		i := r.pos + 1
		for i < len(r.b) && sqlIsNameByte(r.b[i]) {
			i++
		}
		if i > r.pos+1 && i < len(r.b) && r.b[i] == q {
			r.pos = i + 1
			return true
		}
		return false
	}
	return r.takeNumber()
}

func (r *sqlLex) takeList() bool {
	save := r.pos
	if !r.takeLiteral() {
		return false
	}
	for {
		m := r.pos
		r.skipHWS()
		if !r.takeByte(',') {
			r.pos = m
			return true
		}
		r.skipHWS()
		if !r.takeLiteral() {
			r.pos = save
			return false
		}
	}
}

func (r *sqlLex) takeCmpOpNoSpace() bool {
	if r.eof() {
		return false
	}
	switch r.b[r.pos] {
	case '=':
		r.pos++
		return true
	case '!':
		if r.rem() >= 2 && r.b[r.pos+1] == '=' {
			r.pos += 2
			return true
		}
	case '<':
		if r.rem() >= 2 && (r.b[r.pos+1] == '>' || r.b[r.pos+1] == '=') {
			r.pos += 2
			return true
		}
		r.pos++
		return true
	case '>':
		if r.rem() >= 2 && r.b[r.pos+1] == '=' {
			r.pos += 2
			return true
		}
		r.pos++
		return true
	}
	return false
}

func (r *sqlLex) takeCmpOpWS() bool {
	save := r.pos
	r.skipHWS()
	if !r.takeCmpOpNoSpace() {
		r.pos = save
		return false
	}
	r.skipHWS()
	return true
}

func (r *sqlLex) takeEnd() bool {
	r.skipHWS()
	if r.eof() {
		return true
	}
	if r.takeExact("--") || r.takeByte('#') {
		r.skipHWS()
		r.takeByte('-')
		r.skipHWS()
		return r.eof()
	}
	return false
}

func (r *sqlLex) takeStop() bool {
	save := r.pos
	r.skipHWS()
	if !r.takeExact("--") && !r.takeByte('#') {
		r.pos = save
		return false
	}
	r.skipHWS()
	r.takeByte('-')
	r.skipHWS()
	return true
}

// --- numericView & ordinalView ---

func (r *sqlLex) takeGroup() bool {
	save := r.pos
	if !r.takeByte('(') {
		return false
	}
	r.skipHWS()
	m := r.pos
	if r.takeWord("select") && !r.takeGap() {
		r.pos = m
	}
	if !r.takeNumber() {
		r.pos = save
		return false
	}
	r.skipHWS()
	if !r.takeByte(')') {
		r.pos = save
		return false
	}
	return true
}

func (r *sqlLex) takeOperand() bool {
	if r.takeGroup() {
		return true
	}
	if !r.eof() && sqlIsDigit(r.b[r.pos]) {
		if !(r.rem() >= 3 && r.b[r.pos] == '0' && (r.b[r.pos+1] == 'x' || r.b[r.pos+1] == 'X') && sqlIsHex(r.b[r.pos+2])) {
			i := r.pos
			for i < len(r.b) && sqlIsDigit(r.b[i]) {
				i++
			}
			if i < len(r.b) && r.b[i] == '.' && i+1 < len(r.b) && sqlIsDigit(r.b[i+1]) {
				j := i + 1
				for j < len(r.b) && sqlIsDigit(r.b[j]) {
					j++
				}
				r.pos = j
				return true
			}
		}
	}
	return r.takeLiteral()
}

func (r *sqlLex) takeCmpWithSep() bool {
	save := r.pos
	r.takeSep()
	if !r.takeCmpOpNoSpace() {
		r.pos = save
		return false
	}
	r.takeSep()
	if !r.takeOperand() {
		r.pos = save
		return false
	}
	return true
}

func (r *sqlLex) takeMember() bool {
	save := r.pos
	if !r.takeWord("in") {
		return false
	}
	r.skipHWS()
	if !r.takeByte('(') {
		r.pos = save
		return false
	}
	r.skipHWS()
	m := r.pos
	if r.takeWord("select") && r.takeGap() && r.takeNumber() {
	} else {
		r.pos = m
		if !r.takeList() {
			r.pos = save
			return false
		}
	}
	r.skipHWS()
	if !r.takeByte(')') {
		r.pos = save
		return false
	}
	return true
}

func (r *sqlLex) takeTruthTest() bool {
	save := r.pos
	if !r.takeGap() || !r.takeWord("is") || !r.takeGap() {
		r.pos = save
		return false
	}
	m := r.pos
	if r.takeWord("not") && !r.takeGap() {
		r.pos = m
	}
	if r.takeWord("null") || r.takeWord("true") || r.takeWord("false") || r.takeWord("unknown") {
		return true
	}
	r.pos = save
	return false
}

func (r *sqlLex) takeRelation() bool {
	save := r.pos
	if !r.takeOperand() {
		return false
	}
	if r.takeCmpWithSep() {
		r.takeTruthTest()
		return true
	}
	if !r.takeGap() {
		r.pos = save
		return false
	}
	m := r.pos
	if r.takeWord("between") && r.takeGap() && r.takeNumber() && r.takeGap() && r.takeWord("and") && r.takeGap() && r.takeNumber() {
		return true
	}
	r.pos = m
	if r.takeMember() {
		return true
	}
	r.pos = m
	if r.takeWord("sounds") && r.takeGap() && r.takeWord("like") && r.takeGap() && r.takeLiteral() {
		return true
	}
	r.pos = m
	if (r.takeWord("like") || r.takeWord("regexp") || r.takeWord("rlike")) && r.takeGap() && r.takeLiteral() {
		return true
	}
	r.pos = m
	if r.takeWord("is") && r.takeGap() {
		m2 := r.pos
		if r.takeWord("not") && !r.takeGap() {
			r.pos = m2
		}
		if r.takeWord("null") {
			return true
		}
	}
	r.pos = save
	return false
}

func (p *SQLExprPlan) takePropertyFunc(r *sqlLex) bool {
	save := r.pos
	if !r.takeAnyWord(p.propFuncs) {
		return false
	}
	r.skipHWS()
	if !r.takeByte('(') {
		r.pos = save
		return false
	}
	r.skipHWS()
	if !r.takeByte(')') {
		r.pos = save
		return false
	}
	return true
}

func (p *SQLExprPlan) takeCall(r *sqlLex) bool {
	if p.takePropertyFunc(r) {
		return true
	}
	save := r.pos
	if r.takeAnyWord(p.codeFuncs) {
		r.skipHWS()
		if r.takeByte('(') {
			r.skipHWS()
			if r.takeLiteral() || p.takeSubstrPart(r) {
				r.skipHWS()
				if r.takeByte(')') {
					return true
				}
			}
		}
		r.pos = save
	}
	if r.takeWord("char") || r.takeWord("concat") {
		r.skipHWS()
		if r.takeByte('(') {
			r.skipHWS()
			if r.takeList() {
				r.skipHWS()
				if r.takeByte(')') {
					return true
				}
			}
		}
		r.pos = save
	}
	return false
}

func (p *SQLExprPlan) takeSubstrPart(r *sqlLex) bool {
	save := r.pos
	if !r.takeWord("substring") && !r.takeWord("substr") {
		return false
	}
	r.skipHWS()
	if !r.takeByte('(') {
		r.pos = save
		return false
	}
	r.skipHWS()
	if !p.takePropertyFunc(r) {
		if !r.takeByte('(') {
			r.pos = save
			return false
		}
		r.skipHWS()
		if !r.takeWord("select") || !r.takeGap() || !p.takePropertyFunc(r) {
			r.pos = save
			return false
		}
		r.skipHWS()
		if !r.takeByte(')') {
			r.pos = save
			return false
		}
	}
	for k := 0; k < 2; k++ {
		r.skipHWS()
		if !r.takeByte(',') {
			r.pos = save
			return false
		}
		r.skipHWS()
		if !r.takeNumber() {
			r.pos = save
			return false
		}
	}
	r.skipHWS()
	if !r.takeByte(')') {
		r.pos = save
		return false
	}
	return true
}

func (p *SQLExprPlan) takeCountTest(r *sqlLex) bool {
	save := r.pos
	if !r.takeByte('(') {
		return false
	}
	r.skipHWS()
	if !r.takeWord("select") || !r.takeGap() || !r.takeWord("count") {
		r.pos = save
		return false
	}
	r.skipHWS()
	if !r.takeByte('(') {
		r.pos = save
		return false
	}
	r.skipHWS()
	if !r.takeByte('*') {
		r.pos = save
		return false
	}
	r.skipHWS()
	if !r.takeByte(')') || !r.takeGap() || !r.takeWord("from") || !r.takeGap() || !r.takeIdent() {
		r.pos = save
		return false
	}
	r.skipHWS()
	if !r.takeByte(')') || !r.takeCmpWithSep() {
		r.pos = save
		return false
	}
	return true
}

func (p *SQLExprPlan) takeNumericTest(r *sqlLex) bool {
	if r.takeRelation() {
		return true
	}
	save := r.pos
	if r.takeGroup() {
		r.skipHWS()
		if r.takeMember() {
			return true
		}
		r.pos = save
	}
	if r.takeWord("true") || r.takeWord("false") {
		return true
	}
	if p.takeCall(r) {
		r.takeCmpWithSep()
		return true
	}
	return p.takeCountTest(r)
}

func (p *SQLExprPlan) matchNumericView(b []byte) bool {
	r := sqlLex{b: b}
	if !r.takeDigits(1, 0) {
		return false
	}
	if !r.eof() && r.b[r.pos] == '.' {
		dots := 0
		for dots < 3 && r.rem() > 1 && r.b[r.pos] == '.' && sqlIsDigit(r.b[r.pos+1]) {
			r.pos++
			r.takeDigits(1, 0)
			dots++
		}
	} else {
		save := r.pos
		r.skipHWS()
		if r.takeByte('=') {
			r.skipHWS()
			if !r.takeNumber() {
				r.pos = save
			}
		} else {
			r.pos = save
		}
	}
	clauses := 0
	for {
		save := r.pos
		if !r.takeGap() || !(r.takeWord("and") || r.takeWord("or") || r.takeWord("xor")) || !r.takeGap() || !p.takeNumericTest(&r) {
			r.pos = save
			break
		}
		clauses++
	}
	return clauses >= 1 && r.takeEnd()
}

func (r *sqlLex) takeOrdinalItem() bool {
	if r.eof() || r.b[r.pos] < '1' || r.b[r.pos] > '9' {
		return false
	}
	r.pos++
	for r.pos < len(r.b) && sqlIsDigit(r.b[r.pos]) {
		r.pos++
	}
	save := r.pos
	if r.takeGap() && (r.takeWord("asc") || r.takeWord("desc")) {
		return true
	}
	r.pos = save
	return true
}

func (r *sqlLex) takeOrdinalsClause() bool {
	save := r.pos
	if !(r.takeWord("order") || r.takeWord("group")) || !r.takeGap() || !r.takeWord("by") || !r.takeGap() || !r.takeOrdinalItem() {
		r.pos = save
		return false
	}
	for {
		m := r.pos
		r.skipHWS()
		if !r.takeByte(',') {
			r.pos = m
			return true
		}
		r.skipHWS()
		if !r.takeOrdinalItem() {
			r.pos = save
			return false
		}
	}
}

func (p *SQLExprPlan) matchOrdinalView(b []byte) bool {
	r := sqlLex{b: b}
	return r.takeDigits(1, 0) && r.takeGap() && r.takeOrdinalsClause() && r.takeEnd()
}

// --- Display / caption / integerOperation helpers ---

func sqlMatchIntOp(b []byte) bool {
	r := sqlLex{b: b}
	if !r.takeDigits(1, 0) {
		return false
	}
	sp := 0
	for !r.eof() && (r.b[r.pos] == ' ' || r.b[r.pos] == '\t') {
		r.pos++
		sp++
	}
	if sp == 0 || !(r.takeWord("and") || r.takeWord("or") || r.takeWord("xor") || r.takeWord("div") || r.takeWord("mod")) {
		return false
	}
	sp = 0
	for !r.eof() && (r.b[r.pos] == ' ' || r.b[r.pos] == '\t') {
		r.pos++
		sp++
	}
	return sp > 0 && r.takeDigits(1, 0) && r.eof()
}

func sqlMatchWordComparison(b []byte) bool {
	k := 0
	for k < len(b) && sqlIsAlpha(b[k]) {
		k++
	}
	okPrefix := (k >= 4 && k-3 <= 64 && sqlHasSuffixFold(b[:k], "and")) ||
		(k >= 3 && k-2 <= 64 && sqlHasSuffixFold(b[:k], "or"))
	if !okPrefix {
		return false
	}
	r := sqlLex{b: b, pos: k}
	sp := 0
	for !r.eof() && (r.b[r.pos] == ' ' || r.b[r.pos] == '\t') {
		r.pos++
		sp++
	}
	if sp == 0 || !r.takeDigits(1, 0) {
		return false
	}
	for !r.eof() && (r.b[r.pos] == ' ' || r.b[r.pos] == '\t') {
		r.pos++
	}
	if !r.takeByte('=') {
		return false
	}
	for !r.eof() && (r.b[r.pos] == ' ' || r.b[r.pos] == '\t') {
		r.pos++
	}
	return r.takeDigits(1, 0) && r.eof()
}

func sqlTakeCaptionWord(b []byte, pos, maxRunes int) (int, int) {
	n := 0
	for pos < len(b) && (maxRunes == 0 || n < maxRunes) {
		if b[pos] < utf8.RuneSelf {
			if !sqlIsAlpha(b[pos]) {
				break
			}
			pos++
			n++
			continue
		}
		ru, sz := utf8.DecodeRune(b[pos:])
		if !unicode.Is(unicode.Han, ru) {
			break
		}
		pos += sz
		n++
	}
	return pos, n
}

func sqlTakeSpaceTab(b []byte, pos int) (int, int) {
	start := pos
	for pos < len(b) && (b[pos] == ' ' || b[pos] == '\t') {
		pos++
	}
	return pos, pos - start
}

func sqlTakeCaptionWords(b []byte, pos int) (int, bool) {
	next, n := sqlTakeCaptionWord(b, pos, 0)
	if n == 0 {
		return pos, false
	}
	for count := 1; count < 3; count++ {
		afterSp, sp := sqlTakeSpaceTab(b, next)
		if sp == 0 {
			break
		}
		wEnd, wn := sqlTakeCaptionWord(b, afterSp, 0)
		if wn == 0 {
			break
		}
		next = wEnd
	}
	return next, true
}

func sqlTakeCaptionStop(b []byte, pos int) (int, bool) {
	if pos >= len(b) {
		return pos, false
	}
	if b[pos] == '!' || b[pos] == '?' || b[pos] == '.' {
		return pos + 1, true
	}
	if b[pos] >= utf8.RuneSelf {
		ru, sz := utf8.DecodeRune(b[pos:])
		if ru == '。' || ru == '！' || ru == '？' {
			return pos + sz, true
		}
	}
	return pos, false
}

func sqlTakeCaptionPair(b []byte, pos int) (int, bool) {
	r := sqlLex{b: b, pos: pos}
	if !r.takeDigits(1, 0) {
		return pos, false
	}
	p2, sp := sqlTakeSpaceTab(b, r.pos)
	if sp == 0 {
		return pos, false
	}
	r.pos = p2
	if !r.takeWord("and") && !r.takeWord("or") {
		return pos, false
	}
	p2, sp = sqlTakeSpaceTab(b, r.pos)
	if sp == 0 {
		return pos, false
	}
	r.pos = p2
	if !r.takeDigits(1, 0) {
		return pos, false
	}
	p2, _ = sqlTakeSpaceTab(b, r.pos)
	if p2 >= len(b) || b[p2] != '=' {
		return pos, false
	}
	p2, _ = sqlTakeSpaceTab(b, p2+1)
	r.pos = p2
	if !r.takeDigits(1, 0) {
		return pos, false
	}
	return r.pos, true
}

func sqlTakeCaptionUnits(b []byte, pos int) (int, bool) {
	p := pos
	if p+1 < len(b) && b[p] == '.' && sqlIsDigit(b[p+1]) {
		p += 2
		for p < len(b) && sqlIsDigit(b[p]) {
			p++
		}
	}
	if after, n := sqlTakeCaptionWord(b, p, 8); n >= 1 {
		after2, _ := sqlTakeCaptionStop(b, after)
		if after2 == len(b) {
			return after2, true
		}
	}
	sep := p
	okSep := false
	if sep < len(b) && b[sep] == ',' {
		if after, sp := sqlTakeSpaceTab(b, sep+1); sp > 0 {
			sep, okSep = after, true
		}
	} else if after, sp := sqlTakeSpaceTab(b, sep); sp > 0 {
		sep, okSep = after, true
	} else if sep < len(b) && b[sep] == '\n' {
		sep, okSep = sep+1, true
	} else if sep+1 < len(b) && b[sep] == '\r' && b[sep+1] == '\n' {
		sep, okSep = sep+2, true
	}
	if !okSep {
		return pos, false
	}
	after, ok := sqlTakeCaptionWords(b, sep)
	if !ok {
		return pos, false
	}
	after, _ = sqlTakeCaptionStop(b, after)
	if after != len(b) {
		return pos, false
	}
	return after, true
}

func sqlMatchNumericCaption(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if sqlIsDigit(b[0]) {
		pos, ok := sqlTakeCaptionPair(b, 0)
		if !ok {
			return false
		}
		_, ok = sqlTakeCaptionUnits(b, pos)
		return ok
	}
	pos, ok := sqlTakeCaptionWords(b, 0)
	if !ok {
		return false
	}
	pos, sp := sqlTakeSpaceTab(b, pos)
	if sp == 0 {
		return false
	}
	pos, ok = sqlTakeCaptionPair(b, pos)
	if !ok {
		return false
	}
	if pos == len(b) {
		return true
	}
	if after, okU := sqlTakeCaptionUnits(b, pos); okU && after == len(b) {
		return true
	}
	if after, okS := sqlTakeCaptionStop(b, pos); okS && after == len(b) {
		return true
	}
	return false
}

func (p *SQLExprPlan) hasCaptionExcludeWord(b []byte) bool {
	if len(p.captionExcl) == 0 {
		return false
	}
	for i := 0; i < len(b); {
		if !sqlIsNameByte(b[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(b) && sqlIsNameByte(b[j]) {
			j++
		}
		if sqlMatchWordList(b[i:j], p.captionExcl) {
			return true
		}
		i = j
	}
	return false
}

// --- interruptedSQL & obscuredQuery ---

func (r *sqlLex) takeQuotedBreak() bool {
	save := r.pos
	r.takeDigits(0, 20)
	if !r.takeByte('\'') && !r.takeByte('"') {
		r.pos = save
		return false
	}
	r.takeByte(')')
	return true
}

func (r *sqlLex) takeSQLBreak() bool {
	if r.takeQuotedBreak() {
		return true
	}
	return r.takeDigits(1, 0)
}

func (p *SQLExprPlan) matchInterruptedSQL(b []byte) bool {
	if p.matchStoredSQL(b) {
		return true
	}
	r := sqlLex{b: b}
	if r.takeQuotedBreak() && r.takeJoin() && (r.takeWord("and") || r.takeWord("or") || r.takeWord("xor")) && r.takeJoin() {
		afterBool := r.pos
		if r.takeInterruptedEqual() && r.takeEnd() {
			return true
		}
		r.pos = afterBool
		if r.takeIdent() {
			r.skipHWS()
			if r.takeByte('(') {
				r.skipHWS()
				if r.takeDigits(1, 0) {
					r.skipHWS()
					if r.takeByte(')') {
						m := r.pos
						if !(r.takeCmpOpWS() && r.takeDigits(1, 0)) {
							r.pos = m
						}
						if r.takeStop() && r.eof() {
							return true
						}
					}
				}
			}
		}
	}
	r.pos = 0
	if r.takeSQLBreak() {
		r.skipHWS()
		if r.takeByte(';') {
			r.skipHWS()
			if r.takeWord("set") && r.takeGap() && r.takeByte('@') {
				r.takeByte('@')
				if r.takeIdent() {
					r.skipHWS()
					if r.takeByte('=') {
						r.skipHWS()
						okVal := r.takeDigits(1, 0)
						if !okVal && !r.eof() && (r.b[r.pos] == '\'' || r.b[r.pos] == '"') {
							q := r.b[r.pos]
							i := r.pos + 1
							for i < len(r.b) && sqlIsNameByte(r.b[i]) {
								i++
							}
							if i < len(r.b) && r.b[i] == q {
								r.pos = i + 1
								okVal = true
							}
						}
						if okVal {
							r.skipHWS()
							r.takeByte(';')
							if r.takeStop() && r.eof() {
								return true
							}
						}
					}
				}
			}
		}
	}
	r.pos = 0
	if !r.takeSQLBreak() || !r.takeGap() {
		return false
	}
	afterGap := r.pos
	if r.takeOrdinalsClause() && r.takeStop() && r.eof() {
		return true
	}
	r.pos = afterGap
	if r.takeWord("order") && r.takeGap() && r.takeWord("by") && r.takeGap() && r.takeWord("if") {
		r.skipHWS()
		if r.takeByte('(') {
			r.skipHWS()
			if r.takeDigits(1, 0) && r.takeCmpOpWS() && r.takeDigits(1, 0) {
				okArgs := true
				for k := 0; k < 2; k++ {
					r.skipHWS()
					if !r.takeByte(',') {
						okArgs = false
						break
					}
					r.skipHWS()
					if !r.takeDigits(1, 0) {
						okArgs = false
						break
					}
				}
				if okArgs {
					r.skipHWS()
					if r.takeByte(')') && r.takeStop() && r.eof() {
						return true
					}
				}
			}
		}
	}
	r.pos = afterGap
	if r.takeWord("limit") && r.takeGap() && r.takeDigits(1, 0) && r.takeGap() && r.takeWord("offset") && r.takeGap() && r.takeDigits(1, 0) && r.takeStop() && r.eof() {
		return true
	}
	r.pos = afterGap
	if r.takeWordCommented("union") && r.takeGap() {
		afterUnion := r.pos
		if r.takeWordCommented("select") && r.takeGap() && (r.takeDigits(1, 0) || r.takeWord("null")) {
			items := 0
			for {
				m := r.pos
				r.skipHWS()
				if !r.takeByte(',') {
					r.pos = m
					break
				}
				r.skipHWS()
				if !r.takeDigits(1, 0) && !r.takeWord("null") {
					r.pos = m
					break
				}
				items++
			}
			if items >= 1 && r.takeStop() && r.eof() {
				return true
			}
		}
		r.pos = afterUnion
		m := r.pos
		if r.takeWordCommented("all") && !r.takeGap() {
			r.pos = m
		}
		if r.takeWordCommented("select") && r.takeGap() && r.takeIdent() {
			for {
				m2 := r.pos
				r.skipHWS()
				if !r.takeByte(',') {
					r.pos = m2
					break
				}
				r.skipHWS()
				if !r.takeIdent() {
					r.pos = m2
					break
				}
			}
			if r.takeGap() && r.takeWord("from") && r.takeGap() && r.takeIdent() && r.takeEnd() {
				return true
			}
		}
	}
	return false
}

func (p *SQLExprPlan) matchStoredSQL(b []byte) bool {
	r := sqlLex{b: b}
	if !(r.takeWord("call") || r.takeWord("execute") || r.takeWord("exec")) || !r.takeGap() || !r.takeIdent() {
		return false
	}
	r.skipHWS()
	if !r.takeByte('(') {
		return false
	}
	r.skipHWS()
	if !r.takeByte('\'') || !r.takeIdent() || !r.takeByte('\'') {
		return false
	}
	r.skipHWS()
	if !r.takeByte(',') {
		return false
	}
	r.skipHWS()
	if !r.takeByte('\'') || !r.takeWord("select") || !r.takeGap() || !r.takeDigits(1, 0) || !r.takeByte('\'') {
		return false
	}
	r.skipHWS()
	return r.takeByte(')') && r.takeStop() && r.eof()
}

func (r *sqlLex) takeInterruptedEqual() bool {
	save := r.pos
	if r.takeDigits(1, 20) {
		if r.takeCmpOpWS() && r.takeDigits(1, 20) {
			return true
		}
		r.pos = save
		if r.takeDigits(1, 20) && r.takeByte('\'') && r.takeCmpOpWS() && r.takeByte('\'') && r.takeDigits(1, 20) {
			r.takeByte('\'')
			return true
		}
		r.pos = save
		return false
	}
	if !r.eof() && (r.b[r.pos] == '\'' || r.b[r.pos] == '"') {
		q := r.b[r.pos]
		r.pos++
		for r.pos < len(r.b) && (sqlIsNameByte(r.b[r.pos]) || r.b[r.pos] == ' ') {
			r.pos++
		}
		if !r.takeByte(q) || !r.takeCmpOpWS() || !r.takeByte(q) {
			r.pos = save
			return false
		}
		n := 0
		for r.pos < len(r.b) && sqlIsNameByte(r.b[r.pos]) {
			r.pos++
			n++
		}
		if n == 0 {
			r.pos = save
			return false
		}
		r.takeByte(q)
		return true
	}
	return false
}

func (p *SQLExprPlan) takeObscuredItem(r *sqlLex) bool {
	save := r.pos
	if r.takeByte('*') || r.takeDigits(1, 0) {
		return true
	}
	if r.takeByte('(') {
		if r.takeIdent() && r.takeByte(')') {
			return true
		}
		r.pos = save
		return false
	}
	if r.takeAnyWord(p.propFuncs) && r.takeExact("()") {
		return true
	}
	r.pos = save
	return r.takeIdent()
}

func (p *SQLExprPlan) takeObscuredProjection(r *sqlLex) bool {
	save := r.pos
	if !r.takeWord("select") || !r.takeGap() || !p.takeObscuredItem(r) {
		r.pos = save
		return false
	}
	for {
		m := r.pos
		r.skipHWS()
		if !r.takeByte(',') {
			r.pos = m
			return true
		}
		r.skipHWS()
		if !p.takeObscuredItem(r) {
			r.pos = save
			return false
		}
	}
}

func (r *sqlLex) takeObscuredSource() bool {
	save := r.pos
	if !r.takeGap() || !r.takeWord("from") || !r.takeGap() || !r.takeIdent() {
		r.pos = save
		return false
	}
	return true
}

func (r *sqlLex) takeQuotedTaut() bool {
	save := r.pos
	if !r.takeByte('\'') {
		return false
	}
	for r.pos < len(r.b) && sqlIsNameByte(r.b[r.pos]) {
		r.pos++
	}
	if !r.takeByte('\'') {
		r.pos = save
		return false
	}
	m := r.pos
	r.skipHWS()
	if r.takeWord("or") || r.takeWord("and") {
		r.skipHWS()
		r.takeByte('\'')
		n1 := 0
		for r.pos < len(r.b) && sqlIsNameByte(r.b[r.pos]) {
			r.pos++
			n1++
		}
		if n1 > 0 && r.takeByte('\'') && r.takeByte('=') {
			r.skipHWS()
			if r.takeByte('\'') {
				n2 := 0
				for r.pos < len(r.b) && sqlIsNameByte(r.b[r.pos]) {
					r.pos++
					n2++
				}
				if n2 > 0 && r.takeByte('\'') {
					return true
				}
			}
		}
	}
	r.pos = m
	return true
}

func (p *SQLExprPlan) matchObscuredUnionTail(r *sqlLex) bool {
	save := r.pos
	if !r.takeWord("union") || !r.takeGap() {
		r.pos = save
		return false
	}
	m := r.pos
	if r.takeWord("all") && !r.takeGap() {
		r.pos = m
	}
	if !p.takeObscuredProjection(r) {
		r.pos = save
		return false
	}
	r.takeObscuredSource()
	if r.takeEnd() {
		return true
	}
	r.pos = save
	return false
}

func (p *SQLExprPlan) matchObscuredDelayTail(r *sqlLex) bool {
	save := r.pos
	if r.takeAnyWord(p.delayFuncs) {
		r.skipHWS()
		if r.takeByte('(') {
			r.skipHWS()
			if r.takeDigits(1, 0) {
				r.skipHWS()
				if r.takeByte(')') && r.takeStop() && r.eof() {
					return true
				}
			}
		}
	}
	r.pos = save
	if r.takeIdent() && r.takeStop() && r.eof() {
		return true
	}
	r.pos = save
	return false
}

func (p *SQLExprPlan) matchObscuredQuery(b []byte) bool {
	r := sqlLex{b: b}
	if p.takeObscuredProjection(&r) && r.takeObscuredSource() {
		m := r.pos
		if r.takeGap() && r.takeWord("where") && r.takeGap() && (r.takeIdent() || r.takeDigits(1, 0)) && r.takeCmpOpWS() && (r.takeDigits(1, 0) || r.takeQuotedTaut()) {
		} else {
			r.pos = m
		}
		if r.takeEnd() {
			return true
		}
	}
	r.pos = 0
	if p.matchObscuredUnionTail(&r) {
		return true
	}
	r.pos = 0
	if r.takeQuotedBreak() {
		r.skipHWS()
		if p.matchObscuredUnionTail(&r) {
			return true
		}
	}
	r.pos = 0
	if r.takeDigits(1, 0) {
		r.skipHWS()
		if p.matchObscuredUnionTail(&r) {
			return true
		}
	}
	r.pos = 0
	m := r.pos
	if r.takeDigits(1, 0) && r.takeByte(';') {
		r.skipHWS()
	} else {
		r.pos = m
	}
	if ((r.takeWord("drop") && r.takeGap() && (r.takeWord("table") || r.takeWord("database"))) ||
		(r.takeWord("delete") && r.takeGap() && r.takeWord("from"))) &&
		r.takeGap() && r.takeIdent() && r.takeEnd() {
		return true
	}
	r.pos = 0
	if r.takeWord("insert") && r.takeGap() && r.takeWord("into") && r.takeGap() && r.takeIdent() &&
		r.takeGap() && r.takeWord("values") {
		r.skipHWS()
		if r.takeByte('(') {
			r.skipHWS()
			if r.takeDigits(1, 0) {
				r.skipHWS()
				if r.takeByte(')') && r.takeEnd() {
					return true
				}
			}
		}
	}
	r.pos = 0
	if (r.takeWord("or") || r.takeWord("and") || r.takeWord("xor")) && r.takeGap() &&
		r.takeDigits(1, 0) && r.takeCmpOpWS() && r.takeDigits(1, 0) && r.takeStop() && r.eof() {
		return true
	}
	r.pos = 0
	if r.takeDigits(1, 0) && r.takeGap() && r.takeWord("where") && r.takeGap() &&
		r.takeDigits(1, 0) && r.takeCmpOpWS() && r.takeDigits(1, 0) && r.takeStop() && r.eof() {
		return true
	}
	r.pos = 0
	if r.takeDigits(1, 0) {
		if !r.takeByte('\'') {
			r.takeByte('"')
		}
		if r.takeGap() && (r.takeWord("and") || r.takeWord("or")) && r.takeGap() {
			if p.matchObscuredDelayTail(&r) {
				return true
			}
			if r.takeDigits(1, 0) && r.takeCmpOpWS() && r.takeDigits(1, 0) && r.takeGap() {
				if p.matchObscuredDelayTail(&r) {
					return true
				}
				if r.takeIdent() && r.takeGap() && p.matchObscuredDelayTail(&r) {
					return true
				}
			}
		}
	}
	return false
}

// --- SQL boundary / interruption / continuation / separator grammar ---

func sqlCommentEdge(b []byte) ([]byte, bool) {
	b = sqlTrimScalar(b)
	if len(b) > 2 && b[len(b)-1] == '-' && trimWSLUT[b[len(b)-2]] {
		b = sqlTrimScalar(b[:len(b)-1])
	}
	switch {
	case sqlHasSuffixFold(b, "--"):
		return sqlTrimScalar(b[:len(b)-2]), true
	case sqlHasSuffixFold(b, "/*"):
		return sqlTrimScalar(b[:len(b)-2]), true
	case len(b) > 0 && b[len(b)-1] == '#':
		return sqlTrimScalar(b[:len(b)-1]), true
	}
	return nil, false
}

func (p *SQLExprPlan) interruptedValue(b []byte) bool {
	head, ok := sqlCommentEdge(b)
	if !ok || len(head) < 2 {
		return false
	}
	i := 0
	for i < len(head) && sqlIsNameByte(head[i]) {
		i++
	}
	qIdx := i
	escapedQuote := false
	if i == 0 && qIdx < len(head) && head[qIdx] == '\\' {
		qIdx++
		if qIdx < len(head) && head[qIdx] == '\\' {
			qIdx++
		}
		escapedQuote = true
	}
	if qIdx == len(head) || head[qIdx] != '\'' && head[qIdx] != '"' {
		return false
	}
	rest := sqlTrimScalar(head[qIdx+1:])
	if len(rest) != 0 && rest[0] == ')' {
		rest = sqlTrimScalar(rest[1:])
	}
	if len(rest) == 0 || len(rest) == 1 && rest[0] == '#' {
		return !escapedQuote && i >= 2 && i <= 64 && sqlIsAlpha(head[0]) && head[qIdx] == '\''
	}
	if len(rest) < 5 {
		return false
	}
	if rest[0] != ';' {
		return !escapedQuote && i != 0 && sqlIsAlpha(head[0]) && p.matchInterruptedSQL(b[qIdx:])
	}
	rest = sqlTrimScalar(rest[1:])
	j := 0
	for j < len(rest) && sqlIsAlpha(rest[j]) {
		j++
	}
	if j == 0 || j == len(rest) || (!trimWSLUT[rest[j]] && rest[j] != '\'' && rest[j] != '"') {
		return false
	}
	if !sqlMatchWordList(rest[:j], p.stmtVerbs) {
		return false
	}
	return sqlCompleteStatementBody(sqlTrimScalar(rest[j:]))
}

func sqlCompleteStatementBody(b []byte) bool {
	var quote byte
	depth := 0
	operand := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if quote != 0 {
			if c == quote {
				if i+1 < len(b) && b[i+1] == quote {
					i++
				} else {
					quote = 0
				}
			} else if c == '\\' {
				if i+1 == len(b) || b[i+1] == quote || b[i+1] < ' ' {
					return false
				}
				i++
			}
			continue
		}
		if sqlIsNameByte(c) {
			operand = true
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
			if depth > 12 {
				return false
			}
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		case ';':
			if depth != 0 || !operand {
				return false
			}
			if i+1 < len(b) {
				operand = false
			}
		case ' ', '\t', '\n', '\r', '.', ',', '*', '@', '=', ':', '+', '[', ']':
		default:
			return false
		}
	}
	return operand && depth == 0 && quote == 0
}

func (p *SQLExprPlan) mixedQuery(b []byte) bool {
	if len(b) < 15 || !sqlEqFold(b[:6], "select") || !sqlAlternatingCase(b[:6]) {
		return false
	}
	for i := 7; i+4 < len(b); i++ {
		if trimWSLUT[b[i-1]] && trimWSLUT[b[i+4]] && sqlEqFold(b[i:i+4], "from") && sqlAlternatingCase(b[i:i+4]) {
			return p.matchObscuredQuery(b)
		}
	}
	return false
}

func sqlAlternatingCase(b []byte) bool {
	changes := 0
	for i := 1; i < len(b); i++ {
		if (b[i]^b[i-1])&32 != 0 {
			changes++
		}
	}
	return changes >= 2
}

func sqlOperationLead(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if sqlIsDigit(b[0]) || b[0] == '\'' || b[0] == '"' {
		return true
	}
	if b[0] == '\\' {
		k := 1
		if k < len(b) && b[k] == '\\' {
			k++
		}
		return k < len(b) && (b[k] == '\'' || b[k] == '"')
	}
	if b[0] == '(' {
		rest := sqlTrimScalar(b[1:])
		return len(rest) >= 6 && sqlEqFold(rest[:6], "select") && (len(rest) == 6 || !sqlIsNameByte(rest[6]))
	}
	if !sqlIsAlpha(b[0]) && b[0] != '_' {
		return false
	}
	i := 1
	for i < len(b) && sqlIsNameByte(b[i]) {
		i++
	}
	if i == len(b) {
		return false
	}
	if b[i] == '\'' || b[i] == '"' {
		return true
	}
	if !trimWSLUT[b[i]] && b[i] != '/' {
		return false
	}
	switch i {
	case 2:
		return sqlEqFold(b[:i], "or")
	case 3:
		return sqlEqFold(b[:i], "and") || sqlEqFold(b[:i], "xor")
	case 4:
		return sqlEqFold(b[:i], "exec") || sqlEqFold(b[:i], "call") || sqlEqFold(b[:i], "drop")
	case 5:
		return sqlEqFold(b[:i], "union")
	case 6:
		return sqlEqFold(b[:i], "select") || sqlEqFold(b[:i], "delete") || sqlEqFold(b[:i], "insert")
	case 7:
		return sqlEqFold(b[:i], "execute")
	}
	return false
}

func (p *SQLExprPlan) interruptedTransport(view []byte) bool {
	return p.matchInterruptedSQL(view) || p.mixedQuery(view) || sqlSplitProjection(view, p.maxBytes) || p.decodedSplitProjection(view)
}

func (p *SQLExprPlan) decodedSplitProjection(b []byte) bool {
	if p.percent == nil || len(b) < 16 || (!sqlIsDigit(b[0]) && b[0]|32 != 'u') {
		return false
	}
	var buf [512]byte
	var m [4]uint64
	dec, ok := p.percent.Decode(buf[:0:p.maxBytes], b, &m)
	return ok && len(dec) < len(b) && sqlSplitProjection(dec, p.maxBytes)
}

func sqlAllDecimal(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !sqlIsDigit(c) {
			return false
		}
	}
	return true
}

func (p *SQLExprPlan) interruptedClause(b []byte) (ok, transformed bool) {
	if len(b) < 3 || len(b) > p.maxBytes {
		return false, false
	}
	head, stop := sqlCommentEdge(b)
	if stop {
		for j := 1; j < 4 && (sqlHasSuffixFold(head, "--") || sqlHasSuffixFold(head, "/*")); j++ {
			head = sqlTrimScalar(head[:len(head)-2])
		}
	}
	if !stop {
		head = sqlTrimScalar(b)
		if sqlHasSuffixFold(head, "--+") {
			head, stop = sqlTrimScalar(head[:len(head)-3]), true
		}
	}
	if len(head) >= 10 && (sqlIsDigit(head[0]) || head[0] == '(') && sqlNumericContinuation(head, stop) {
		return true, false
	}
	i := 0
	for i < len(head) && sqlIsNameByte(head[i]) {
		i++
	}
	escapedQuote := false
	qIdx := i
	if stop && i == 0 && qIdx < len(head) && head[qIdx] == '\\' {
		qIdx++
		if qIdx < len(head) && head[qIdx] == '\\' {
			qIdx++
		}
		escapedQuote = true
	}
	if i > 64 || qIdx == len(head) || head[qIdx] != '\'' && head[qIdx] != '"' {
		return false, false
	}
	if !stop && i >= 2 && i <= 32 && sqlIsAlpha(head[0]) && head[qIdx] == '\'' && sqlClosedIdentifierCommentTail(head[qIdx+1:]) {
		return true, false
	}
	if i == 0 && !stop {
		return false, false
	}
	numeric := i > 0 && sqlIsDigit(head[0])
	if numeric && (i > 20 || !sqlAllDecimal(head[:i])) {
		return false, false
	}
	s := sqlReader{p: head, pos: qIdx + 1, allowColumn: stop}
	if !s.eof() && s.p[s.pos] == ')' {
		s.pos++
	}
	if s.eof() {
		return !escapedQuote && numeric && stop && head[qIdx] == '\'' && !sqlHasSuffixFold(sqlTrimScalar(b), "/*"), false
	}
	if !s.relationGap() {
		return false, false
	}
	if stop && numeric && (s.take("asc") || s.take("desc")) {
		s.skip()
		return s.eof(), false
	}
	if !s.take("and") && !s.take("or") && !s.take("xor") {
		matchedAlt := false
		for _, alt := range p.altBoolTokens {
			if s.take(alt) {
				matchedAlt = true
				break
			}
		}
		if !matchedAlt {
			return false, false
		}
		transformed = true
	}
	if !s.relationGap() || s.eof() {
		return false, false
	}
	if i == 0 && !escapedQuote {
		return false, false
	}
	if stop && sqlIsDigit(s.p[s.pos]) && !transformed {
		return s.integerRelations(), false
	}
	if s.p[s.pos] == '\'' || s.p[s.pos] == '"' {
		quote := s.p[s.pos]
		if !s.value(0) || !s.comparison() {
			return false, false
		}
		s.skip()
		if s.eof() || s.p[s.pos] != quote || !s.value(0) {
			return false, false
		}
	} else if !stop || !(sqlIsAlpha(s.p[s.pos]) || s.p[s.pos] == '(') || !s.expression(0) || !s.bound && s.queries == 0 {
		return false, false
	}
	s.skip()
	return s.eof(), transformed
}

func sqlClosedIdentifierCommentTail(b []byte) bool {
	if len(b) < 5 || len(b) > 36 || b[0] != '/' || b[1] != '*' || b[len(b)-2] != '*' || b[len(b)-1] != '/' {
		return false
	}
	for _, c := range b[2 : len(b)-2] {
		if !sqlIsNameByte(c) {
			return false
		}
	}
	return true
}

func sqlCarriageReturnPredicate(b []byte) bool {
	s := sqlReader{p: b}
	return s.ordinal() && s.take("\r") && (s.take("and") || s.take("or") || s.take("xor")) && s.take("\r") &&
		s.ordinal() && s.comparison() && s.ordinal() && s.eof()
}

func sqlSplitProjection(b []byte, maxBytes int) bool {
	if len(b) < 16 || len(b) > maxBytes || (!sqlIsDigit(b[0]) && b[0]|32 != 'u') {
		return false
	}
	s := sqlReader{p: b}
	if sqlIsDigit(b[0]) && !s.ordinal() || !s.splitKeyword("union") || !s.splitKeyword("select") {
		return false
	}
	s.skip()
	s.separator()
	if !s.ordinal() && !s.name() {
		return false
	}
	if s.take("(") && !s.take(")") {
		return false
	}
	s.skip()
	return s.eof()
}

func sqlNumericContinuation(b []byte, terminated bool) bool {
	s := sqlReader{p: b}
	quoted := false
	if s.take("(") {
		if !s.take("select") || !s.ordinal() || !s.take(")") {
			return false
		}
	} else if !s.ordinal() {
		return false
	}
	if terminated && !s.eof() && (s.p[s.pos] == '\'' || s.p[s.pos] == '"') {
		s.pos++
		quoted = true
	}
	if s.eof() || !trimWSLUT[s.p[s.pos]] && s.p[s.pos] != ';' {
		return false
	}
	switch {
	case s.take(";"):
		if !s.followingStatement() {
			return false
		}
		s.take(";")
	case quoted:
		return false
	case s.take("and") || s.take("or") || s.take("xor"):
		if !s.qualifiedName(true) || !s.arguments() || !s.comparison() || !s.value(0) {
			return false
		}
	case s.take("limit"):
		if !s.ordinal() {
			return false
		}
		if !s.take("percent") && (!(s.take(",") || s.take("offset")) || !s.ordinal()) {
			return false
		}
	case s.take("offset"):
		if !s.ordinal() || !s.rows() || !s.take("fetch") || !(s.take("next") || s.take("first")) ||
			!s.ordinal() || !s.rows() || !s.take("only") {
			return false
		}
	case s.take("order"):
		if !s.take("by") || !s.ordinal() {
			return false
		}
		if !s.take("asc") {
			s.take("desc")
		}
		if !s.take("nulls") || !(s.take("first") || s.take("last")) {
			return false
		}
	default:
		return false
	}
	s.skip()
	return s.eof()
}

// --- sqlReader: immutable-slice integer-cursor parser (guaranteed 0 heap escapes) ---

type sqlReader struct {
	p           []byte
	pos         int
	queries     int
	bound       bool
	allowColumn bool
}

func (s *sqlReader) rem() int  { return len(s.p) - s.pos }
func (s *sqlReader) eof() bool { return s.pos >= len(s.p) }

func (s *sqlReader) skip() {
	for s.pos < len(s.p) && sqlIsHWS(s.p[s.pos]) {
		s.pos++
	}
}

func (s *sqlReader) take(t string) bool {
	s.skip()
	n := len(t)
	if s.rem() < n || !sqlEqFold(s.p[s.pos:s.pos+n], t) {
		return false
	}
	if sqlIsAlpha(t[n-1]) && s.rem() > n && sqlIsNameByte(s.p[s.pos+n]) {
		return false
	}
	s.pos += n
	return true
}

func (s *sqlReader) name() bool {
	s.skip()
	if s.eof() || !(sqlIsAlpha(s.p[s.pos]) || s.p[s.pos] == '_') {
		return false
	}
	for s.pos < len(s.p) && sqlIsNameByte(s.p[s.pos]) {
		s.pos++
	}
	return true
}

func (s *sqlReader) digits() bool {
	s.skip()
	start := s.pos
	for s.pos < len(s.p) && sqlIsDigit(s.p[s.pos]) {
		s.pos++
	}
	return s.pos > start
}

func (s *sqlReader) ordinal() bool {
	s.skip()
	start := s.pos
	return s.digits() && s.pos-start <= 20 && (s.eof() || !sqlIsNameByte(s.p[s.pos]))
}

func (s *sqlReader) rows() bool { return s.take("row") || s.take("rows") }

func (s *sqlReader) comparison() bool {
	return s.take("<>") || s.take("!=") || s.take("<=") || s.take(">=") || s.take("=") || s.take(">") || s.take("<")
}

func (s *sqlReader) qualifiedName(requireDot bool) bool {
	if !s.name() {
		return false
	}
	n := 1
	for s.take(".") {
		if n == 4 || !s.name() {
			return false
		}
		n++
	}
	return !requireDot || n > 1
}

func (s *sqlReader) separator() bool {
	if s.rem() < 4 || s.p[s.pos] != '/' || s.p[s.pos+1] != '*' || s.p[s.pos+2] == '!' || s.p[s.pos+2] == '+' {
		return false
	}
	for i := s.pos + 2; i < len(s.p)-1; i++ {
		switch s.p[i] {
		case '*':
			if s.p[i+1] != '/' {
				return false
			}
			s.pos = i + 2
			return true
		case 0, '/', '\n', '\r':
			return false
		}
	}
	return false
}

func (s *sqlReader) relationGap() bool {
	start := s.pos
	s.skip()
	for s.separator() {
		s.skip()
	}
	return s.pos > start
}

func (s *sqlReader) integerRelations() bool {
	for {
		if !s.ordinal() || !s.comparison() || !s.ordinal() {
			return false
		}
		if s.eof() {
			return true
		}
		if !s.relationGap() || !(s.take("and") || s.take("or") || s.take("xor")) || !s.relationGap() {
			return false
		}
	}
}

func (s *sqlReader) takeBreak() bool {
	if s.eof() || s.p[s.pos] != '\r' && s.p[s.pos] != '\n' {
		return false
	}
	s.pos++
	return true
}

func (s *sqlReader) splitKeyword(word string) bool {
	s.skip()
	s.separator()
	s.skip()
	altered := false
	for i := 0; i < len(word); i++ {
		if i > 0 && (s.separator() || s.takeBreak()) {
			altered = true
		}
		if s.eof() || s.p[s.pos]|32 != word[i] {
			return false
		}
		s.pos++
	}
	return altered && !s.eof() && (s.p[s.pos] == '/' || trimWSLUT[s.p[s.pos]])
}

func (s *sqlReader) literalSpan() (int, int, bool) {
	if !s.take("'") {
		return 0, 0, false
	}
	start := s.pos
	for i := start; i < len(s.p); i++ {
		switch {
		case s.p[i] < ' ':
			return 0, 0, false
		case s.p[i] == '\'':
			if i > start && s.p[i-1] == '\\' {
				return 0, 0, false
			}
			if i+1 < len(s.p) && s.p[i+1] == '\'' {
				i++
				continue
			}
			s.pos = i + 1
			return start, i, true
		}
	}
	return 0, 0, false
}

func (s *sqlReader) stringArgument() bool {
	lo, hi, ok := s.literalSpan()
	return ok && hi > lo
}

func (s *sqlReader) arguments() bool {
	if !s.take("(") {
		return false
	}
	if s.take(")") {
		return true
	}
	for {
		save := s.pos
		if s.name() && s.take("=") {
		} else {
			s.pos = save
		}
		if s.take("[") {
			if !s.stringArgument() {
				return false
			}
			for s.take(",") {
				if !s.stringArgument() {
					return false
				}
			}
			if !s.take("]") {
				return false
			}
		} else if !s.eof() && s.p[s.pos] == '\'' {
			if _, _, ok := s.literalSpan(); !ok {
				return false
			}
		} else if !s.value(1) {
			return false
		}
		if !s.take(",") {
			return s.take(")")
		}
	}
}

func (s *sqlReader) followingStatement() bool {
	switch {
	case s.take("select"):
		if s.take("*") && !s.take("from") {
			return false
		}
		return s.qualifiedName(false) && s.arguments()
	case s.take("copy"):
		if !s.qualifiedName(false) || !(s.take("from") || s.take("to")) {
			return false
		}
		s.take("program")
		return s.stringArgument()
	case s.take("bulk"):
		return s.take("insert") && s.qualifiedName(false) && s.take("from") && s.stringArgument()
	case s.take("install"):
		s.skip()
		n1 := s.pos
		if !s.name() {
			return false
		}
		n1End := s.pos
		if !s.take(";") || !s.take("load") {
			return false
		}
		s.skip()
		n2 := s.pos
		if !s.name() {
			return false
		}
		return sqlEqFoldBytes(s.p[n1:n1End], s.p[n2:s.pos])
	case s.take("load"):
		if !s.take("data") || !s.take("into") {
			return false
		}
		quoted := s.take("\x60")
		return s.qualifiedName(false) && (!quoted || s.take("\x60")) && s.take("from") && s.take("files") && s.arguments()
	}
	return false
}

func (s *sqlReader) quotedProjection() bool {
	s.name()
	s.skip()
	if s.eof() || s.p[s.pos] != '\'' && s.p[s.pos] != '"' {
		return false
	}
	q := s.p[s.pos]
	s.pos++
	if !s.take("||") || !s.take("(") || !s.take("select") || !s.projection(1) || !s.take("||") {
		return false
	}
	s.skip()
	if s.eof() || s.p[s.pos] != q {
		return false
	}
	s.pos++
	s.skip()
	return s.eof()
}

func (s *sqlReader) single(c, comment byte) bool {
	s.skip()
	if s.eof() || s.p[s.pos] != c || s.rem() > 1 && s.p[s.pos+1] == comment {
		return false
	}
	s.pos++
	return true
}

func (s *sqlReader) list(depth int) bool {
	for {
		if !s.expression(depth) {
			return false
		}
		if !s.take(",") {
			return s.take(")")
		}
	}
}

func (s *sqlReader) expression(depth int) bool {
	if depth > 6 || !s.value(depth) {
		return false
	}
	for {
		if s.take("is") {
			s.take("not")
			if !(s.take("null") || s.take("true") || s.take("false")) {
				return false
			}
		} else {
			neg := s.take("not")
			switch {
			case s.take("between"):
				if !s.value(depth) || !s.take("and") || !s.value(depth) {
					return false
				}
			case s.take("in"):
				if !s.take("(") {
					return false
				}
				if s.take("select") {
					if !s.projection(depth + 1) {
						return false
					}
				} else if !s.list(depth + 1) {
					return false
				}
			case s.take("like") || s.take("regexp") || s.take("rlike"):
				if !s.value(depth) {
					return false
				}
			case neg:
				return false
			case s.take("<>") || s.take("!=") || s.take("<=") || s.take(">=") || s.take("=") || s.take("<") || s.take(">") ||
				s.take("and") || s.take("or") || s.take("xor") || s.take("div") || s.take("mod") || s.take("||") ||
				s.take("+") || s.take("*") || s.take("%") || s.single('-', '-') || s.single('/', '*'):
				if !s.value(depth) {
					return false
				}
			default:
				return true
			}
		}
		s.bound = true
	}
}

func (s *sqlReader) value(depth int) bool {
	s.skip()
	if depth > 6 || s.eof() {
		return false
	}
	if s.take("exists") {
		s.bound = true
		return s.take("(") && s.take("select") && s.projection(depth+1)
	}
	if s.take("case") {
		if !s.take("when") {
			if !s.value(depth+1) || !s.take("when") {
				return false
			}
		}
		for {
			if !s.expression(depth+1) || !s.take("then") || !s.expression(depth+1) {
				return false
			}
			if !s.take("when") {
				break
			}
		}
		if s.take("else") && !s.expression(depth+1) {
			return false
		}
		if !s.take("end") {
			return false
		}
		s.bound = true
		return true
	}
	if s.take("(") {
		if s.take("select") {
			return s.projection(depth + 1)
		}
		return s.expression(depth+1) && s.take(")")
	}
	if s.take("true") || s.take("false") || s.take("null") {
		return true
	}
	if s.take("~") || s.take("-") {
		return s.digits()
	}
	if s.rem() >= 2 && s.p[s.pos] == '0' && s.p[s.pos+1]|32 == 'x' {
		s.pos += 2
		start := s.pos
		for s.pos < len(s.p) && sqlIsHex(s.p[s.pos]) {
			s.pos++
		}
		return s.pos > start
	}
	if s.digits() {
		return true
	}
	if s.eof() {
		return false
	}
	if q := s.p[s.pos]; q == '\'' || q == '"' {
		s.pos++
		for s.pos < len(s.p) && sqlIsNameByte(s.p[s.pos]) {
			s.pos++
		}
		if s.eof() || s.p[s.pos] != q {
			return false
		}
		s.pos++
		return true
	}
	if s.take("@@") {
		return s.name()
	}
	if s.take("select") || !s.name() {
		return false
	}
	if !s.take("(") {
		return depth > 0 || s.allowColumn
	}
	s.bound = true
	if s.take("*") {
		return s.take(")")
	}
	return s.take(")") || s.list(depth+1)
}

func (s *sqlReader) projection(depth int) bool {
	if depth > 6 {
		return false
	}
	star := s.take("*")
	if !star && !s.expression(depth) {
		return false
	}
	for !star && depth > 1 && s.take(",") {
		if !s.expression(depth) {
			return false
		}
		save := s.pos
		if s.take("from") || s.take("group") || s.take("limit") {
			s.pos = save
			continue
		}
		s.pos = save
		if s.take("as") {
			if !s.name() {
				return false
			}
		} else {
			s.name()
		}
	}
	if s.take("from") {
		if s.take("(") {
			if !s.take("select") || !s.projection(depth+1) {
				return false
			}
			s.take("as")
			if !s.name() {
				return false
			}
		} else if !s.name() || s.take(".") && !s.name() {
			return false
		}
		s.bound = true
		if s.take("where") && !s.expression(depth+1) {
			return false
		}
		if s.take("group") && (!s.take("by") || !(s.name() || s.digits())) {
			return false
		}
	} else if star {
		return false
	}
	if s.take("limit") {
		if !s.digits() {
			return false
		}
		s.bound = true
	}
	if !s.take(")") {
		return false
	}
	s.queries++
	return true
}
