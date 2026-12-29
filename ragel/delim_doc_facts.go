package ragel

import (
	"bytes"
	"errors"
)

// TagMarkupSpec configures generic balanced XML/HTML tag, attribute, and
// caller-declared active-tag scanning without regex or hardcoded security words.
type TagMarkupSpec struct {
	MaxDepth             int
	FlaggedTags          *ASCIIClassifier // caller-flagged script/embed tag names
	AllowedEventAttrs    *ASCIIClassifier // caller-declared event attribute names
	AllowedScriptTypes   *ASCIIClassifier // caller-declared inert data script types
	TemplateBindAttrs    *ASCIIClassifier // caller-declared dynamic binding attributes
	DisallowedAttrValues *LiteralMask     // caller-declared disallowed attribute values
	DisallowedDocMask    *LiteralMask     // caller-declared XML disallowed literals
	ActiveBodyMask       *LiteralMask     // caller-declared active body literals inside script/template regions
	InlineStyleSpec      *DeclBlockSpec   // optional inline style="..." declaration classifier
}

type TagMarkupPlan struct {
	spec TagMarkupSpec
}

func CompileTagMarkupPlan(s TagMarkupSpec) (*TagMarkupPlan, error) {
	if s.MaxDepth <= 0 {
		s.MaxDepth = 32
	}
	return &TagMarkupPlan{spec: s}, nil
}

// TagMarkupFacts reports purely structural XML/HTML tag balance and caller
// classifier hits computed in a single forward pass.
type TagMarkupFacts struct {
	BalancedXML       bool
	ClosedHTMLDoc     bool
	ClosedHTMLForm    bool
	ClosedSchemaJSON  bool
	ClosedComponent   bool
	ActiveRegionStart int
	ActiveRegionLen   int
	HasEventAttr      bool
	HasJSXEventAttr   bool
	JSXEventCount     uint8
	HasJSXCallNoArrow bool
	HasPlainClassAttr bool
	HasBodyTagAttr    bool
	HasTemplateBind   bool
	HasUnsafeAttrVal  bool
	HasFlaggedTag     bool
	HasDisallowedDoc  bool
	InlineStyleBits   uint64
}

// EvalOn performs zero-alloc single-pass balanced tag & attribute inspection (cold <1% gated evaluator).
func (p *TagMarkupPlan) EvalOn(o RegionOutput, v ViewSpec) (TagMarkupFacts, bool) {
	if p == nil {
		return TagMarkupFacts{}, false
	}
	raw, mask, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 3 || len(raw) > 32768 || mask[0]&(1<<'<') == 0 {
		return TagMarkupFacts{}, false
	}
	out := TagMarkupFacts{ActiveRegionStart: -1}
	tb := trimASCIISpace(raw)
	if len(tb) < 3 {
		return out, true
	}
	if p.spec.DisallowedDocMask != nil {
		if lo, hi := p.spec.DisallowedDocMask.MatchesMasked(tb, &mask); (lo | hi) != 0 {
			out.HasDisallowedDoc = true
		}
	}
	mayUnsafeAttr := p.spec.DisallowedAttrValues != nil && p.spec.DisallowedAttrValues.Possible(&mask)
	mayActiveBody := p.spec.ActiveBodyMask == nil || p.spec.ActiveBodyMask.Possible(&mask)
	// Single-pass tag/attribute/XML-balance walker
	var stack [32][]byte
	depth, elems := 0, 0
	xmlOK := tb[0] == '<' && tb[len(tb)-1] == '>'
	hasNonJSFirstTag := false
	firstTagEnd := -1
	i, n := 0, len(tb)
	for i < n {
		lt := bytes.IndexByte(tb[i:], '<')
		if lt < 0 {
			break
		}
		pos := i + lt
		if pos+2 >= n {
			xmlOK = false
			break
		}
		if tb[pos+1] == '!' || tb[pos+1] == '?' {
			if tb[pos+1] == '?' {
				if pos > 0 || !hasPrefixFoldASCII(tb[pos:], "<?xml") || (pos+5 < n && tb[pos+5] != ' ' && tb[pos+5] != '\t' && tb[pos+5] != '\r' && tb[pos+5] != '\n') {
					xmlOK = false
				}
				end := bytes.Index(tb[pos+2:], []byte("?>"))
				if end < 0 {
					xmlOK = false
					break
				}
				i = pos + 2 + end + 2
				continue
			}
			if pos+4 <= n && tb[pos+2] == '-' && tb[pos+3] == '-' {
				end := bytes.Index(tb[pos+4:], []byte("-->"))
				if end < 0 {
					xmlOK = false
					break
				}
				i = pos + 4 + end + 3
				continue
			}
			xmlOK = false
			gt := bytes.IndexByte(tb[pos+2:], '>')
			if gt < 0 {
				break
			}
			i = pos + 2 + gt + 1
			continue
		}
		closing := tb[pos+1] == '/'
		tStart := pos + 1
		if closing {
			tStart++
		}
		tEnd := tStart
		for tEnd < n && (isAlphaASCII(tb[tEnd]) || (tb[tEnd] >= '0' && tb[tEnd] <= '9') || tb[tEnd] == '-' || tb[tEnd] == ':' || tb[tEnd] == '_' || tb[tEnd] == '.') {
			tEnd++
		}
		if tEnd == tStart {
			xmlOK = false
			i = pos + 1
			continue
		}
		tag := tb[tStart:tEnd]
		j := tEnd
		var q byte
		for j < n {
			c := tb[j]
			if q != 0 {
				if c == q {
					q = 0
				}
			} else if c == '"' || c == '\'' {
				q = c
			} else if c == '>' {
				break
			}
			j++
		}
		if j >= n || q != 0 {
			xmlOK = false
			break
		}
		if closing {
			if xmlOK {
				if depth == 0 || !bytes.Equal(stack[depth-1], tag) {
					xmlOK = false
				} else {
					depth--
				}
			}
		} else {
			selfClose := j > tEnd && tb[j-1] == '/'
			attrs := tb[tEnd:j]
			if selfClose {
				attrs = tb[tEnd : j-1]
			}
			hasEv, hasEvActive, hasJSXEv, hasJSXCallNoArrow, hasPlainClass, hasBind, hasUnsafe, nonJSScript, styleBits := p.inspectAttrs(attrs, mayUnsafeAttr, mayActiveBody)
			out.InlineStyleBits |= styleBits
			if hasEv {
				out.HasEventAttr = true
			}
			if hasJSXEv {
				out.HasJSXEventAttr = true
				if out.JSXEventCount < 255 {
					out.JSXEventCount++
				}
			}
			if hasJSXCallNoArrow {
				out.HasJSXCallNoArrow = true
			}
			if hasPlainClass {
				out.HasPlainClassAttr = true
			}
			if len(trimASCIISpace(attrs)) > 0 &&
				!eqFoldASCIIBytes(tag, "form") && !eqFoldASCIIBytes(tag, "input") &&
				!eqFoldASCIIBytes(tag, "button") && !eqFoldASCIIBytes(tag, "script") &&
				!eqFoldASCIIBytes(tag, "a") && !eqFoldASCIIBytes(tag, "meta") && !eqFoldASCIIBytes(tag, "link") &&
				!eqFoldASCIIBytes(tag, "html") && !eqFoldASCIIBytes(tag, "textarea") && !eqFoldASCIIBytes(tag, "label") {
				out.HasBodyTagAttr = true
			}
			if hasBind {
				out.HasTemplateBind = true
			}
			if hasUnsafe {
				out.HasUnsafeAttrVal = true
			}
			isFlagged := p.spec.FlaggedTags != nil && p.spec.FlaggedTags.Classify(tag) != 0
			if isFlagged && !nonJSScript {
				out.HasFlaggedTag = true
			}
			if elems == 0 {
				firstTagEnd = j
				hasNonJSFirstTag = nonJSScript
			}
			activeHit := hasEvActive || hasBind || hasUnsafe
			if !activeHit && isFlagged && !nonJSScript {
				if p.spec.ActiveBodyMask == nil {
					activeHit = true
				} else if mayActiveBody {
					if lo, hi := p.spec.ActiveBodyMask.Matches(tb[pos:]); (lo | hi) != 0 {
						activeHit = true
					}
				}
			}
			if activeHit && out.ActiveRegionStart < 0 {
				out.ActiveRegionStart = pos
				out.ActiveRegionLen = j + 1 - pos
			}
			elems++
			if xmlOK && !selfClose {
				if depth >= len(stack) || depth >= p.spec.MaxDepth {
					xmlOK = false
				} else {
					stack[depth] = tag
					depth++
				}
			}
		}
		i = j + 1
	}
	if !out.HasEventAttr && !out.HasTemplateBind && !out.HasUnsafeAttrVal && !out.HasFlaggedTag {
		if !out.HasDisallowedDoc {
			out.BalancedXML = xmlOK && elems > 0 && depth == 0
		}
		if hasNonJSFirstTag && firstTagEnd > 0 && hasSuffixFoldASCII(tb, "</script>") {
			body := trimASCIISpace(tb[firstTagEnd+1 : len(tb)-len("</script>")])
			if len(body) >= 2 && body[0] == '{' && body[len(body)-1] == '}' && bytes.IndexByte(body, '<') < 0 {
				out.ClosedSchemaJSON = isBalancedBraces(body)
			}
		} else if (hasPrefixFoldASCII(tb, "<!doctype html") || hasPrefixFoldASCII(tb, "<html")) && hasSuffixFoldASCII(tb, "</html>") {
			out.ClosedHTMLDoc = true
		} else if hasPrefixFoldASCII(tb, "<form") && hasSuffixFoldASCII(tb, "</form>") && bytes.Index(tb, []byte("://")) < 0 && bytes.Index(tb, []byte("//")) < 0 {
			out.ClosedHTMLForm = true
		} else if (hasPrefixFoldASCII(tb, "<button") && hasSuffixFoldASCII(tb, "</button>")) || (hasPrefixFoldASCII(tb, "<input") && hasSuffixFoldASCII(tb, "/>")) {
			out.ClosedComponent = true
		}
	}
	return out, true
}

func (p *TagMarkupPlan) inspectAttrs(attrs []byte, mayUnsafeAttr, mayActiveBody bool) (hasEvent, hasEventActive, hasJSXEvent, hasJSXCallNoArrow, hasPlainClass, hasBind, hasUnsafe, nonJSScript bool, styleBits uint64) {
	if mayUnsafeAttr && len(attrs) > 0 {
		if lo, hi := p.spec.DisallowedAttrValues.Matches(attrs); (lo | hi) != 0 {
			hasUnsafe = true
		}
	}
	i, n := 0, len(attrs)
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n' || attrs[i] == '/') {
			i++
		}
		if i >= n {
			break
		}
		kStart := i
		for i < n && attrs[i] != '=' && attrs[i] != ' ' && attrs[i] != '\t' && attrs[i] != '\r' && attrs[i] != '\n' && attrs[i] != '/' {
			i++
		}
		name := attrs[kStart:i]
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
		var val []byte
		isBracedExpr := false
		if i < n && attrs[i] == '=' {
			i++
			for i < n && (attrs[i] == ' ' || attrs[i] == '\t') {
				i++
			}
			if i < n && (attrs[i] == '"' || attrs[i] == '\'') {
				q := attrs[i]
				i++
				vStart := i
				for i < n && attrs[i] != q {
					i++
				}
				val = attrs[vStart:i]
				if i < n {
					i++
				}
			} else if i < n && attrs[i] == '{' {
				isBracedExpr = true
				depth := 1
				i++
				vStart := i
				for i < n && depth > 0 {
					if attrs[i] == '{' {
						depth++
					} else if attrs[i] == '}' {
						depth--
					}
					if depth > 0 {
						i++
					}
				}
				val = attrs[vStart:i]
				if i < n && attrs[i] == '}' {
					i++
				}
			} else {
				vStart := i
				for i < n && attrs[i] != ' ' && attrs[i] != '\t' && attrs[i] != '\r' && attrs[i] != '\n' {
					i++
				}
				val = attrs[vStart:i]
			}
		}
		if len(name) >= 3 && p.spec.AllowedEventAttrs != nil && p.spec.AllowedEventAttrs.Classify(name) != 0 {
			if isBracedExpr {
				hasJSXEvent = true
				if bytes.IndexByte(val, '(') >= 0 && bytes.Index(val, []byte("=>")) < 0 {
					hasJSXCallNoArrow = true
				}
			} else {
				hasEvent = true
				if p.spec.ActiveBodyMask == nil {
					hasEventActive = true
				} else if mayActiveBody {
					if lo, hi := p.spec.ActiveBodyMask.Matches(val); (lo | hi) != 0 {
						hasEventActive = true
					}
				}
			}
		}
		if eqFoldASCIIBytes(name, "class") {
			hasPlainClass = true
		}
		if len(name) >= 3 && p.spec.TemplateBindAttrs != nil && p.spec.TemplateBindAttrs.Classify(name) != 0 {
			hasBind = true
		}
		if eqFoldASCIIBytes(name, "type") && p.spec.AllowedScriptTypes != nil && len(val) > 0 && p.spec.AllowedScriptTypes.Classify(val) != 0 {
			nonJSScript = true
		}
		if eqFoldASCIIBytes(name, "style") && p.spec.InlineStyleSpec != nil && len(val) >= 5 {
			df := evalDeclBlockBytes(val, p.spec.InlineStyleSpec)
			styleBits |= df.MatchedPairBits
		}
	}
	return
}

// FilterExprSpec configures generic RFC 4515 parenthesis balance & JSON `$key`
// object-depth analysis.
type FilterExprSpec struct {
	SafeOpWords      *ASCIIClassifier
	FlaggedOpWords   *ASCIIClassifier
	ScopedParentKeys *ASCIIClassifier
	ScalarMask       *LiteralMask
}

// FilterExprFacts reports purely structural filter/object syntax facts.
type FilterExprFacts struct {
	ClosedJSONObject     bool
	ClosedSafeJSONObject bool
	HasFlaggedJSONOp     bool
	HasScopedParentOp    bool
	HasUnknownJSONOp     bool
	HasScalarMaskHit     bool
	HasUnbalancedParen   bool
	HasFoldedParen       bool
	ClosedRFC4515        bool
}

// EvalOn evaluates RFC 4515 filter balance & JSON `$op` structure in a single pass (cold <1% gated evaluator).
func (spec *FilterExprSpec) EvalOn(o RegionOutput, v ViewSpec, fold *FoldPlan, checkFolded bool) (FilterExprFacts, bool) {
	data, mask, _, _, ok := o.resolveView(v)
	if !ok || len(data) < 4 {
		return FilterExprFacts{}, false
	}
	tb := trimASCIISpace(data)
	var out FilterExprFacts
	if len(tb) >= 5 && tb[0] == '{' && tb[len(tb)-1] == '}' && mask[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') {
		var safeOps, flagOps, parentKeys *ASCIIClassifier
		if spec != nil {
			safeOps, flagOps, parentKeys = spec.SafeOpWords, spec.FlaggedOpWords, spec.ScopedParentKeys
		}
		out.ClosedJSONObject, out.ClosedSafeJSONObject, out.HasFlaggedJSONOp, out.HasScopedParentOp, out.HasUnknownJSONOp =
			walkJSONDollarKeys(tb, safeOps, flagOps, parentKeys)
	}
	if spec != nil && spec.ScalarMask != nil && len(tb) >= 8 {
		if lo, hi := spec.ScalarMask.MatchesMasked(tb, &mask); (lo | hi) != 0 {
			out.HasScalarMaskHit = true
		}
	}
	if mask[0]&(1<<'('|1<<')'|1<<'=') == (1<<'(' | 1<<')' | 1<<'=') {
		out.HasUnbalancedParen, out.ClosedRFC4515 = scanRFC4515Parens(tb)
	}
	if !out.HasUnbalancedParen && checkFolded && fold != nil && len(tb) <= 2048 && o.delivery != nil &&
		(mask[2]|mask[3] != 0 || mask[0]&(1<<'('|1<<')') == (1<<'('|1<<')')) {
		if o.delivery.views == nil {
			o.delivery.views = new(regionViewCache)
		}
		fr := fold.Apply(o.delivery.views.foldBuf[:], tb, nil)
		if fr.Status == 0 && fr.Bytes > 0 {
			fb := trimASCIISpace(o.delivery.views.foldBuf[:fr.Bytes])
			unbal, _ := scanRFC4515Parens(fb)
			out.HasFoldedParen = unbal || hasAdjacentCloseOpenParen(fb)
		}
	}
	return out, true
}

func walkJSONDollarKeys(b []byte, safeOps, flagOps, parentKeys *ASCIIClassifier) (closed, closedSafe, hasFlag, hasScopedParent, hasUnknown bool) {
	depth := 0
	var quote byte
	hasDollar, hasSafe := false, false
	var scopeDepth [16]bool
	inScope := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(b) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			q, start := c, i+1
			j := start
			for j < len(b) {
				if b[j] == '\\' && j+1 < len(b) {
					j += 2
					continue
				}
				if b[j] == q {
					break
				}
				j++
			}
			if j >= len(b) {
				return false, false, false, false, false
			}
			tok := b[start:j]
			k := j + 1
			for k < len(b) && (b[k] == ' ' || b[k] == '\t' || b[k] == '\r' || b[k] == '\n') {
				k++
			}
			if k < len(b) && b[k] == ':' {
				if len(tok) >= 2 && tok[0] == '$' && isAlphaASCII(tok[1]) {
					hasDollar = true
					if inScope {
						hasScopedParent = true
					}
					if flagOps != nil && flagOps.Classify(tok) != 0 {
						hasFlag = true
					} else if safeOps != nil && safeOps.Classify(tok) != 0 {
						hasSafe = true
					} else {
						hasUnknown = true
					}
				} else if parentKeys != nil && len(tok) >= 2 && len(tok) <= 40 && depth >= 1 && depth < len(scopeDepth) {
					scopeDepth[depth] = parentKeys.Classify(tok) != 0
					inScope = false
					for d := 1; d <= depth; d++ {
						if scopeDepth[d] {
							inScope = true
							break
						}
					}
				}
			}
			i = j
			continue
		}
		if c == '{' || c == '[' {
			depth++
			if depth < len(scopeDepth) {
				scopeDepth[depth] = false
			}
		} else if c == '}' || c == ']' {
			if depth > 0 && depth < len(scopeDepth) {
				scopeDepth[depth] = false
			}
			depth--
			if depth < 0 || (depth == 0 && i+1 < len(b)) {
				return false, false, false, false, false
			}
			inScope = false
			for d := 1; d <= depth && d < len(scopeDepth); d++ {
				if scopeDepth[d] {
					inScope = true
					break
				}
			}
		} else if c == ',' && depth > 0 && depth < len(scopeDepth) {
			scopeDepth[depth] = false
			inScope = false
			for d := 1; d <= depth; d++ {
				if scopeDepth[d] {
					inScope = true
					break
				}
			}
		}
	}
	closed = depth == 0 && quote == 0 && hasDollar
	closedSafe = closed && hasSafe && !hasFlag && !hasUnknown && !hasScopedParent
	return
}

// Single-pass RFC 4515 parenthesis balance & breakout transition scanner.
func scanRFC4515Parens(b []byte) (unbalancedBreakout, closedRFC bool) {
	if len(b) < 4 {
		return false, false
	}
	depth := 0
	hasEq := false
	asciiPrintable := b[0] == '(' && b[len(b)-1] == ')'
	sawNeg := false
	sawOpenAfterNeg := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < 0x20 || c >= 0x7f {
			asciiPrintable = false
		}
		switch c {
		case '(':
			depth++
			if sawNeg {
				sawOpenAfterNeg = true
			}
		case ')':
			depth--
			if depth < 0 {
				sawNeg = true
				asciiPrintable = false
			} else if depth == 0 && i+1 < len(b) {
				asciiPrintable = false
			}
		case '=':
			hasEq = true
			if sawOpenAfterNeg {
				unbalancedBreakout = true
			}
		}
	}
	return unbalancedBreakout, asciiPrintable && depth == 0 && hasEq
}

func hasAdjacentCloseOpenParen(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == ')' {
			if b[i+1] == '(' {
				if (i > 0 && b[i-1] == '*') || (i+2 < len(b) && (b[i+2] == '|' || b[i+2] == '&')) {
					return true
				}
			}
		}
	}
	return false
}

// SQLStmtSpec configures generic single-statement SQL lexical validation.
type SQLStmtSpec struct {
	MaxBytes              int
	LeadKeywords          *ASCIIClassifier
	DisallowedVocab       *TextVocabulary
	DisallowedMask        *LiteralMask
	QuotedDisallowedMask  *LiteralMask
	BracketDisallowedMask *LiteralMask
	ExprDisallowedMask    *LiteralMask
	PingTableWords        *ASCIIClassifier
	StripOuterXMLTags     bool
	AllowEscapedPunct     bool
}

type SQLStmtPlan struct {
	spec SQLStmtSpec
}

func CompileSQLStmtPlan(s SQLStmtSpec) (*SQLStmtPlan, error) {
	if s.LeadKeywords == nil {
		return nil, errors.New("ragel: SQLStmtPlan requires LeadKeywords")
	}
	if s.MaxBytes <= 0 {
		s.MaxBytes = 16384
	}
	return &SQLStmtPlan{spec: s}, nil
}

// SQLStmtFacts reports generic single-statement SQL token properties.
type SQLStmtFacts struct {
	ValidSingleStmt bool
	HasPlaceholder  bool
	HasSemicolon    bool
	HasComment      bool
	HasConstComp    bool
	HasUnion        bool
	HasConstantPing bool
	DisallowedHit   bool
	QuotedIdents    uint16
	QualDots        uint16
	EscapedPunct    uint16
	SubquerySelects uint16
	HasGroupBy      bool
	HasOrderBy      bool
	HasJoin         bool
	HasJoinCond     bool
	HasAs           bool
	HasWhere        bool
	HasValues       bool
	HasFrom         bool
	HasOr           bool
	HasWildcard     bool
}

// EvalOn validates single-statement SQL token structure in one pass (cold <1% gated evaluator).
func (p *SQLStmtPlan) EvalOn(o RegionOutput, v ViewSpec) (SQLStmtFacts, bool) {
	if p == nil {
		return SQLStmtFacts{}, false
	}
	raw, _, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 6 || len(raw) > p.spec.MaxBytes {
		return SQLStmtFacts{}, false
	}
	var out SQLStmtFacts
	b := trimASCIISpace(raw)
	if len(b) < 6 {
		return out, true
	}
	if p.spec.StripOuterXMLTags && o.delivery != nil &&
		(bytes.IndexByte(b, '<') >= 0 || bytes.IndexByte(b, '#') >= 0 || bytes.IndexByte(b, '&') >= 0) {
		if o.delivery.views == nil {
			o.delivery.views = new(regionViewCache)
		}
		if b[0] == '<' {
			if rest, okStrip := stripLeadingPingXMLElement(b, p.spec.PingTableWords); okStrip {
				b = rest
			}
		}
		if len(b) >= 6 && (bytes.IndexByte(b, '<') >= 0 || bytes.Index(b, []byte("#if(")) >= 0 || bytes.Index(b, []byte("#end")) >= 0 || bytes.Index(b, []byte("&gt;")) >= 0 || bytes.Index(b, []byte("&lt;")) >= 0 || bytes.Index(b, []byte("&amp;")) >= 0) {
			b = trimASCIISpace(stripSimpleXMLTags(b, o.delivery.views.scalarBuf2[:0]))
		}
	}
	if len(b) < 6 {
		return out, true
	}
	if p.spec.DisallowedMask != nil {
		if lo, hi := p.spec.DisallowedMask.Matches(b); (lo | hi) != 0 {
			out.DisallowedHit = true
			return out, true
		}
	}
	if isConstantPingSQL(b, p.spec.PingTableWords) {
		out.HasConstantPing = true
		out.ValidSingleStmt = true
		return out, true
	}

	const (
		tkNone = iota
		tkWord
		tkNum
		tkStr
		tkIdent
		tkPlaceholder
		tkComp
		tkOther
	)
	var prev2, prev1 uint8
	var prev1Word [16]byte
	prev1Len := 0
	parenDepth := 0
	firstWord, hasClause := true, false
	i, n := 0, len(b)
	for i < n {
		c := b[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == ';' {
			out.HasSemicolon = true
			return out, true
		}
		if (c == '-' && i+1 < n && b[i+1] == '-') || (c == '/' && i+1 < n && b[i+1] == '*') {
			out.HasComment = true
			return out, true
		}
		if c == '\\' && p.spec.AllowEscapedPunct && i+1 < n {
			nx, step := b[i+1], 2
			if nx == '\\' && i+2 < n {
				nx, step = b[i+2], 3
			}
			if nx == '(' {
				parenDepth++
			} else if nx == ')' {
				parenDepth--
				if parenDepth < 0 {
					return out, true
				}
			} else if nx != '*' && nx != '.' && nx != '+' && nx != '?' {
				return out, true
			}
			out.EscapedPunct++
			i += step
			continue
		}
		if c == '#' && i+2 < n && b[i+1] == '{' {
			end := bytes.IndexByte(b[i+2:], '}')
			if end < 0 {
				return out, true
			}
			if p.spec.ExprDisallowedMask != nil {
				if lo, hi := p.spec.ExprDisallowedMask.Matches(b[i+2 : i+2+end]); (lo | hi) != 0 {
					out.DisallowedHit = true
					return out, true
				}
			}
			out.HasPlaceholder = true
			prev2, prev1, prev1Len = prev1, tkPlaceholder, 0
			i += 2 + end + 1
			continue
		}
		if c == '$' && i+2 < n && b[i+1] == '{' && bytes.Contains(b, []byte("#{")) {
			end := bytes.IndexByte(b[i+2:], '}')
			if end > 0 && end <= 48 {
				inner := b[i+2 : i+2+end]
				okIdent := isAlphaASCII(inner[0]) || inner[0] == '_'
				for k := 1; okIdent && k < len(inner); k++ {
					ic := inner[k]
					okIdent = isAlphaASCII(ic) || (ic >= '0' && ic <= '9') || ic == '_' || ic == '.'
				}
				if okIdent {
					prev2, prev1, prev1Len = prev1, tkIdent, 0
					i += 2 + end + 1
					continue
				}
			}
		}
		if c == '?' || (c == '$' && i+1 < n && b[i+1] >= '1' && b[i+1] <= '9') || (c == ':' && i+1 < n && isAlphaASCII(b[i+1])) {
			i++
			for i < n && (isAlphaASCII(b[i]) || (b[i] >= '0' && b[i] <= '9') || b[i] == '_') {
				i++
			}
			out.HasPlaceholder = true
			prev2, prev1, prev1Len = prev1, tkPlaceholder, 0
			continue
		}
		if c == '\'' {
			j, closed := i+1, false
			for j < n {
				if b[j] == '\\' {
					j += 2
					continue
				}
				if b[j] == '\'' {
					if j+1 < n && b[j+1] == '\'' {
						j += 2
						continue
					}
					closed = true
					break
				}
				j++
			}
			if !closed {
				return out, true
			}
			if p.spec.QuotedDisallowedMask != nil {
				if lo, hi := p.spec.QuotedDisallowedMask.Matches(b[i+1 : j]); (lo | hi) != 0 {
					out.DisallowedHit = true
					return out, true
				}
			}
			if prev1 == tkComp && (prev2 == tkStr || prev2 == tkNum) {
				out.HasConstComp = true
				return out, true
			}
			prev2, prev1, prev1Len = prev1, tkStr, 0
			i = j + 1
			continue
		}
		if c == '"' || c == '`' || c == '[' {
			closeC := c
			if c == '[' {
				closeC = ']'
			}
			j := i + 1
			for j < n && b[j] != closeC {
				j++
			}
			if j >= n {
				return out, true
			}
			if c == '[' && p.spec.BracketDisallowedMask != nil {
				if lo, hi := p.spec.BracketDisallowedMask.Matches(b[i+1 : j]); (lo | hi) != 0 {
					out.DisallowedHit = true
					return out, true
				}
			}
			out.QuotedIdents++
			prev2, prev1, prev1Len = prev1, tkIdent, 0
			i = j + 1
			continue
		}
		if c == '(' {
			parenDepth++
			prev2, prev1, prev1Len = prev1, tkOther, 0
			i++
			continue
		}
		if c == ')' {
			parenDepth--
			if parenDepth < 0 {
				return out, true
			}
			prev2, prev1, prev1Len = prev1, tkOther, 0
			i++
			continue
		}
		if c == '=' || c == '<' || c == '>' || (c == '!' && i+1 < n && b[i+1] == '=') {
			if i+1 < n && (b[i+1] == '=' || b[i+1] == '>') {
				i += 2
			} else {
				i++
			}
			prev2, prev1, prev1Len = prev1, tkComp, 0
			continue
		}
		if c >= '0' && c <= '9' {
			for i < n && ((b[i] >= '0' && b[i] <= '9') || b[i] == '.') {
				i++
			}
			if prev1 == tkComp && (prev2 == tkNum || prev2 == tkStr) {
				out.HasConstComp = true
				return out, true
			}
			prev2, prev1, prev1Len = prev1, tkNum, 0
			continue
		}
		if isAlphaASCII(c) || c == '_' {
			start := i
			for i < n && (isAlphaASCII(b[i]) || (b[i] >= '0' && b[i] <= '9') || b[i] == '_') {
				i++
			}
			w := b[start:i]
			if firstWord {
				firstWord = false
				if p.spec.LeadKeywords.Classify(w) == 0 {
					return out, true
				}
			}
			if p.spec.DisallowedVocab != nil && p.spec.DisallowedVocab.Exact(w) != 0 {
				out.DisallowedHit = true
				return out, true
			}
			if eqFoldASCIIBytes(w, "union") {
				out.HasUnion = true
			}
			if eqFoldASCIIBytes(w, "select") && parenDepth > 0 {
				out.SubquerySelects++
			}
			if eqFoldASCIIBytes(w, "by") && prev1 == tkWord {
				if eqFoldASCIIBytes(prev1Word[:prev1Len], "group") {
					out.HasGroupBy = true
				} else if eqFoldASCIIBytes(prev1Word[:prev1Len], "order") {
					out.HasOrderBy = true
				}
			}
			if eqFoldASCIIBytes(w, "as") {
				out.HasAs = true
			}
			if eqFoldASCIIBytes(w, "where") {
				out.HasWhere = true
			}
			if eqFoldASCIIBytes(w, "from") {
				out.HasFrom = true
			}
			if eqFoldASCIIBytes(w, "or") {
				out.HasOr = true
			}
			if eqFoldASCIIBytes(w, "values") {
				out.HasValues = true
			}
			if eqFoldASCIIBytes(w, "join") {
				out.HasJoin = true
			}
			if eqFoldASCIIBytes(w, "on") || eqFoldASCIIBytes(w, "using") {
				out.HasJoinCond = true
			}
			if eqFoldASCIIBytes(w, "from") || eqFoldASCIIBytes(w, "where") || eqFoldASCIIBytes(w, "set") ||
				eqFoldASCIIBytes(w, "into") || eqFoldASCIIBytes(w, "values") || eqFoldASCIIBytes(w, "join") {
				hasClause = true
			}
			if (eqFoldASCIIBytes(w, "true") || eqFoldASCIIBytes(w, "false")) && prev1 == tkWord && eqFoldASCIIBytes(prev1Word[:prev1Len], "or") {
				out.HasConstComp = true
				return out, true
			}
			prev2, prev1 = prev1, tkWord
			prev1Len = min(len(w), len(prev1Word))
			copy(prev1Word[:], w[:prev1Len])
			continue
		}
		if c == '.' && i+1 < n && (b[i+1] == '*' || b[i+1] == '+') {
			out.EscapedPunct++
			prev2, prev1, prev1Len = prev1, tkIdent, 0
			i += 2
			continue
		}
		if c == '.' && (prev1 == tkWord || prev1 == tkIdent) {
			out.QualDots++
		}
		if c == '*' {
			out.HasWildcard = true
		}
		prev2, prev1, prev1Len = prev1, tkOther, 0
		i++
	}
	out.ValidSingleStmt = parenDepth == 0 && !firstWord && hasClause
	return out, true
}

func stripLeadingPingXMLElement(b []byte, pingTables *ASCIIClassifier) ([]byte, bool) {
	if len(b) < 20 || b[0] != '<' || pingTables == nil {
		return b, false
	}
	gt := bytes.IndexByte(b[1:], '>')
	if gt <= 0 || gt > 160 {
		return b, false
	}
	openTag := b[1 : 1+gt]
	tEnd := 0
	for tEnd < len(openTag) && (isAlphaASCII(openTag[tEnd]) || (openTag[tEnd] >= '0' && openTag[tEnd] <= '9') || openTag[tEnd] == '_' || openTag[tEnd] == '-') {
		tEnd++
	}
	if tEnd == 0 {
		return b, false
	}
	tagName := openTag[:tEnd]
	afterOpen := b[1+gt+1:]
	for j := 0; j+2+len(tagName) < len(afterOpen); j++ {
		if afterOpen[j] == '<' && afterOpen[j+1] == '/' &&
			eqFoldASCIISlices(afterOpen[j+2:j+2+len(tagName)], tagName) &&
			afterOpen[j+2+len(tagName)] == '>' {
			inner := trimASCIISpace(afterOpen[:j])
			if isConstantPingSQL(inner, pingTables) {
				rest := trimASCIISpace(afterOpen[j+2+len(tagName)+1:])
				if len(rest) >= 6 {
					return rest, true
				}
			}
			return b, false
		}
	}
	return b, false
}

func isConstantPingSQL(b []byte, pingTables *ASCIIClassifier) bool {
	s := trimASCIISpace(b)
	if len(s) < 8 || len(s) > 256 {
		return false
	}
	if s[0] == '$' && s[1] == '{' {
		if s[len(s)-1] != '}' {
			return false
		}
		colon := bytes.IndexByte(s[2:len(s)-1], ':')
		if colon <= 0 || colon > 64 {
			return false
		}
		prop := s[2 : 2+colon]
		if !(isAlphaASCII(prop[0]) || prop[0] == '_') {
			return false
		}
		for i := 1; i < len(prop); i++ {
			c := prop[i]
			if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
				return false
			}
		}
		s = trimASCIISpace(s[2+colon+1 : len(s)-1])
		if bytes.Contains(s, []byte("${")) || bytes.IndexByte(s, '}') >= 0 {
			return false
		}
	}
	if len(s) > 0 && s[len(s)-1] == ';' {
		s = trimASCIISpace(s[:len(s)-1])
	}
	if eqFoldASCIIBytes(s, "select 1") || eqFoldASCIIBytes(s, "select 1 from dual") {
		return true
	}
	if len(s) < 16 || !hasPrefixFoldASCII(s, "select") || !(s[6] == ' ' || s[6] == '\t' || s[6] == '\n' || s[6] == '\r') {
		return false
	}
	s = trimASCIISpace(s[6:])
	if hasPrefixFoldASCII(s, "top") && len(s) > 4 && (s[3] == ' ' || s[3] == '\t') {
		s = trimASCIISpace(s[3:])
		if len(s) < 2 || s[0] != '1' || !(s[1] == ' ' || s[1] == '\t') {
			return false
		}
		s = trimASCIISpace(s[1:])
	}
	if len(s) == 0 {
		return false
	}
	if s[0] == '\'' {
		endQ := bytes.IndexByte(s[1:], '\'')
		if endQ < 0 || endQ > 32 {
			return false
		}
		for _, c := range s[1 : 1+endQ] {
			if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == ' ' || c == '_' || c == '-' || c == '.') {
				return false
			}
		}
		s = trimASCIISpace(s[1+endQ+1:])
	} else if s[0] >= '0' && s[0] <= '9' {
		k := 0
		for k < len(s) && s[k] >= '0' && s[k] <= '9' {
			k++
		}
		if k == 0 || k > 9 {
			return false
		}
		s = trimASCIISpace(s[k:])
	} else {
		return false
	}
	if len(s) < 6 || !hasPrefixFoldASCII(s, "from") || !(s[4] == ' ' || s[4] == '\t' || s[4] == '\n' || s[4] == '\r') {
		return false
	}
	tbl := trimASCIISpace(s[4:])
	return eqFoldASCIIBytes(tbl, "dual") || (pingTables != nil && pingTables.Classify(tbl) != 0)
}

func stripSimpleXMLTags(b, dst []byte) []byte {
	i, n := 0, len(b)
	inQuote := false
	for i < n && len(dst) < cap(dst) {
		ch := b[i]
		if inQuote {
			dst = append(dst, ch)
			if ch == '\\' && i+1 < n && len(dst) < cap(dst) {
				i++
				dst = append(dst, b[i])
			} else if ch == '\'' {
				if i+1 < n && b[i+1] == '\'' && len(dst) < cap(dst) {
					i++
					dst = append(dst, b[i])
				} else {
					inQuote = false
				}
			}
			i++
			continue
		}
		if ch == '\'' {
			inQuote = true
			dst = append(dst, ch)
			i++
			continue
		}
		if ch == '&' {
			if hasPrefixFoldASCII(b[i:], "&gt;") {
				dst = append(dst, '>')
				i += 4
				continue
			}
			if hasPrefixFoldASCII(b[i:], "&lt;") {
				dst = append(dst, '<')
				i += 4
				continue
			}
			if hasPrefixFoldASCII(b[i:], "&amp;") {
				dst = append(dst, '&')
				i += 5
				continue
			}
		}
		if ch == '#' {
			if hasPrefixFoldASCII(b[i:], "#if(") {
				d, j := 1, i+4
				for j < n && d > 0 {
					if b[j] == '(' {
						d++
					} else if b[j] == ')' {
						d--
					}
					j++
				}
				if d == 0 {
					dst = append(dst, ' ')
					i = j
					continue
				}
			} else if hasPrefixFoldASCII(b[i:], "#end") && (i+4 == n || !isAlphaASCII(b[i+4])) {
				dst = append(dst, ' ')
				i += 4
				continue
			}
		}
		if ch == '<' {
			if hasPrefixFoldASCII(b[i:], "<![cdata[") {
				if end := bytes.Index(b[i+9:], []byte("]]>")); end >= 0 {
					dst = append(dst, b[i+9:i+9+end]...)
					i += 9 + end + 3
					continue
				}
			}
			if i+1 < n && (b[i+1] == '/' || isAlphaASCII(b[i+1])) {
				if gt := bytes.IndexByte(b[i+1:], '>'); gt >= 0 {
					dst = append(dst, ' ')
					i += 1 + gt + 1
					continue
				}
			}
		}
		dst = append(dst, ch)
		i++
	}
	return dst
}

// DelimTemplateSpec configures generic balanced delimiter-expression validation
// (`{{`/`}}`, `{%`/`%}`, `{#`/`#}`, `<%`/`%>`, indented lines).
type DelimTemplateSpec struct {
	MaxBytes          int
	DisallowedMask    *LiteralMask     // caller-declared disallowed literals
	SafeBlockKeywords *ASCIIClassifier // caller-declared indented block lead keywords
	HelperLeadWords   *ASCIIClassifier // caller-declared helper call names inside {{...}}
}

type DelimTemplatePlan struct {
	spec DelimTemplateSpec
}

func CompileDelimTemplatePlan(s DelimTemplateSpec) (*DelimTemplatePlan, error) {
	if s.MaxBytes <= 0 {
		s.MaxBytes = 16384
	}
	return &DelimTemplatePlan{spec: s}, nil
}

// DelimTemplateFacts reports purely structural balanced delimiter-document facts.
type DelimTemplateFacts struct {
	BalancedCurly    bool
	BalancedPercent  bool
	BalancedIndented bool
	HasMathLines     bool
	HasDisallowed    bool
	DelimCount       uint16
}

// EvalOn checks balanced delimiter syntax in a single pass with zero
// hardcoded domain or security literals (cold <1% gated evaluator).
func (p *DelimTemplatePlan) EvalOn(o RegionOutput, v ViewSpec) (DelimTemplateFacts, bool) {
	if p == nil {
		return DelimTemplateFacts{}, false
	}
	raw, mask, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 4 || len(raw) > p.spec.MaxBytes {
		return DelimTemplateFacts{}, false
	}
	var out DelimTemplateFacts
	const allowedCtrl = (uint64(1) << '\t') | (uint64(1) << '\n') | (uint64(1) << '\r')
	if (mask[0]&0xffffffff)&^allowedCtrl != 0 || mask[1]>>63 != 0 {
		out.HasDisallowed = true
		return out, true
	}
	if p.spec.DisallowedMask != nil {
		if lo, hi := p.spec.DisallowedMask.Matches(raw); (lo | hi) != 0 {
			out.HasDisallowed = true
			return out, true
		}
	}
	hasBrace := mask[1]&(1<<('{'-64)) != 0
	hasLT := mask[0]&(1<<'<') != 0 && mask[0]&(1<<'%') != 0
	if hasBrace || hasLT {
		var curlyCnt, pctCnt, helperCnt, plainExprCnt uint16
		curlyOK, pctOK := true, true
		i, n := 0, len(raw)
		for i < n {
			c := raw[i]
			if hasBrace && c == '{' && i+1 < n && (raw[i+1] == '{' || raw[i+1] == '%' || raw[i+1] == '#') {
				kind := raw[i+1]
				c1 := byte('}')
				if kind == '%' {
					c1 = '%'
				} else if kind == '#' {
					c1 = '#'
				}
				j, found := i+2, -1
				var q byte
				for j+1 < n {
					if q != 0 {
						if raw[j] == '\\' {
							j += 2
							continue
						}
						if raw[j] == q {
							q = 0
						}
					} else if raw[j] == '\'' || raw[j] == '"' {
						q = raw[j]
					} else if raw[j] == c1 && raw[j+1] == '}' {
						found = j
						break
					}
					j++
				}
				if found < 0 {
					curlyOK = false
					break
				}
				inner := trimASCIISpace(raw[i+2 : found])
				if kind == '{' {
					isHelper, validExpr := validateCurlyExprInner(inner, p.spec.HelperLeadWords)
					if !validExpr {
						curlyOK = false
						break
					}
					if isHelper {
						helperCnt++
					} else {
						plainExprCnt++
					}
				} else if kind == '%' && hasConstantBlockCond(inner) {
					curlyOK = false
					break
				}
				curlyCnt++
				i = found + 2
				continue
			}
			if hasLT && c == '<' && i+1 < n && raw[i+1] == '%' {
				end := bytes.Index(raw[i+2:], []byte("%>"))
				if end < 0 {
					pctOK = false
					break
				}
				pctCnt++
				i += 2 + end + 2
				continue
			}
			// Reject stray backslash outside delimiters when helper calls are present
			if c == '\\' {
				curlyOK = false
			}
			i++
		}
		if helperCnt > 0 && plainExprCnt > 0 {
			curlyOK = false
		}
		out.BalancedCurly = curlyOK && curlyCnt > 0
		out.BalancedPercent = pctOK && pctCnt > 0
		out.DelimCount = curlyCnt + pctCnt
	}
	if !out.BalancedCurly && !out.BalancedPercent && p.spec.SafeBlockKeywords != nil &&
		mask[0]&(1<<';'|1<<'<'|1<<'>') == 0 && mask[1]&(1<<('`'-64)) == 0 && mask[0]&(1<<'\n') != 0 {
		tb := trimASCIISpace(raw)
		if sp := bytes.IndexAny(tb, " \t"); sp > 0 && sp <= 24 && p.spec.SafeBlockKeywords.Classify(tb[:sp]) != 0 {
			hasIndent := false
			for k := 0; k+2 < len(raw); k++ {
				if raw[k] == '\n' && (raw[k+1] == '\t' || (raw[k+1] == ' ' && raw[k+2] == ' ')) {
					hasIndent = true
					break
				}
			}
			out.BalancedIndented = hasIndent
		}
	}
	if mask[0]&(1<<'\n') != 0 && mask[0]&(1<<'=') != 0 && mask[0]&(1<<';'|1<<'\''|1<<'"') == 0 {
		lines, mathLines := 0, 0
		rem := raw
		for len(rem) > 0 {
			nl := bytes.IndexByte(rem, '\n')
			var line []byte
			if nl < 0 {
				line, rem = rem, nil
			} else {
				line, rem = rem[:nl], rem[nl+1:]
			}
			line = trimASCIISpace(line)
			if len(line) == 0 {
				continue
			}
			lines++
			if bytes.IndexByte(line, '=') > 0 && bytes.IndexAny(line, "+-*/.") >= 0 {
				mathLines++
			}
		}
		out.HasMathLines = lines >= 2 && mathLines*2 >= lines
	}
	return out, true
}

func validateCurlyExprInner(inner []byte, helpers *ASCIIClassifier) (isHelper, ok bool) {
	if len(inner) == 0 {
		return false, false
	}
	for _, c := range inner {
		if c >= 0x80 || c == '(' || c == ')' || c == '[' || c == ']' || c == ';' || c == '`' || c == '\\' || c == '{' || c == '}' {
			return false, false
		}
	}
	// Strip optional whitespace-control `-` at start/end
	if inner[0] == '-' {
		inner = trimASCIISpace(inner[1:])
	}
	if len(inner) > 0 && inner[len(inner)-1] == '-' {
		inner = trimASCIISpace(inner[:len(inner)-1])
	}
	if len(inner) == 0 {
		return false, false
	}
	// Check helper call form: `<helperWord> "str" [123 | "str"]*`
	sp := bytes.IndexAny(inner, " \t")
	if sp > 0 && helpers != nil && helpers.Classify(inner[:sp]) != 0 {
		rest := trimASCIISpace(inner[sp+1:])
		if len(rest) == 0 {
			return false, false
		}
		i := 0
		for i < len(rest) {
			for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
				i++
			}
			if i >= len(rest) {
				break
			}
			if rest[i] == '"' || rest[i] == '\'' {
				q := rest[i]
				i++
				for i < len(rest) && rest[i] != q {
					i++
				}
				if i >= len(rest) {
					return false, false
				}
				i++
				continue
			}
			if rest[i] >= '0' && rest[i] <= '9' {
				for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
					i++
				}
				continue
			}
			return false, false
		}
		return true, true
	}
	// Plain dot-path / filter expression (`user.name`, `item.price | currency`)
	for _, c := range inner {
		if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ' ' || c == '\t' || c == '|' || c == ':') {
			return false, false
		}
	}
	return false, true
}

// hasConstantBlockCond reports whether a `{% ... %}` control tag has a trivial
// constant boolean condition (e.g. `if true`, `if 1`, `if 'a' == 'a'`, `if 1 == 1`).
func hasConstantBlockCond(inner []byte) bool {
	s := trimASCIISpace(inner)
	if len(s) > 0 && s[0] == '-' {
		s = trimASCIISpace(s[1:])
	}
	if len(s) > 0 && s[len(s)-1] == '-' {
		s = trimASCIISpace(s[:len(s)-1])
	}
	if len(s) < 4 || !hasPrefixFoldASCII(s, "if") || (s[2] != ' ' && s[2] != '\t' && s[2] != '(') {
		return false
	}
	cond := trimASCIISpace(s[2:])
	for len(cond) >= 2 && cond[0] == '(' && cond[len(cond)-1] == ')' {
		cond = trimASCIISpace(cond[1 : len(cond)-1])
	}
	if eqFoldASCIIBytes(cond, "true") || eqFoldASCIIBytes(cond, "false") || eqFoldASCIIBytes(cond, "1") || eqFoldASCIIBytes(cond, "0") {
		return true
	}
	isLit := func(tok []byte) bool {
		tok = trimASCIISpace(tok)
		if len(tok) == 0 {
			return false
		}
		if (tok[0] == '\'' || tok[0] == '"') && len(tok) >= 2 && tok[len(tok)-1] == tok[0] {
			return true
		}
		for _, c := range tok {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	}
	for i := 0; i+1 < len(cond); i++ {
		if (cond[i] == '=' || cond[i] == '!' || cond[i] == '<' || cond[i] == '>') && cond[i+1] == '=' {
			if isLit(cond[:i]) && isLit(cond[i+2:]) {
				return true
			}
		}
	}
	return false
}

// LineDocFacts reports generic multi-line text document structure in one pass.
type LineDocFacts struct {
	PlainCSV        bool
	PlainHeaderBody bool
	HeaderLineCount uint16
	PlainKVRecord   bool
	PlainHTTPKind   uint8 // 1=plain http request/response, 2=redirect, 3=html response
	PlainCodeJSExpr bool
	PlainJSONConfig bool
	BalancedJSONObj bool
	BalancedParen   bool
	HasForbidden    bool
}

// EvalLineDocOn classifies generic line-oriented document shapes in a single pass (cold <1% gated evaluator).
func EvalLineDocOn(o RegionOutput, v ViewSpec, forbidden *LiteralMask) (LineDocFacts, bool) {
	raw, mask, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 4 || len(raw) > 32768 {
		return LineDocFacts{}, false
	}
	var out LineDocFacts
	if forbidden != nil {
		if lo, hi := forbidden.Matches(raw); (lo | hi) != 0 {
			out.HasForbidden = true
		}
	}
	tb := trimASCIISpace(raw)
	if len(tb) < 4 {
		return out, true
	}
	if tb[0] == '{' && tb[len(tb)-1] == '}' {
		out.BalancedJSONObj = isBalancedBraces(tb)
	}
	if tb[0] == '(' && (tb[len(tb)-1] == ')' || tb[len(tb)-1] == '}') {
		out.BalancedParen = isBalancedDelimExpr(tb)
		if !out.HasForbidden && mask[0]&(1<<'<') == 0 && mask[1]&(1<<('`'-64)) == 0 {
			out.PlainCodeJSExpr = out.BalancedParen
		}
	}
	if !out.HasForbidden {
		if hasPrefixFoldASCII(tb, "http/1.") || hasPrefixFoldASCII(tb, "http/2") {
			out.PlainHTTPKind = 1
			if len(tb) > 12 && tb[9] == '3' {
				out.PlainHTTPKind = 2
			}
		} else if (hasPrefixFoldASCII(tb, "get /") || hasPrefixFoldASCII(tb, "post /") || hasPrefixFoldASCII(tb, "put /") || hasPrefixFoldASCII(tb, "head /")) &&
			hasHTTPVersionToken(tb) {
			out.PlainHTTPKind = 1
		}
	}
	if mask[0]&(1<<'\n') == 0 {
		return out, true
	}
	// Single-pass line walk computing CSV, KV, Header-Body, and HTTP framing consistency.
	const unsafeLinePunct0 = (1 << '<') | (1 << '>') | (1 << '\'') | (1 << ';') | (1 << '$')
	const unsafeLinePunct1 = (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('|' - 64))
	const unsafeKVPunct0 = unsafeLinePunct0 | (1 << '"') | (1 << '(') | (1 << ')') | (1 << '?') | (1 << '&') | (1 << '%')
	lineClean := mask[0]&unsafeLinePunct0 == 0 && mask[1]&unsafeLinePunct1 == 0
	kvClean := mask[0]&unsafeKVPunct0 == 0 && mask[1]&unsafeLinePunct1 == 0
	csvCols, csvLines, csvOK := -1, 0, lineClean && mask[0]&(1<<',') != 0 && mask[0]&(1<<'"') == 0
	kvLines, nonCommentLines, kvOK := 0, 0, kvClean
	inHdr, hdrLines, hasBodyAfterBlank, hdrOK, httpHdrOK, httpHTMLCT, httpSecondReq := true, 0, false, kvClean, true, false, false
	lineIdx, clCount, teCount, hostCount := 0, 0, 0, 0
	rem := tb
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		var line []byte
		if nl < 0 {
			line, rem = rem, nil
		} else {
			line, rem = rem[:nl], rem[nl+1:]
		}
		tline := trimASCIISpace(line)
		if len(tline) == 0 {
			if inHdr && hdrLines > 0 {
				inHdr = false
			}
			lineIdx++
			continue
		}
		if !inHdr {
			hasBodyAfterBlank = true
			if out.PlainHTTPKind != 0 && (hasPrefixFoldASCII(tline, "get /") || hasPrefixFoldASCII(tline, "post /") ||
				hasPrefixFoldASCII(tline, "put /") || hasPrefixFoldASCII(tline, "delete /") ||
				hasPrefixFoldASCII(tline, "head /") || hasPrefixFoldASCII(tline, "http/1.")) {
				httpSecondReq = true
			}
		} else {
			colonPos := bytes.IndexByte(tline, ':')
			eqPos := bytes.IndexByte(tline, '=')
			if !kvClean || !((colonPos > 0 && isRFC7230Token(tline[:colonPos])) || (eqPos > 0 && isRFC7230Token(tline[:eqPos]))) {
				hdrOK = false
			}
			if out.PlainHTTPKind != 0 && lineIdx > 0 {
				if colonPos <= 0 || !isRFC7230Token(tline[:colonPos]) {
					httpHdrOK = false
				} else {
					hKey := trimASCIISpace(tline[:colonPos])
					hVal := trimASCIISpace(tline[colonPos+1:])
					switch {
					case eqFoldASCIIBytes(hKey, "content-length"):
						clCount++
					case eqFoldASCIIBytes(hKey, "transfer-encoding"):
						teCount++
					case eqFoldASCIIBytes(hKey, "host"):
						hostCount++
					case eqFoldASCIIBytes(hKey, "content-type"):
						if hasPrefixFoldASCII(hVal, "text/html") {
							httpHTMLCT = true
						}
					}
				}
			}
			hdrLines++
		}
		lineIdx++
		if csvOK {
			cols := 1
			for _, c := range tline {
				if c == ',' {
					cols++
				}
			}
			if cols < 2 || (csvCols >= 0 && cols != csvCols) {
				csvOK = false
			} else {
				csvCols = cols
				csvLines++
			}
		}
		if kvOK && tline[0] != '#' && tline[0] != ';' && tline[0] != '[' {
			nonCommentLines++
			sepPos := bytes.IndexAny(tline, "=:")
			if sepPos > 0 && sepPos <= 48 && isPlainKVKey(trimASCIISpace(tline[:sepPos])) {
				kvLines++
			} else {
				kvOK = false
			}
		}
	}
	if out.PlainHTTPKind != 0 {
		if !httpHdrOK || httpSecondReq || hdrLines < 2 || clCount > 1 || teCount > 1 || hostCount > 1 || (clCount > 0 && teCount > 0) ||
			(!httpHTMLCT && !lineClean) {
			out.PlainHTTPKind = 0
		} else if httpHTMLCT && out.PlainHTTPKind == 1 && hasPrefixFoldASCII(tb, "http/1.") && len(tb) > 12 && tb[9] == '2' {
			out.PlainHTTPKind = 3
		}
	}
	out.PlainCSV = csvOK && csvLines >= 2
	out.PlainKVRecord = kvOK && nonCommentLines >= 2 && kvLines == nonCommentLines
	out.HeaderLineCount = uint16(hdrLines)
	out.PlainHeaderBody = hdrOK && !inHdr && hdrLines >= 1 && hdrLines <= 6 && hasBodyAfterBlank
	return out, true
}

func isPlainKVKey(b []byte) bool {
	if len(b) == 0 || !(isAlphaASCII(b[0]) || b[0] == '_') {
		return false
	}
	for i := 1; i < len(b); i++ {
		c := b[i]
		if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func hasHTTPVersionToken(b []byte) bool {
	for i := 0; i+7 <= len(b); i++ {
		if b[i] == ' ' && hasPrefixFoldASCII(b[i+1:], "http/") && (b[i+6] == '1' || b[i+6] == '2') {
			return true
		}
	}
	return false
}

func isBalancedDelimExpr(b []byte) bool {
	var stk [32]byte
	depth, opens := 0, 0
	inStr := byte(0)
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr != 0 {
			if c == '\\' && i+1 < len(b) {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inStr = c
			continue
		}
		if c == '`' {
			return false
		}
		switch c {
		case '(', '{', '[':
			if depth >= len(stk) {
				return false
			}
			stk[depth] = c
			depth++
			opens++
		case ')':
			if depth == 0 || stk[depth-1] != '(' {
				return false
			}
			depth--
		case '}':
			if depth == 0 || stk[depth-1] != '{' {
				return false
			}
			depth--
		case ']':
			if depth == 0 || stk[depth-1] != '[' {
				return false
			}
			depth--
		}
	}
	return opens > 0 && depth == 0 && inStr == 0
}

func isBalancedBraces(b []byte) bool {
	depth, inStr := 0, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			if c == '\\' && i+1 < len(b) {
				i++
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth < 0 || (depth == 0 && i+1 < len(b)) {
				return false
			}
		}
	}
	return depth == 0 && !inStr
}

func eqFoldASCIISlices(a, b []byte) bool {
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

func hasSuffixFoldASCII(b []byte, suffix string) bool {
	if len(b) < len(suffix) {
		return false
	}
	return eqFoldASCIIBytes(b[len(b)-len(suffix):], suffix)
}

func containsFoldASCIIBytes(b []byte, needle string) bool {
	return indexFoldASCIIBytes(b, needle) >= 0
}
