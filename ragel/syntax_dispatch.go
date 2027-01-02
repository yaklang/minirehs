package ragel

// All enabled grammars share one lexer's committed events. Markup
// owns its text and chooses specific sublanguages for raw text elements
// and attribute values. Child states never recurse into markup.
func (s *SyntaxState) consume(t syntaxToken) {
	if s.opts.Languages&SyntaxPromQL != 0 && !s.metrics.stopped {
		s.metrics.step(s, t)
	}
	if s.opts.Languages&SyntaxSQL != 0 {
		s.sql.step(s, t)
	}
	if s.opts.Languages&SyntaxJSON != 0 && !s.json.embedded && (s.json.begun || !s.json.seen) {
		s.json.candidate(s, t)
	}
	if s.opts.JavaScriptRelations && s.scriptBranch.needsToken(&s.js, t) {
		s.scriptBranch.consume(s, t)
	}
	if s.opts.Languages&(SyntaxHTML|SyntaxXML) != 0 && s.markup.step(s, t) {
		return
	}
	s.stepStandalone(t)
}

func (s *SyntaxState) stepStandalone(t syntaxToken) {
	if s.opts.Languages&SyntaxJavaScript != 0 {
		s.js.candidate(s, nil, t)
	}
	if s.opts.Languages&SyntaxCSS != 0 {
		s.css.step(s, t)
	}
}

func (s *SyntaxState) startEmbedded(lang SyntaxLanguage, attr bool) {
	if s.opts.Sequence {
		s.sequence.breakLanguage(lang)
	}
	switch lang {
	case SyntaxJSON:
		s.json = jsonParser{begun: true, embedded: true, startErrors: s.out.JSON.Recoveries, startPairs: s.out.JSON.Pairs}
	case SyntaxJavaScript:
		s.out.JavaScript.Embedded++
		if s.opts.JavaScriptRelations {
			s.scriptRelations.region(attr)
		}
		s.js = scriptParser{active: true, embedded: true}
	case SyntaxCSS:
		v := &s.out.CSS
		if s.opts.ResourceRelations {
			s.resources.css = resourceCall{}
		}
		v.Embedded++
		if attr {
			v.Attributes++
		}
		s.css = styleParser{active: true, attr: attr, embedded: true, startDecls: v.Declarations, startCalls: v.Functions}
	}
}
func (s *SyntaxState) stepEmbedded(lang SyntaxLanguage, t syntaxToken) {
	switch lang {
	case SyntaxJSON:
		s.json.step(s, t)
	case SyntaxJavaScript:
		c := s.scriptContext()
		s.js.step(&c, t)
	case SyntaxCSS:
		s.css.step(s, t)
	}
}
func (s *SyntaxState) endEmbedded(lang SyntaxLanguage, end uint32, complete bool) {
	switch lang {
	case SyntaxJSON:
		s.json.finish(s, complete)
		s.json = jsonParser{seen: true}
	case SyntaxJavaScript:
		c := s.scriptContext()
		s.js.finish(&c, end, complete)
		if s.opts.JavaScriptRelations {
			s.scriptRelations.region(false)
		}
		s.js = scriptParser{}
	case SyntaxCSS:
		s.css.finish(s, end, complete)
		if s.opts.ResourceRelations {
			s.resources.css = resourceCall{}
		}
		s.css = styleParser{}
	}
	if s.opts.Sequence {
		s.sequence.breakLanguage(lang)
	}
}
func (s *SyntaxState) end() {
	if s.opts.InnerLanguages != 0 {
		s.inner.finish(s)
	}
	if s.opts.Languages&SyntaxSQL != 0 {
		s.sql.finish(s)
	}
	if s.opts.Languages&(SyntaxHTML|SyntaxXML) != 0 {
		s.markup.finish(s)
	}
	v := &s.out
	if s.opts.Languages&SyntaxJSON != 0 {
		s.json.finish(s, !s.cut())
		if v.Languages&SyntaxJSON != 0 || s.opts.Languages == SyntaxJSON {
			v.Status |= v.JSON.Status
		} else {
			v.Status |= v.JSON.Status & SyntaxDepthLimit
		}
		v.Depth = max(v.Depth, v.JSON.Depth)
	}
	if s.opts.Languages&SyntaxJavaScript != 0 {
		c := s.scriptContext()
		s.js.finish(&c, v.Processed, !s.cut())
		if b := s.scriptBranch; s.opts.JavaScriptRelations && b != nil && b.active {
			b.finish(s.opts.MaxDepth, v.Processed, !s.cut())
		}
		v.Status |= v.JavaScript.Status
		v.Depth = max(v.Depth, v.JavaScript.Depth)
	}
	if s.opts.Languages&SyntaxCSS != 0 {
		s.css.finish(s, v.Processed, !s.cut())
		v.Status |= v.CSS.Status
		v.Depth = max(v.Depth, v.CSS.Depth)
	}
	if s.opts.Languages&SyntaxPromQL != 0 {
		s.metrics.finish(s)
	}
	v.disambiguate(s.opts.Languages, s.upperHead, s.terminated)
	if s.opts.HTMLAttributes && s.htmlAttributes != nil {
		s.htmlAttributes.finish(s)
	}
	if s.opts.ResourceRelations && s.resources != nil {
		s.resources.finish(s)
	}
}

// Cross-language evidence is local to a field. An explicit embedded
// language is never vetoed by the surrounding grammar. A conflicting
// but weaker interpretation stays observable through Alternatives.
func (v *SyntaxSummary) disambiguate(mask SyntaxLanguage, upperHead, terminated bool) {
	q, j, c := &v.SQL, &v.JavaScript, &v.CSS
	if v.PromQL.Status == SyntaxComplete {
		v.Alternatives |= v.Languages & (SyntaxSQL | SyntaxJavaScript | SyntaxCSS)
	}
	sql := q.Projections != 0 || q.LinkedClauses != 0 || q.Casts != 0 || q.PrefixClauses != 0
	js := j.Arrows != 0 || j.Keywords != 0 && (j.Blocks != 0 || j.Assignments != 0) || j.Methods != 0
	// An association inside a projection can look like an arrow. A
	// qualified SQL function can likewise resemble a method. Give a
	// leading statement precedence only over a local ambiguous call.
	one := q.Terminators == 0 || q.Terminators == 1 && terminated
	anchored := one && q.PrefixClauses != 0 && (q.Projections != 0 || q.Bindings.Mutations != 0 && q.Statements != 0) &&
		j.Keywords == 0 && j.Substitutions == 0 && j.PropertyWrites == 0
	if v.Languages&SyntaxJavaScript != 0 && j.Embedded == 0 && sql && v.Languages&SyntaxSQL != 0 &&
		(!js || anchored || q.LinkedClauses != 0 && j.Keywords == 0 && j.Arrows == 0) {
		v.Alternatives |= SyntaxJavaScript
	}
	// Both grammars accept a single unqualified function with a string
	// argument and a terminator. SQL naming conventions alone are not
	// a language proof. Preserve both interpretations and the call site.
	if upperHead && terminated && mask&SyntaxSQL != 0 && v.Languages&SyntaxJavaScript != 0 &&
		j.Embedded == 0 && !js && j.Keywords == 0 && j.PropertyWrites == 0 && j.Substitutions == 0 &&
		j.Statements == 1 && j.Strings != 0 && j.Calls != 0 && j.LastCall.From == v.Request.HeadEnd &&
		q.Calls == j.Calls && q.Terminators == 1 && q.Clauses == 0 && q.Recoveries == 0 && !v.Status.Incomplete() {
		v.Alternatives |= SyntaxJavaScript
		if v.Languages&SyntaxSQL == 0 {
			v.Alternatives |= SyntaxSQL
		}
	}
	if v.Languages&SyntaxSQL != 0 && !sql && (js || j.EmbeddedRelations != 0) {
		v.Alternatives |= SyntaxSQL
	}
	if v.Languages&SyntaxCSS != 0 && c.Embedded == 0 && c.AtRules == 0 {
		// A named object property or a type annotation can look like
		// an isolated declaration. Require stronger selector evidence.
		rule := c.Rules != 0 && c.Recoveries == 0 && c.Declarations != 0 && j.Calls <= c.Functions
		untyped := mask != SyntaxCSS && c.TypedDeclarations == 0 && c.Declarations == 1 && c.ClassSelectors == 0 &&
			(c.Rules == 0 || j.Pairs != 0 || j.Keywords != 0)
		if untyped || js || j.Assignments > 0 || !rule && (j.Calls > c.Functions || j.Pairs != 0 && (c.ClassSelectors == 0 || c.Recoveries != 0)) {
			v.Alternatives |= SyntaxCSS
		}
	}
	v.Languages &^= v.Alternatives
	if v.Alternatives != 0 {
		v.Status |= SyntaxAmbiguous
	}
}
