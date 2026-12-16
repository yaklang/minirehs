package ragel

// Both interpretations use the same parser. Only the primary
// interpretation can emit events, influence markup or change the
// document's language summary.
type scriptContext struct {
	host            *SyntaxState
	out             *JavaScriptSyntax
	scriptStack     *[MaxSyntaxDepth]scriptFrame
	scriptRelations *scriptRelationState
	maxDepth        int
}

func (s *SyntaxState) scriptContext() scriptContext {
	c := scriptContext{host: s, out: &s.out.JavaScript, scriptStack: &s.scriptStack, maxDepth: s.opts.MaxDepth}
	if s.opts.JavaScriptRelations {
		c.scriptRelations = s.scriptRelations
	}
	return c
}

type scriptBranch struct {
	active    bool
	from      uint32
	parser    scriptParser
	summary   JavaScriptSyntax
	stack     [MaxSyntaxDepth]scriptFrame
	relations scriptRelationState
	pattern   scriptPattern
}

func (b *scriptBranch) context(maxDepth int) scriptContext {
	return scriptContext{out: &b.summary, scriptStack: &b.stack, scriptRelations: &b.relations, maxDepth: maxDepth}
}

// A dormant branch only needs a pending slash, an opening angle
// bracket or a possible iteration separator. The primary parser still
// sees every token. Once forked, the branch does too.
func (b *scriptBranch) needsToken(p *scriptParser, t syntaxToken) bool {
	return b.active || p.op.key == '/' || p.wait.key == '/' || t.key == '<' ||
		t.key == wordKey("in") || t.key == wordKey("of")
}

// Fork before markup consumes a possible tag in a comment, string or
// comparison, or before a contextual loop separator. Delay a fork for
// a slash until it is distinguishable from a comment opener. There is
// at most one fork per track and no replay of the shared prefix.
func (b *scriptBranch) consume(s *SyntaxState, t syntaxToken) {
	if !b.active {
		if s.js.embedded || s.markup.mode != markText || s.markup.depth != 0 || s.out.Markup.Tags.Count != 0 {
			return
		}
		at, slash := s.js.patternStart(t)
		if !slash {
			tag := t.key == '<' && s.js.active && s.opts.Languages&(SyntaxHTML|SyntaxXML) != 0
			if !tag && !s.scriptRelations.separator(&s.js, t) {
				return
			}
			at = t.from
		}
		b.active, b.from = true, at
		b.pattern = scriptPattern{}
		b.parser, b.summary = s.js, s.out.JavaScript
		b.relations = *s.scriptRelations
		copy(b.stack[:s.js.depth], s.scriptStack[:s.js.depth])
	}
	c := b.context(s.opts.MaxDepth)
	b.step(&c, t)
}

// The contextual word of may itself be a name, including in a loop
// initializer. Require a preceding operand in the same loop header.
func (r *scriptRelationState) separator(p *scriptParser, t syntaxToken) bool {
	return r.frames[p.depth].iteration && (t.key == wordKey("of") || t.key == wordKey("in")) &&
		p.kind == jsParen && p.quote == 0 && p.comment == 0 && !p.member && p.op.key == 0 && p.hasExpr && !p.expect
}

// StandaloneJavaScript is an alternative interpretation of a potential
// markup opening, loop separator or regular expression in a script.
// From is the ambiguous delimiter's byte offset. Relations includes the
// shared prefix and is nil when no ambiguity was observed. The view
// borrows its track until reset. Status describes local JavaScript;
// also check the track's token and byte limits.
type StandaloneJavaScript struct {
	From      uint32
	Status    SyntaxStatus
	Relations *JavaScriptRelationSet
}

// StandaloneJavaScript is available only with JavaScriptRelations.
// It does not assert the input's language.
func (s *SyntaxState) StandaloneJavaScript() StandaloneJavaScript {
	if s == nil || !s.done || !s.opts.JavaScriptRelations || s.scriptBranch == nil || !s.scriptBranch.active {
		return StandaloneJavaScript{}
	}
	b := s.scriptBranch
	return StandaloneJavaScript{b.from, b.summary.Status, &b.relations.out}
}

func (sc *Scratch) StandaloneJavaScript(track TrackKind) StandaloneJavaScript {
	if sc.TrackSyntax(track) == nil {
		return StandaloneJavaScript{}
	}
	return sc.trackPtr(track).grammar.StandaloneJavaScript()
}

// FieldStandaloneJavaScript uses the declared field coordinates.
func (s *SyntaxState) FieldStandaloneJavaScript() StandaloneJavaScript {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return StandaloneJavaScript{}
	}
	if f.Summary == &s.out {
		return s.StandaloneJavaScript()
	}
	return s.fieldTarget().StandaloneJavaScript()
}

func (sc *Scratch) FieldStandaloneJavaScript() StandaloneJavaScript {
	if sc.FieldSyntax() == nil {
		return StandaloneJavaScript{}
	}
	return sc.rawTrack.grammar.FieldStandaloneJavaScript()
}
