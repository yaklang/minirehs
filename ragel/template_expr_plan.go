package ragel

import "bytes"

// TemplateExprKind classifies a delimited template expression on a track.
type TemplateExprKind uint8

const (
	TemplateExprNone TemplateExprKind = iota
	TemplateExprArithmetic
	TemplateExprRuntime
)

// TemplatePropPair declares a two-segment property path (Obj.Prop) with optional
// excluded third-segment member names.
type TemplatePropPair struct {
	Obj           string
	Prop          string
	ExactLen3     bool
	ExcludeMember []string
}

// TemplateReflectPkg declares a two-level package prefix and optional allowed class names
// (empty Classes means any class identifier under Pkg1.Pkg2 is accepted).
type TemplateReflectPkg struct {
	Pkg1    string
	Pkg2    string
	Classes []string
}

// TemplateLauncherSpec declares module/receiver launcher methods (e.g. mod.method(cmd)).
type TemplateLauncherSpec struct {
	BareFuncs        []string
	ModuleName       string
	ModuleLoader     string
	ModuleMethods    []string
	DirectPairs      [][2]string
	ExecMethods      []string
	ExecModule       string
	ExecLoader       string
	RuntimeClass     string
	RuntimeGetter    string
	RuntimeExec      string
	ForNameFunc      string
	RuntimeFullName  string
	TypeWrapperFunc  string
	RuntimePkg1      string
	RuntimePkg2      string
	StringExecMethod string
}

// TemplateProcessSpec declares caller-supplied process-launch call shapes inside templates.
type TemplateProcessSpec struct {
	SpawnReceivers []string
	SpawnFuncs     []string
	SubprocObj     string
	SubprocFuncs   []string
	ShellArgKey    string
	ShellArgVal    string
	DirectPairs    [][2]string
	ShellProgCls   *ASCIIClassifier
	ShellProgMask  uint64
	WinProgCls     *ASCIIClassifier
	WinProgMask    uint64
	ShellFlag      string
	WinFlag        string
}

// TemplateExprSpec configures caller-owned syntax tables for bounded delimited
// template expression analysis without embedding domain literals in Minirehs.
type TemplateExprSpec struct {
	MaxBytes              int
	FoldPlan              *FoldPlan
	ScriptPlan            *ScriptPlan
	UnitClassifier        *ASCIIClassifier
	UnitNativeNameBit     uint64
	UnitOpBit             uint64
	UnitFileBit           uint64
	EchoWord              string
	ShellPipeCmds         []string
	ShellReaderCmds       []string
	ShellTransferCmds     []string
	AngleAssignKw         string
	PrintWrapFunc         string
	DoubleBraceRoots      []string
	ExprOnlyRoots         []string
	StmtSoloWords         []string
	StmtConvertedSolo     []string
	StmtImportKw          string
	StmtFromKw            string
	StmtTagKw             string
	StmtTagArgs           []string
	StmtLoadKw            string
	StmtStringVerbs       []string
	StmtIncludeKw         string
	StmtIncludePrefixes   []string
	DBPrefixes            []string
	DBExact               []string
	DBLookupTriggerPref   []string
	DBLookupWord          string
	DBLookupTargets       []string
	DBCallPrefix          string
	DBPrintfPrefix        string
	HashTokens            []string
	BuiltinExact          []string
	BuiltinPrefixes       []string
	SpaceShellPrefix      string
	PropPairs             []TemplatePropPair
	RootOrMemberWords     []string
	DotProp2Words         []string
	ParamRootWord         string
	AnyIdentMembers       []string
	ConfigRoots           []string
	ConfigNoArgMethods    []string
	ConfigGetMethod       string
	SensitiveKeyWords     []string
	SensitiveKeyPairLeft  string
	SensitiveKeyPairRight string
	DynCtorWord           string
	ReturnKw              string
	ProcessWord           string
	EnvWord               string
	ProcessSpec           TemplateProcessSpec
	LauncherSpec          TemplateLauncherSpec
	NewKw                 string
	ReflectPkgs           []TemplateReflectPkg
	ToStringMethod        string
	DotCallMethods        []string
	ClassInspectObj       string
	ClassInspectMethod    string
	BeansGetObj           string
	BeansGetMethod        string
}

// TemplateExprPlan evaluates bounded delimited template expressions directly inside Minirehs.
type TemplateExprPlan struct {
	maxBytes int
	spec     TemplateExprSpec
}

// CompileTemplateExprPlan compiles a declarative TemplateExprSpec.
func CompileTemplateExprPlan(spec TemplateExprSpec) *TemplateExprPlan {
	p := &TemplateExprPlan{
		maxBytes: spec.MaxBytes,
		spec:     spec,
	}
	if p.maxBytes <= 0 || p.maxBytes > 512 {
		p.maxBytes = 256
	}
	return p
}

// EvalTrack evaluates ctx's active track as a bounded template expression without exposing bytes.
func (p *TemplateExprPlan) EvalTrack(ctx *ActionCtx) (TemplateExprKind, bool) {
	if p == nil || ctx == nil {
		return TemplateExprNone, false
	}
	return p.EvalBytes(ctx.trackBuf)
}

// EvalBytes evaluates b as a bounded template expression (raw, then optional FoldPlan).
func (p *TemplateExprPlan) EvalBytes(b []byte) (TemplateExprKind, bool) {
	if p == nil || len(b) > p.maxBytes {
		return TemplateExprNone, false
	}
	b = sqlTrimScalar(b)
	if len(b) < 5 {
		return TemplateExprNone, false
	}
	if b[0] < 0x80 {
		switch b[0] {
		case '{', '$', '#', '%', '*', '@', '<', '_', 'D':
		default:
			return TemplateExprNone, false
		}
	}
	if role := p.evalOperation(b, false); role != TemplateExprNone {
		return role, false
	}
	if p.spec.FoldPlan == nil || !teHasFoldableByte(b) {
		return TemplateExprNone, false
	}
	var tmp [512]byte
	r := p.spec.FoldPlan.Apply(tmp[:p.maxBytes], b, nil)
	if r.Status != 0 || !r.Changed || r.Bytes == 0 {
		return TemplateExprNone, false
	}
	return p.evalOperation(sqlTrimScalar(tmp[:r.Bytes]), true), true
}

// EvalOperationBytes evaluates b without folding (for raw/already-folded callers).
func (p *TemplateExprPlan) EvalOperationBytes(b []byte) TemplateExprKind {
	if p == nil || len(b) > p.maxBytes {
		return TemplateExprNone
	}
	return p.evalOperation(b, false)
}

// EvalProductBytes reports whether b is a bounded arithmetic product expression (a * b).
func (p *TemplateExprPlan) EvalProductBytes(b []byte, minDigits int) bool {
	if p == nil {
		return false
	}
	return p.isProduct(b, minDigits)
}

type tmplFrame uint8

const (
	tfExpr tmplFrame = iota
	tfDoubleBrace
	tfStmtTag
	tfAngleAssign
)

func (p *TemplateExprPlan) unwrapFrame(b []byte, converted bool) (body []byte, kind tmplFrame, isPreproc, ok bool) {
	if len(b) < 5 {
		return
	}
	n := len(b)
	if n >= 9 && b[0] == '_' && b[1] == '_' && b[n-2] == '_' && b[n-1] == '_' {
		inner := sqlTrimScalar(b[2 : n-2])
		if len(inner) >= 5 && (inner[0] == '$' || inner[0] == '*' || inner[0] == '@') && inner[1] == '{' && inner[len(inner)-1] == '}' {
			return sqlTrimScalar(inner[2 : len(inner)-1]), tfExpr, true, true
		}
	}
	b0, b1 := b[0], b[1]
	switch {
	case b0 == '{' && b1 == '{':
		if b[n-2] == '}' && b[n-1] == '}' {
			return sqlTrimScalar(b[2 : n-2]), tfDoubleBrace, false, true
		}
	case (b0 == '$' || b0 == '#' || b0 == '%' || b0 == '*' || b0 == '@') && b1 == '{':
		if b[n-1] == '}' {
			return sqlTrimScalar(b[2 : n-1]), tfExpr, false, true
		}
	case converted && b0 == 'D' && b1 == '{':
		if b[n-1] == '}' {
			return sqlTrimScalar(b[2 : n-1]), tfExpr, false, true
		}
	case b0 == '{' && b1 == '%':
		if converted && n >= 10 && lineSliceHasPrefixFold(b, "{%25") && sqlHasSuffixFold(b, "%25}") {
			inner := sqlTrimScalar(b[4 : n-4])
			if teIndexSub(inner, "%25}") < 0 {
				return inner, tfStmtTag, false, true
			}
			return
		}
		if b[n-2] == '%' && b[n-1] == '}' {
			inner := sqlTrimScalar(b[2 : n-2])
			if teIndexSub(inner, "%}") < 0 {
				return inner, tfStmtTag, false, true
			}
		}
	case b0 == '@' && b1 == '(':
		if b[n-1] == ')' {
			return sqlTrimScalar(b[2 : n-1]), tfExpr, false, true
		}
	case b0 == '<' && b1 == '%':
		if b[n-2] == '%' && b[n-1] == '>' {
			if b[2] == '=' || b[2] == '-' {
				return sqlTrimScalar(b[3 : n-2]), tfExpr, false, true
			}
			return sqlTrimScalar(b[2 : n-2]), tfStmtTag, false, true
		}
	case b0 == '<' && b1 == '#':
		kw := p.spec.AngleAssignKw
		if kw != "" && b[n-1] == '>' && n > 2+len(kw)+1 && lineSliceHasPrefixFold(b[2:], kw) && trimWSLUT[b[2+len(kw)]] && bytes.IndexByte(b[2:n-1], '>') < 0 {
			return sqlTrimScalar(b[2+len(kw) : n-1]), tfAngleAssign, false, true
		}
	}
	return
}

func (p *TemplateExprPlan) evalOperation(b []byte, converted bool) TemplateExprKind {
	expr, kind, isPreproc, ok := p.unwrapFrame(b, converted)
	if !ok {
		return TemplateExprNone
	}
	if kind == tfAngleAssign {
		lhs, rhs, eq := taTakeOperand(expr, '=')
		if !eq {
			return TemplateExprNone
		}
		lhs = sqlTrimScalar(lhs)
		rhs = sqlTrimScalar(rhs)
		if converted && (p.isProduct(rhs, 1) || len(rhs) >= 5 && (rhs[0] == '"' || rhs[0] == '\'') && rhs[len(rhs)-1] == rhs[0] && p.isProduct(rhs[1:len(rhs)-1], 1)) {
			return TemplateExprArithmetic
		}
		if p.evalRuntime(rhs, false, converted) || (p.hasUnit(lhs, p.spec.UnitNativeNameBit) && len(rhs) >= 1) {
			return TemplateExprRuntime
		}
		return TemplateExprNone
	}
	if p.isProduct(expr, 1) {
		return TemplateExprArithmetic
	}
	if isPreproc && len(expr) >= 1 && p.spec.ScriptPlan != nil {
		sc := teScript{b: expr}
		if sc.lex(p.spec.ScriptPlan) && sc.n >= 1 {
			return TemplateExprRuntime
		}
	}
	if kind == tfStmtTag {
		if p.evalStmtTag(expr, converted) {
			return TemplateExprRuntime
		}
		return TemplateExprNone
	}
	if p.evalRuntime(expr, kind == tfDoubleBrace, converted) {
		return TemplateExprRuntime
	}
	return TemplateExprNone
}

func teProductOperand(b []byte, minLen int, quoted bool) bool {
	b = sqlTrimScalar(b)
	if quoted && len(b) >= 3 && (b[0] == '\'' || b[0] == '"') && b[len(b)-1] == b[0] {
		b = b[1 : len(b)-1]
	}
	return len(b) >= minLen && len(b) <= 10 && sqlAllDecimal(b)
}

func (p *TemplateExprPlan) isProduct(b []byte, minLen int) bool {
	b = sqlTrimScalar(b)
	if len(b) >= 5 && b[0] == '(' && b[len(b)-1] == ')' {
		b = sqlTrimScalar(b[1 : len(b)-1])
	} else if len(b) >= 6 && (b[0] == '$' || b[0] == '#') && b[1] == '{' && b[len(b)-1] == '}' {
		b = sqlTrimScalar(b[2 : len(b)-1])
	} else if pw := p.spec.PrintWrapFunc; pw != "" && len(b) >= len(pw)+4 && lineSliceHasPrefixFold(b, pw) && b[len(pw)] == '(' && b[len(b)-1] == ')' {
		b = sqlTrimScalar(b[len(pw)+1 : len(b)-1])
	}
	left, right, found := taTakeOperand(b, '*')
	return found && (teProductOperand(left, minLen, false) && teProductOperand(right, minLen, minLen == 1) ||
		minLen == 1 && teProductOperand(left, minLen, true) && teProductOperand(right, minLen, false))
}

func (p *TemplateExprPlan) evalStmtTag(expr []byte, converted bool) bool {
	if p.spec.ScriptPlan == nil {
		return false
	}
	sc := teScript{b: expr}
	if !sc.lex(p.spec.ScriptPlan) || sc.n == 0 {
		return false
	}
	s := &p.spec
	if sc.n == 1 {
		if sc.wordIn(0, s.StmtSoloWords) || converted && sc.wordIn(0, s.StmtConvertedSolo) {
			return true
		}
	}
	if s.StmtImportKw != "" && sc.word(0, s.StmtImportKw) && sc.n >= 2 && sc.kind(1) == ScriptIdentifierToken {
		return true
	}
	if s.StmtFromKw != "" && sc.word(0, s.StmtFromKw) && sc.n >= 4 && sc.kind(1) == ScriptIdentifierToken && sc.word(2, s.StmtImportKw) && sc.kind(3) == ScriptIdentifierToken {
		return true
	}
	if s.StmtTagKw != "" && sc.n == 2 && sc.word(0, s.StmtTagKw) && sc.wordIn(1, s.StmtTagArgs) {
		return true
	}
	if s.StmtLoadKw != "" && sc.n == 2 && sc.word(0, s.StmtLoadKw) && sc.kind(1) == ScriptIdentifierToken {
		return true
	}
	if sc.n == 2 && sc.wordIn(0, s.StmtStringVerbs) && sc.kind(1) == ScriptQuotedToken {
		return true
	}
	if s.StmtIncludeKw != "" && sc.word(0, s.StmtIncludeKw) && sc.n == 2 && sc.kind(1) == ScriptQuotedToken {
		target := sc.text(1)
		if bytes.IndexByte(target, '.') < 0 {
			return true
		}
		for _, pref := range s.StmtIncludePrefixes {
			if lineSliceHasPrefixFold(target, pref) {
				return true
			}
		}
	}
	return false
}

func (p *TemplateExprPlan) evalSpecialSyntax(expr []byte, doubleBrace bool) bool {
	if len(expr) < 3 {
		return false
	}
	s := &p.spec
	if doubleBrace {
		for _, pref := range s.DBPrefixes {
			if lineSliceHasPrefixFold(expr, pref) {
				return true
			}
		}
		if taInFoldList(expr, s.DBExact) {
			return true
		}
		if lineSliceHasPrefixFold(expr, "!--") && sqlHasSuffixFold(expr, "--") {
			return true
		}
		hasTrigger := bytes.IndexByte(expr, '(') >= 0
		if !hasTrigger {
			for _, tp := range s.DBLookupTriggerPref {
				if lineSliceHasPrefixFold(expr, tp) {
					hasTrigger = true
					break
				}
			}
		}
		if hasTrigger && s.DBLookupWord != "" && teHasTokenFold(expr, s.DBLookupWord) {
			for _, tgt := range s.DBLookupTargets {
				if teHasTokenFold(expr, tgt) {
					return true
				}
			}
		}
		if s.DBCallPrefix != "" && lineSliceHasPrefixFold(expr, s.DBCallPrefix) && len(expr) > len(s.DBCallPrefix) && sqlIsAlpha(expr[len(s.DBCallPrefix)]) {
			return true
		}
		if s.DBPrintfPrefix != "" && lineSliceHasPrefixFold(expr, s.DBPrintfPrefix) && bytes.IndexByte(expr, '"') > 0 {
			return true
		}
	} else {
		if (expr[0] == '"' || expr[0] == '\'') && bytes.IndexByte(expr, '.') < 0 {
			return true
		}
		if expr[0] == '#' && len(expr) >= 2 && sqlIsAlpha(expr[1]) && p.hasUnit(expr[1:], s.UnitNativeNameBit) {
			return true
		}
	}
	if bytes.IndexByte(expr, '@') >= 0 {
		for i := 0; i+8 < len(expr); i++ {
			if expr[i] == '@' && sqlIsAlpha(expr[i+1]) {
				j := i + 2
				dots := 0
				for j < len(expr) && (sqlIsAlpha(expr[j]) || sqlIsDigit(expr[j]) || expr[j] == '.' || expr[j] == '_' || expr[j] == '$') {
					if expr[j] == '.' {
						dots++
					}
					j++
				}
				if dots >= 1 && j+1 < len(expr) && expr[j] == '@' && (sqlIsAlpha(expr[j+1]) || expr[j+1] == '_') {
					return true
				}
			}
		}
	}
	if bytes.IndexByte(expr, '#') >= 0 {
		for _, tok := range s.HashTokens {
			if teHasTokenFold(expr, tok) {
				return true
			}
		}
	}
	if q := bytes.IndexByte(expr, '?'); q > 0 && q+4 <= len(expr) {
		tail := expr[q+1:]
		if taInFoldList(tail, s.BuiltinExact) {
			return true
		}
		for _, pref := range s.BuiltinPrefixes {
			if lineSliceHasPrefixFold(tail, pref) {
				return true
			}
		}
	}
	if bytes.IndexByte(expr, '(') > 0 && (expr[0] == 'T' || teIndexSub(expr, "T(") >= 0) {
		for i := 0; i+8 < len(expr); i++ {
			if expr[i] == 'T' && expr[i+1] == '(' && (i == 0 || !sqlIsAlpha(expr[i-1])) {
				closeIdx := bytes.IndexByte(expr[i+2:], ')')
				if closeIdx >= 8 && closeIdx <= 64 {
					inner := expr[i+2 : i+2+closeIdx]
					dots, high := 0, 0
					for _, c := range inner {
						if c == '.' {
							dots++
						} else if c >= 0x80 {
							high++
						}
					}
					if dots >= 2 && high >= 2 {
						return true
					}
				}
			}
		}
	}
	if s.SpaceShellPrefix != "" && lineSliceHasPrefixFold(expr, s.SpaceShellPrefix) && len(expr) >= len(s.SpaceShellPrefix)+3 {
		arg := sqlTrimScalar(expr[len(s.SpaceShellPrefix):])
		if len(arg) >= 3 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0] && p.isShellBody(arg[1:len(arg)-1]) {
			return true
		}
	}
	return false
}

func (p *TemplateExprPlan) evalRuntime(expr []byte, doubleBrace, converted bool) bool {
	if p.evalSpecialSyntax(expr, doubleBrace) {
		return true
	}
	if p.spec.ScriptPlan == nil {
		return false
	}
	sc := teScript{b: expr}
	if !sc.lex(p.spec.ScriptPlan) || sc.n == 0 {
		return false
	}
	s := &p.spec
	if (doubleBrace || converted) && sc.n == 1 && (sc.wordIn(0, s.DoubleBraceRoots) || (doubleBrace && sc.kind(0) == '.')) {
		return true
	}
	if !doubleBrace && sc.n == 1 && sc.wordIn(0, s.ExprOnlyRoots) {
		return true
	}
	if p.evalTemplateRead(&sc) || p.evalProcessLaunch(&sc) {
		return true
	}
	return p.evalTemplateCall(&sc)
}

func (p *TemplateExprPlan) evalTemplateRead(sc *teScript) bool {
	s := &p.spec
	for i := range s.PropPairs {
		pp := &s.PropPairs[i]
		if sc.property(0, pp.Obj, pp.Prop) {
			if pp.ExactLen3 {
				if sc.n == 3 {
					return true
				}
				continue
			}
			if len(pp.ExcludeMember) > 0 && sc.n == 5 && sc.kind(3) == '.' && sc.wordIn(4, pp.ExcludeMember) {
				return false
			}
			if sc.n >= 3 {
				return true
			}
		}
	}
	if sc.n >= 1 && sc.wordIn(0, s.RootOrMemberWords) && (sc.n == 1 || sc.kind(1) == '.' || sc.kind(1) == '[') {
		return true
	}
	if sc.n == 2 && sc.kind(0) == '.' && sc.wordIn(1, s.DotProp2Words) {
		return true
	}
	if sc.n == 3 && s.ParamRootWord != "" && sc.word(0, s.ParamRootWord) && sc.kind(1) == '.' && sc.kind(2) == ScriptIdentifierToken {
		return true
	}
	if sc.n == 3 && sc.kind(0) == ScriptIdentifierToken && sc.kind(1) == '.' && sc.wordIn(2, s.AnyIdentMembers) {
		return true
	}
	if !sc.wordIn(0, s.ConfigRoots) {
		return false
	}
	switch {
	case sc.kind(1) == '.' && sc.kind(2) == ScriptIdentifierToken:
		if sc.n == 5 && sc.kind(3) == '(' && sc.kind(4) == ')' && sc.wordIn(2, s.ConfigNoArgMethods) {
			return true
		}
		if sc.n == 6 && s.ConfigGetMethod != "" && sc.word(2, s.ConfigGetMethod) && sc.kind(3) == '(' && sc.kind(4) == ScriptQuotedToken && sc.kind(5) == ')' {
			return p.isSensitiveKey(sc.text(4))
		}
		return sc.n == 3 && p.isSensitiveKey(sc.text(2))
	case sc.n == 4 && sc.kind(1) == '[' && sc.kind(2) == ScriptQuotedToken && sc.kind(3) == ']':
		return p.isSensitiveKey(sc.text(2))
	}
	return false
}

func (p *TemplateExprPlan) isSensitiveKey(name []byte) bool {
	if len(name) == 0 || len(name) > 80 || !sqlIsAlpha(name[0]) || name[len(name)-1] == '_' {
		return false
	}
	s := &p.spec
	sensitive := false
	for len(name) > 0 {
		part, tail, _ := taTakeOperand(name, '_')
		if len(part) == 0 {
			return false
		}
		for _, c := range part {
			if !sqlIsAlpha(c) && !sqlIsDigit(c) {
				return false
			}
		}
		if taInFoldList(part, s.SensitiveKeyWords) ||
			(s.SensitiveKeyPairLeft != "" && sqlEqFold(part, s.SensitiveKeyPairLeft) && sqlEqFold(tail, s.SensitiveKeyPairRight)) {
			sensitive = true
		}
		name = tail
	}
	return sensitive
}

func (p *TemplateExprPlan) evalProcessLaunch(sc *teScript) bool {
	ps := &p.spec.ProcessSpec
	n := sc.n
	if sc.kind(n-1) == ';' {
		n--
	}
	i := 0
	qualified := sc.kind(1) == '.'
	if qualified {
		i = 2
	}
	if sc.kind(i+1) != '(' || int(sc.t[i+1].Mate) != n-1 {
		return false
	}
	a, z := i+2, n-1
	if (!qualified || sc.wordIn(0, ps.SpawnReceivers)) && sc.wordIn(i, ps.SpawnFuncs) {
		if sc.kind(a) != ScriptQuotedToken {
			return false
		}
		if a+1 == z {
			return qualified && p.hasUnit(sc.text(a), p.spec.UnitOpBit)
		}
		if sc.kind(a+1) != ',' || sc.kind(a+2) != '[' || int(sc.t[a+2].Mate) != z-1 {
			return false
		}
		return p.evalShellCall(sc, a, a+3, z-1)
	}
	if qualified && ps.SubprocObj != "" && sc.word(0, ps.SubprocObj) && sc.wordIn(i, ps.SubprocFuncs) {
		if sc.kind(a) == '[' && int(sc.t[a].Mate) == z-1 && sc.kind(a+1) == ScriptQuotedToken {
			if a+2 == z-1 {
				return p.hasUnit(sc.text(a+1), p.spec.UnitOpBit)
			}
			return sc.kind(a+2) == ',' && p.evalShellCall(sc, a+1, a+3, z-1)
		}
		if sc.kind(a) != ScriptQuotedToken || sc.kind(a+1) != ',' || !sc.word(a+2, ps.ShellArgKey) || sc.kind(a+3) != '=' || !sc.word(a+4, ps.ShellArgVal) || z != a+5 {
			return false
		}
		return p.isShellBody(sc.text(a))
	}
	if qualified {
		for _, pair := range ps.DirectPairs {
			if sc.word(0, pair[0]) && sc.word(i, pair[1]) {
				return sc.kind(a) == ScriptQuotedToken && a+1 == z && p.isShellBody(sc.text(a))
			}
		}
	}
	return false
}

func (p *TemplateExprPlan) evalShellCall(sc *teScript, prog, a, z int) bool {
	if a+3 != z || sc.kind(a) != ScriptQuotedToken || sc.kind(a+1) != ',' || sc.kind(a+2) != ScriptQuotedToken {
		return false
	}
	ps := &p.spec.ProcessSpec
	name, flag := sc.text(prog), sc.text(a)
	switch {
	case ps.ShellProgCls != nil && ps.ShellProgCls.Classify(name)&ps.ShellProgMask != 0:
		if !taEqExact(flag, ps.ShellFlag) {
			return false
		}
	case ps.WinProgCls != nil && ps.WinProgCls.Classify(name)&ps.WinProgMask != 0:
		if !sqlEqFold(flag, ps.WinFlag) {
			return false
		}
	default:
		return false
	}
	return p.isShellBody(sc.text(a + 2))
}

func (p *TemplateExprPlan) evalTemplateCall(sc *teScript) bool {
	s := &p.spec
	ls := &s.LauncherSpec
	n := sc.n
	if n == 1 && sc.kind(0) == ScriptQuotedToken && sc.b[sc.t[0].Start] == 0x60 {
		return p.isShellBody(sc.text(0))
	}
	for i := 0; i < n; i++ {
		if sc.kind(i) != ScriptIdentifierToken {
			continue
		}
		// constructor.constructor('return process')().env
		if s.DynCtorWord != "" && sc.property(i, s.DynCtorWord, s.DynCtorWord) && sc.kind(i+3) == '(' && sc.kind(i+4) == ScriptQuotedToken &&
			sc.kind(i+5) == ')' && sc.kind(i+6) == '(' && sc.kind(i+7) == ')' && sc.kind(i+8) == '.' && sc.word(i+9, s.EnvWord) {
			body := teScript{b: sc.text(i + 4)}
			if body.lex(s.ScriptPlan) && body.word(0, s.ReturnKw) && body.word(1, s.ProcessWord) && (body.n == 2 || body.n == 3 && body.kind(2) == ';') {
				return true
			}
		}
		if sc.kind(i+1) != '(' {
			continue
		}
		end := int(sc.t[i+1].Mate)
		if ls.StringExecMethod != "" && sc.word(i, ls.StringExecMethod) && end == i+2 && sc.kind(i-1) == '.' {
			arg := i - 2
			if sc.kind(arg) == ']' && sc.kind(arg-2) == '[' {
				arg--
			}
			if sc.kind(arg) == ScriptQuotedToken && p.isShellBody(sc.text(arg)) {
				return true
			}
		}
		if end == i+3 && sc.kind(i+2) == ScriptQuotedToken && p.isLauncher(sc, i) && p.isShellBody(sc.text(i+2)) {
			return true
		}
		if i >= 5 && s.NewKw != "" && sc.word(i-5, s.NewKw) && sc.kind(i-3) == '.' && sc.kind(i-2) == ScriptIdentifierToken && sc.kind(i-1) == '.' {
			for k := range s.ReflectPkgs {
				rp := &s.ReflectPkgs[k]
				if sc.word(i-4, rp.Pkg1) && sc.word(i-2, rp.Pkg2) {
					if len(rp.Classes) == 0 || sc.wordIn(i, rp.Classes) {
						return true
					}
				}
			}
		}
		if n == 5 && i == 2 && s.ToStringMethod != "" && sc.kind(0) == ScriptQuotedToken && sc.kind(1) == '.' && sc.word(2, s.ToStringMethod) && end == 4 {
			return true
		}
		if sc.kind(i-1) == '.' {
			if sc.wordIn(i, s.DotCallMethods) ||
				(s.ClassInspectMethod != "" && sc.word(i, s.ClassInspectMethod) && sc.word(i-2, s.ClassInspectObj)) ||
				(s.BeansGetMethod != "" && sc.word(i, s.BeansGetMethod) && sc.word(i-2, s.BeansGetObj) && end == i+3 && sc.kind(i+2) == ScriptQuotedToken) {
				return true
			}
		}
	}
	return false
}

func (p *TemplateExprPlan) isModuleReceiver(sc *teScript, end int, module, loader string) bool {
	if sc.word(end, module) {
		return true
	}
	if sc.kind(end-1) != ScriptQuotedToken || !sqlEqFold(sc.text(end-1), module) {
		return false
	}
	return sc.kind(end) == ']' && sc.kind(end-2) == '[' && sc.wordIn(end-3, p.spec.AnyIdentMembers) ||
		sc.kind(end) == ')' && sc.kind(end-2) == '(' && sc.word(end-3, loader)
}

func (p *TemplateExprPlan) isRuntimeReceiver(sc *teScript, end int) bool {
	ls := &p.spec.LauncherSpec
	if sc.kind(end) != ')' || sc.kind(end-1) != '(' || !sc.word(end-2, ls.RuntimeGetter) || sc.kind(end-3) != '.' {
		return false
	}
	if sc.word(end-4, ls.RuntimeClass) {
		return true
	}
	if sc.kind(end-4) != ')' {
		return false
	}
	open := int(sc.t[end-4].Mate)
	return sc.word(open-1, ls.ForNameFunc) && open+2 == end-4 && sc.kind(open+1) == ScriptQuotedToken && sqlEqFold(sc.text(open+1), ls.RuntimeFullName) ||
		sc.word(open-1, ls.TypeWrapperFunc) && open+6 == end-4 && sc.property(open+1, ls.RuntimePkg1, ls.RuntimePkg2) && sc.kind(open+4) == '.' && sc.word(open+5, ls.RuntimeClass)
}

func (p *TemplateExprPlan) isLauncher(sc *teScript, i int) bool {
	ls := &p.spec.LauncherSpec
	if i == 0 {
		return sc.wordIn(i, ls.BareFuncs)
	}
	if sc.kind(i-1) != '.' {
		return false
	}
	if ls.ModuleName != "" && p.isModuleReceiver(sc, i-2, ls.ModuleName, ls.ModuleLoader) {
		return sc.wordIn(i, ls.ModuleMethods)
	}
	for _, pair := range ls.DirectPairs {
		if sc.word(i-2, pair[0]) && sc.word(i, pair[1]) {
			return true
		}
	}
	if !sc.wordIn(i, ls.ExecMethods) {
		return false
	}
	return p.isModuleReceiver(sc, i-2, ls.ExecModule, ls.ExecLoader) ||
		sc.word(i, ls.RuntimeExec) && p.isRuntimeReceiver(sc, i-2)
}

func (p *TemplateExprPlan) hasUnit(w []byte, mask uint64) bool {
	if p.spec.UnitClassifier == nil || len(w) == 0 {
		return false
	}
	u := p.spec.UnitClassifier.Classify(w)
	if len(w) > 128 {
		u &^= p.spec.UnitOpBit
	}
	return u&mask != 0
}

func (p *TemplateExprPlan) isShellBody(b []byte) bool {
	b = sqlTrimScalar(b)
	if len(b) == 0 || len(b) > 256 {
		return false
	}
	s := &p.spec
	if p.hasUnit(b, s.UnitOpBit) {
		return true
	}
	// Check simple reader/shell/pipe command bodies (e.g. cat /etc/passwd, sh -c id, curl URL | sh)
	w0, rest := taProgramWord(b)
	if taInFoldList(w0, s.ShellReaderCmds) && len(rest) > 0 && p.hasUnit(rest, s.UnitFileBit) {
		return true
	}
	if taInFoldList(w0, s.ShellPipeCmds) && len(rest) > 0 {
		flag, arg := taProgramWord(rest)
		if taEqExact(flag, s.ProcessSpec.ShellFlag) && len(arg) > 0 {
			if len(arg) >= 2 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0] {
				arg = arg[1 : len(arg)-1]
			}
			if p.hasUnit(arg, s.UnitOpBit) {
				return true
			}
		}
	}
	if pipe := bytes.IndexByte(b, '|'); pipe > 0 && pipe+1 < len(b) {
		lhs := sqlTrimScalar(b[:pipe])
		rhs := sqlTrimScalar(b[pipe+1:])
		lw, _ := taProgramWord(lhs)
		rw, _ := taProgramWord(rhs)
		if taInFoldList(lw, s.ShellTransferCmds) && taInFoldList(rw, s.ShellPipeCmds) {
			return true
		}
	}
	first, second, ok := taTakeOperand(b, ';')
	if !ok || !p.hasUnit(sqlTrimScalar(second), s.UnitOpBit) {
		return false
	}
	fTrim := sqlTrimScalar(first)
	if p.hasUnit(fTrim, s.UnitOpBit) {
		return true
	}
	name, arg := taProgramWord(fTrim)
	return s.EchoWord != "" && taEqExact(name, s.EchoWord) && (len(arg) == 0 || p.hasUnit(arg, s.UnitNativeNameBit))
}

// --- teScript: stack-backed zero-alloc ScriptPlan token cursor ---

type teScript struct {
	b []byte
	t [96]ScriptToken
	n int
}

func (sc *teScript) lex(plan *ScriptPlan) bool {
	r := plan.Start(sc.t[:])
	r.StopUnsupported = true
	f := r.Feed(sc.b, true)
	sc.n = f.Count
	return f.Status == 0 && sc.n > 0
}

func (sc *teScript) kind(i int) byte {
	if i < 0 || i >= sc.n {
		return 0
	}
	return sc.t[i].Kind
}

func (sc *teScript) text(i int) []byte {
	if i < 0 || i >= sc.n {
		return nil
	}
	t := sc.t[i]
	if t.Kind == ScriptQuotedToken {
		return sc.b[t.Start+1 : t.End-1]
	}
	return sc.b[t.Start:t.End]
}

func (sc *teScript) word(i int, w string) bool {
	return w != "" && sc.kind(i) == ScriptIdentifierToken && sqlEqFold(sc.text(i), w)
}

func (sc *teScript) wordIn(i int, list []string) bool {
	return sc.kind(i) == ScriptIdentifierToken && taInFoldList(sc.text(i), list)
}

func (sc *teScript) property(i int, obj, prop string) bool {
	return sc.word(i, obj) && sc.kind(i+1) == '.' && sc.word(i+2, prop)
}

func teHasFoldableByte(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 || c == '\r' {
			return true
		}
	}
	return false
}

func teIndexSub(b []byte, sub string) int {
	if len(sub) == 0 || len(b) < len(sub) {
		return -1
	}
	first := sub[0]
	for i := 0; i+len(sub) <= len(b); i++ {
		if b[i] == first && taEqExact(b[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

func teHasTokenFold(b []byte, sub string) bool {
	if len(sub) == 0 || len(b) < len(sub) {
		return false
	}
	f0 := asciiLowerLUT[sub[0]]
	for i := 0; i+len(sub) <= len(b); i++ {
		if asciiLowerLUT[b[i]] == f0 && sqlEqFold(b[i:i+len(sub)], sub) {
			return true
		}
	}
	return false
}
