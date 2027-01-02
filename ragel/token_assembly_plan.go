package ragel

import "bytes"

// TokenAssemblyKind classifies a declarative token-assembly expression on a track.
type TokenAssemblyKind uint8

const (
	TokenAssemblyNone TokenAssemblyKind = iota
	TokenAssemblySlice
	TokenAssemblyMarked
	TokenAssemblyBinding
)

// TokenSliceSpec configures parameter-slice token assembly recognition (${VAR:off:1}...).
type TokenSliceSpec struct {
	EnvNames  []string // exact-case allowed variable names
	SepName   string   // exact-case separator variable
	MinSlices int
	MaxSlices int
}

// TokenBindingSpec configures variable-binding and loop token assembly recognition.
type TokenBindingSpec struct {
	BindEnvNames       []string
	WinShellClassifier *ASCIIClassifier
	WinShellMask       uint64
	VarClassifier      *ASCIIClassifier
	VarMask            uint64
	StatusClassifier   *ASCIIClassifier
	StatusMask         uint64
	DelayedFlag        string
	ExecFlag           string
	LoopKeyword        string
	LoopCaptureFlag    string
	LoopInKeyword      string
	LoopDoKeyword      string
	LoopEchoKeyword    string
	AssignKeyword      string
	CallKeyword        string
	PingCmds           []string
	LookupCmds         []string
}

// TokenAssemblySpec configures generic parameter-slice and variable-binding
// token assembly recognition inside Minirehs without domain command rules.
type TokenAssemblySpec struct {
	MaxBytes int
	URIPlan  *PercentPlan
	FormPlan *PercentPlan
	Slice    TokenSliceSpec
	Binding  TokenBindingSpec
}

// TokenAssemblyPlan evaluates parameter-slice and variable-binding assembly forms.
type TokenAssemblyPlan struct {
	maxBytes int
	uriPlan  *PercentPlan
	formPlan *PercentPlan
	slice    TokenSliceSpec
	binding  TokenBindingSpec
}

// CompileTokenAssemblyPlan compiles a declarative TokenAssemblySpec.
func CompileTokenAssemblyPlan(spec TokenAssemblySpec) *TokenAssemblyPlan {
	p := &TokenAssemblyPlan{
		maxBytes: spec.MaxBytes,
		uriPlan:  spec.URIPlan,
		formPlan: spec.FormPlan,
		slice:    spec.Slice,
		binding:  spec.Binding,
	}
	if p.maxBytes <= 0 || p.maxBytes > 512 {
		p.maxBytes = 512
	}
	if p.slice.MinSlices <= 0 {
		p.slice.MinSlices = 2
	}
	if p.slice.MaxSlices <= 0 {
		p.slice.MaxSlices = 24
	}
	return p
}

// EvalTrack evaluates ctx's active track (or single-layer percent decode of ctx.raw
// on TrackDecoded) without exposing raw track bytes to the caller.
func (p *TokenAssemblyPlan) EvalTrack(ctx *ActionCtx) TokenAssemblyKind {
	if p == nil || ctx == nil {
		return TokenAssemblyNone
	}
	b := ctx.trackBuf
	st := ctx.Stats()
	var buf [3 * 512]byte
	if ctx.Track() == TrackDecoded {
		if st.URLEncBytes == 0 {
			if st.HexUniEsc == 0 || st.NestedLayers > 1 {
				return TokenAssemblyNone
			}
		} else {
			if len(ctx.raw) == 0 || len(ctx.raw) > len(buf) || st.NestedLayers > 1 {
				return TokenAssemblyNone
			}
			plan := p.uriPlan
			if st.QueryPlusDecoded && p.formPlan != nil {
				plan = p.formPlan
			}
			if plan == nil {
				return TokenAssemblyNone
			}
			view := plan.Project(buf[:0], ctx.raw, ctx.sc)
			decoded, _, ok, _ := view.Read(plan)
			if !ok || len(decoded) > p.maxBytes {
				return TokenAssemblyNone
			}
			b = decoded
		}
	}
	return p.EvalBytes(sqlTrimScalar(b))
}

// EvalBytes evaluates a trimmed buffer for parameter-slice or variable-binding assembly.
func (p *TokenAssemblyPlan) EvalBytes(b []byte) TokenAssemblyKind {
	if p == nil || len(b) < 4 || len(b) > p.maxBytes {
		return TokenAssemblyNone
	}
	if p.EvalSliceBytes(b) {
		return TokenAssemblySlice
	}
	if p.EvalBindingBytes(b) {
		return TokenAssemblyBinding
	}
	return TokenAssemblyNone
}

// EvalSliceBytes checks parameter-slice assembly (${VAR:off:1}...).
func (p *TokenAssemblyPlan) EvalSliceBytes(b []byte) bool {
	if p == nil {
		return false
	}
	n := 0
	for len(b) >= 2 && b[0] == '$' && b[1] == '{' {
		if n == p.slice.MaxSlices {
			return false
		}
		part, rest, closed := taTakeOperand(b[2:], '}')
		if !closed || len(part) > 40 {
			return false
		}
		if n >= p.slice.MinSlices && p.slice.SepName != "" && taEqExact(part, p.slice.SepName) {
			return taShortSwitch(rest)
		}
		name, args, split := taTakeOperand(part, ':')
		if !split || !taInExactList(name, p.slice.EnvNames) {
			return false
		}
		off, size, found := taTakeOperand(args, ':')
		if !found || len(size) != 1 || size[0] != '1' || len(off) == 0 || len(off) > 5 || !sqlAllDecimal(off) {
			return false
		}
		n++
		b = rest
	}
	if n < p.slice.MinSlices {
		return false
	}
	return len(b) == 0 || (b[0] == ' ' || b[0] == '\t') && taShortSwitch(sqlTrimScalar(b))
}

// EvalBindingBytes evaluates variable-binding and loop assembly forms.
func (p *TokenAssemblyPlan) EvalBindingBytes(b []byte) bool {
	if p == nil || len(b) < 9 || len(b) > p.maxBytes {
		return false
	}
	bs := &p.binding
	if b[0] == '%' {
		key, rest, ok := taTakeOperand(b[1:], '%')
		if !ok || !p.isBindVar(key) {
			return false
		}
		rest = sqlTrimScalar(rest)
		if len(rest) < 2 || rest[0] != '&' {
			return false
		}
		if rest[1] == '&' {
			rest = rest[1:]
		}
		return p.isBindStatus(sqlTrimScalar(rest[1:])) && taInFoldList(key, bs.BindEnvNames)
	}
	op, rest := taProgramWord(b)
	delayed := false
	if bs.WinShellClassifier != nil && bs.WinShellClassifier.Classify(op)&bs.WinShellMask != 0 {
		var flag []byte
		flag, rest = taProgramWord(rest)
		if bs.DelayedFlag != "" && sqlEqFold(flag, bs.DelayedFlag) {
			delayed = true
			flag, rest = taProgramWord(rest)
		}
		if bs.ExecFlag == "" || !sqlEqFold(flag, bs.ExecFlag) || len(rest) < 4 {
			return false
		}
		if rest[0] == '"' {
			if rest[len(rest)-1] != '"' {
				return false
			}
			rest = sqlTrimScalar(rest[1 : len(rest)-1])
		}
		op, rest = taProgramWord(rest)
	}
	if bs.LoopKeyword != "" && sqlEqFold(op, bs.LoopKeyword) {
		return p.evalBindingLoop(rest)
	}
	if bs.AssignKeyword == "" || !sqlEqFold(op, bs.AssignKeyword) {
		return false
	}
	assign, next, found := taTakeOperand(rest, '&')
	if !found || len(next) == 0 {
		return false
	}
	if next[0] == '&' {
		next = next[1:]
	}
	key, value, assigned := taTakeOperand(sqlTrimScalar(assign), '=')
	if !assigned || !p.isBindVar(key) || len(value) == 0 {
		return false
	}
	next = sqlTrimScalar(next)
	head, after := taProgramWord(next)
	called := bs.CallKeyword != "" && sqlEqFold(head, bs.CallKeyword)
	if called {
		next = after
	}
	if len(next) < 3 || next[0] != '%' && !(delayed && next[0] == '!') {
		return false
	}
	ref, suffix, ok := taTakeOperand(next[1:], next[0])
	if !ok || !sqlEqFoldBytes(ref, key) {
		return false
	}
	if called || next[0] == '!' {
		name, args := taProgramWord(value)
		if len(args) == 0 && len(suffix) != 0 && (suffix[0] == ' ' || suffix[0] == '\t') {
			args, suffix = sqlTrimScalar(suffix), nil
		}
		if len(args) != 0 {
			if len(suffix) != 0 {
				return false
			}
			if taInFoldList(name, bs.PingCmds) {
				return taNetworkOperand(true, args)
			}
			if taInFoldList(name, bs.LookupCmds) {
				return taNetworkOperand(false, args)
			}
			return false
		}
	}
	if len(value)+len(suffix) > 48 {
		return false
	}
	var word [48]byte
	n := 0
	for i := 0; i < len(value); i++ {
		if value[i] == '^' {
			i++
			if i == len(value) || !sqlIsAlpha(value[i]) {
				return false
			}
		}
		if !sqlIsAlpha(value[i]) {
			return false
		}
		word[n] = value[i]
		n++
	}
	n += copy(word[n:], suffix)
	return p.isBindStatus(word[:n])
}

func (p *TokenAssemblyPlan) evalBindingLoop(b []byte) bool {
	bs := &p.binding
	key, b := taProgramWord(b)
	capture := bs.LoopCaptureFlag != "" && sqlEqFold(key, bs.LoopCaptureFlag)
	if capture {
		key, b = taProgramWord(b)
	}
	if len(key) != 2 || key[0] != '%' || !sqlIsAlpha(key[1]) {
		return false
	}
	in, b := taProgramWord(b)
	if bs.LoopInKeyword == "" || !sqlEqFold(in, bs.LoopInKeyword) || len(b) < 4 || b[0] != '(' {
		return false
	}
	val, after, closed := taTakeOperand(b[1:], ')')
	if !closed || len(after) == 0 || !trimWSLUT[after[0]] {
		return false
	}
	verb, body := taProgramWord(sqlTrimScalar(after))
	if bs.LoopDoKeyword == "" || !sqlEqFold(verb, bs.LoopDoKeyword) {
		return false
	}
	if len(body) > 0 && body[0] == '@' {
		body = body[1:]
	}
	val = sqlTrimScalar(val)
	if capture {
		consumer, arg := taProgramWord(body)
		if bs.LoopEchoKeyword == "" || !sqlEqFold(consumer, bs.LoopEchoKeyword) || len(val) < 3 || val[0] != '\'' || val[len(val)-1] != '\'' {
			return false
		}
		val, body = val[1:len(val)-1], arg
	}
	return bytes.Equal(key, body) && p.isBindStatus(val)
}

func (p *TokenAssemblyPlan) isBindStatus(b []byte) bool {
	if p.binding.StatusClassifier == nil || len(b) < 2 || len(b) > 20 {
		return false
	}
	return p.binding.StatusClassifier.Classify(b)&p.binding.StatusMask != 0
}

func (p *TokenAssemblyPlan) isBindVar(b []byte) bool {
	if p.binding.VarClassifier == nil || len(b) == 0 || len(b) > 24 {
		return false
	}
	return p.binding.VarClassifier.Classify(b)&p.binding.VarMask != 0
}

func taNetworkRef(b []byte) ([]byte, bool) {
	switch {
	case lineSliceHasPrefixFold(b, "https://"):
		b = b[8:]
	case lineSliceHasPrefixFold(b, "http://"):
		b = b[7:]
	case len(b) >= 2 && b[0] == '/' && b[1] == '/':
		b = b[2:]
	default:
		return nil, false
	}
	i := 0
	for i < len(b) && b[i] != ':' && b[i] != '/' && b[i] != '?' && b[i] != '#' {
		i++
	}
	shape := InspectAddress(b[:i])
	if shape&AddressQualified == 0 || shape&(AddressLetters|AddressIPv4) == 0 {
		return nil, false
	}
	if i < len(b) && b[i] == ':' {
		i++
		start := i
		for i < len(b) && sqlIsDigit(b[i]) {
			i++
		}
		if i == start || i-start > 5 || i < len(b) && b[i] != '/' && b[i] != '?' && b[i] != '#' {
			return nil, false
		}
	}
	return b[i:], true
}

func taNetworkOperand(allowPingFlag bool, host []byte) bool {
	if allowPingFlag && len(host) > 0 && host[0] == '-' {
		flag, target := taProgramWord(host)
		if len(flag) < 2 || flag[1] != 'c' && flag[1] != 'n' {
			return false
		}
		count := flag[2:]
		if len(count) == 0 {
			count, target = taProgramWord(target)
		}
		if len(count) == 0 || len(count) > 3 || !sqlAllDecimal(count) {
			return false
		}
		host = target
	}
	shape := InspectAddress(host)
	return shape&AddressQualified != 0 && shape&(AddressLetters|AddressIPv4) != 0
}

func taTakeOperand(b []byte, sep byte) ([]byte, []byte, bool) {
	i := bytes.IndexByte(b, sep)
	if i < 0 {
		return b, nil, false
	}
	return b[:i], b[i+1:], true
}

func taProgramWord(b []byte) ([]byte, []byte) {
	b = sqlTrimScalar(b)
	i := 0
	for i < len(b) && !trimWSLUT[b[i]] {
		i++
	}
	return b[:i], sqlTrimScalar(b[i:])
}

func taShortSwitch(b []byte) bool {
	if len(b) < 2 || len(b) > 12 || b[0] != '-' {
		return false
	}
	for _, c := range b[1:] {
		if !sqlIsAlpha(c) {
			return false
		}
	}
	return true
}

func taEqExact(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

func taInExactList(b []byte, list []string) bool {
	for i := 0; i < len(list); i++ {
		if taEqExact(b, list[i]) {
			return true
		}
	}
	return false
}

func taInFoldList(b []byte, list []string) bool {
	for i := 0; i < len(list); i++ {
		if sqlEqFold(b, list[i]) {
			return true
		}
	}
	return false
}
