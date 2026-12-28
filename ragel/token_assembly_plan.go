package ragel

import (
	"bytes"
	"math/bits"
)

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
	SepName   string   // exact-case separator variable (e.g. "IFS")
	MinSlices int
	MaxSlices int
}

// MarkedArgKind specifies how a single positional argument token is validated.
type MarkedArgKind uint8

const (
	MarkedArgAnyWord MarkedArgKind = iota
	MarkedArgUnitMask
	MarkedArgPathMask
	MarkedArgSuffixes
	MarkedArgRemoteFile
	MarkedArgRemoteOrStaged
	MarkedArgRegistryRoot
	MarkedArgRemoteOption
	MarkedArgUnitOrRemoteOpt
	MarkedArgNonEmpty
	MarkedArgBase64
	MarkedArgGUID
	MarkedArgPrefixUnit
	MarkedArgEqualKV
	MarkedArgCommaPair
)

// MarkedArgCheck validates one positional token in a declarative command signature.
type MarkedArgCheck struct {
	Kind      MarkedArgKind
	Words     []string
	UnitMask  uint64
	PathMask  uint64
	Suffixes  []string
	Prefix    string
	Secondary []string
}

// MarkedCmdSignature matches a command with exact argument count and per-arg checks.
type MarkedCmdSignature struct {
	CommandID   int // index in NativeCmdClassifier (-1 = wildcard)
	RequireWrap bool
	RequireMark bool
	MinMarks    int
	EscapeByte  byte
	Args        []MarkedArgCheck
}

// MarkedVerbNounSpec declares compound Verb-Noun token rules (e.g. dashed commands).
type MarkedVerbNounSpec struct {
	BareWords       []string // e.g. zero-arg bare words requiring MinMarks
	ZeroArgVerb     string
	ZeroArgNouns    []string
	AltZeroVerb     string
	AltZeroNoun     string
	StartVerb       string
	StartNoun       string
	StartArgUnit    uint64
	PathOptFlags    []string
	PathArgUnit     uint64
	PathSingleVerb  string
	PathSingleNouns []string
	PathForceVerb   string
	PathForceNoun   string
	PathForceFlag   string
	PathValueVerbs  []string
	PathValueNoun   string
	PathValueFlag   string
	PathValueUnit   uint64
}

// MarkedEvalSpec configures declarative validation over MarkedWordsPlan outputs.
type MarkedEvalSpec struct {
	WordsPlan         *MarkedWordsPlan
	StatusClassifier  *ASCIIClassifier
	StatusMask        uint64
	OpClassifier      *ASCIIClassifier
	OpMask            uint64
	NativeClassifier  *ASCIIClassifier
	UnitClassifier    *ASCIIClassifier
	UnitOpaque        *ASCIIClassifier
	UnitOpaqueBit     uint64
	UnitNativeNameBit uint64
	UnitNativePathBit uint64
	UnitDecimalBit    uint64
	UnitFileBit       uint64
	UnitKeyBit        uint64
	PipeRightWords    []string
	DownloadWords     []string
	ObjectWords       []string
	ObjectTypes       []string
	RegistryRoots     []string
	ScriptEngineFlags []string
	ScriptEngineExts  [][]string
	ScriptCommandID   int
	PowerShellCmdID   int
	PowerShellSpec    MarkedPowerShellSpec
	SpecialArgCmds    MarkedSpecialCmds
	Signatures        []MarkedCmdSignature
	VerbNoun          MarkedVerbNounSpec
}

// MarkedPowerShellSpec declares caller-supplied options/commands for shell command flags.
type MarkedPowerShellSpec struct {
	SkipFlags       []string
	SkipValFlags    []string
	CommandFlags    []string
	FileFlags       []string
	FileSuffix      string
	EncodedFlags    []string
	DNSVerb         string
	SingleCmdWords  []string
	ListVerbs       []string
	ListEnvArgs     []string
	WmiVerbs        []string
	WmiPrefix       string
	TransferVerb    string
	TransferSrcFlag string
	TransferDstFlag string
}

// MarkedSpecialCmds declares variable-length flag loops for specialized tools.
type MarkedSpecialCmds struct {
	ScriptCmdID     int
	ScriptExts      []string
	InstallerCmdID  int
	InstallerSrcs   []string
	InstallerExts   []string
	InstallerFlags  []string
	BitsCmdID       int
	BitsVerb        string
	BitsPrioFlag    string
	BitsDLFlag      string
	BitsExts        []string
	RegSrvCmdID     int
	RegSrvExt       string
	RegSrvOptPrefix string
	RegSrvOptExt    string
	RegSrvFlags     []string
	RunDllCmdID     int
	RunDllExt       string
	RunDllInfExt    string
	BuildCmdID      int
	BuildExts       []string
	BuildPropPrefix string
	InstallUtilID   int
	InstallUtilExts []string
	InstallUtilFlag string
	OdbcCmdID       int
	OdbcFlagA       string
	OdbcFlagAction  string
	OdbcExt         string
	WizardCmdID     int
	WizardVerb      string
	WizardExt       string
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

// TokenAssemblySpec declares all rules for TokenAssemblyPlan without embedding domain literals in Minirehs.
type TokenAssemblySpec struct {
	MaxBytes int
	URIPlan  *PercentPlan
	FormPlan *PercentPlan
	Slice    TokenSliceSpec
	Marked   MarkedEvalSpec
	Binding  TokenBindingSpec
}

// TokenAssemblyPlan evaluates bounded slice/marked/binding token-assembly expressions on a track.
type TokenAssemblyPlan struct {
	maxBytes int
	uriPlan  *PercentPlan
	formPlan *PercentPlan
	slice    TokenSliceSpec
	marked   MarkedEvalSpec
	binding  TokenBindingSpec
}

// CompileTokenAssemblyPlan compiles a declarative TokenAssemblySpec.
func CompileTokenAssemblyPlan(spec TokenAssemblySpec) *TokenAssemblyPlan {
	p := &TokenAssemblyPlan{
		maxBytes: spec.MaxBytes,
		uriPlan:  spec.URIPlan,
		formPlan: spec.FormPlan,
		slice:    spec.Slice,
		marked:   spec.Marked,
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
// on TrackDecoded) without exposing bytes to the caller.
func (p *TokenAssemblyPlan) EvalTrack(ctx *ActionCtx) TokenAssemblyKind {
	if p == nil || ctx == nil {
		return TokenAssemblyNone
	}
	b := ctx.trackBuf
	st := ctx.Stats()
	mask := st.RawByteMask
	var buf [3 * 512]byte
	if ctx.Track() == TrackDecoded {
		if st.URLEncBytes == 0 {
			if st.HexUniEsc == 0 || st.NestedLayers > 1 {
				return TokenAssemblyNone
			}
			mask = st.NormByteMask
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
			decoded, seen, ok, _ := view.Read(plan)
			mask = seen
			if !ok || len(decoded) > p.maxBytes {
				return TokenAssemblyNone
			}
			b = decoded
		}
	}
	marks := mask[1]&(1<<(0x60&63)|1<<('^'&63)) != 0
	return p.EvalBytes(sqlTrimScalar(b), marks)
}

// EvalBytes evaluates a trimmed buffer directly (for unit testing or standalone evaluation).
func (p *TokenAssemblyPlan) EvalBytes(b []byte, marks bool) TokenAssemblyKind {
	if p == nil || len(b) < 4 || len(b) > p.maxBytes {
		return TokenAssemblyNone
	}
	if p.EvalSliceBytes(b) {
		return TokenAssemblySlice
	}
	if marks && p.EvalMarkedBytes(b) {
		return TokenAssemblyMarked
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

// EvalMarkedBytes evaluates marked-word assembly using the configured MarkedWordsPlan.
func (p *TokenAssemblyPlan) EvalMarkedBytes(b []byte) bool {
	if p == nil || p.marked.WordsPlan == nil || len(b) < 4 || len(b) > p.maxBytes {
		return false
	}
	var rx MarkedReader
	if rx.Reset(p.marked.WordsPlan) != nil {
		return false
	}
	v, err := rx.Feed(b, true)
	if err != nil {
		return false
	}
	if v.WrappedSize > 0 {
		w := v.Wrapped[:v.WrappedSize]
		if p.isMarkedStatus(w) || p.isMarkedOp(w) {
			return true
		}
	}
	if i := v.FirstMark; i >= 2 && i+3 < len(b) && b[i+1] == '|' && p.isMarkedStatus(sqlTrimScalar(b[:i])) {
		if taInFoldList(sqlTrimScalar(b[i+2:]), p.marked.PipeRightWords) {
			return true
		}
	}
	if v.Status != 0 || v.Count == 0 || v.Rows[v.Count-1].Mark == 0 {
		return false
	}
	changed := false
	for i := range v.Rows[:v.Count] {
		row := &v.Rows[i]
		marks := int(row.Words[0].Marks)
		if row.Nested && row.Count > 2 {
			marks += int(row.Words[2].Marks)
		}
		if !p.evalMarkedRow(row, v.Text[:v.Size], marks) {
			return false
		}
		changed = changed || marks > 0
	}
	return changed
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

func (p *TokenAssemblyPlan) evalMarkedRow(row *MarkedRow, buf []byte, marks int) bool {
	ms := &p.marked
	escape := row.Mark
	var w [12][]byte
	for i := 0; i < row.Count; i++ {
		sp := row.Words[i]
		w[i] = buf[sp.Start:sp.End]
	}
	prog, args := w[0], w[1:row.Count]
	if row.Nested && len(args) >= 2 {
		prog, args = args[1], args[2:]
	}
	if cmdID := p.nativeCmdID(prog); cmdID >= 0 {
		if cmdID == ms.ScriptCommandID && escape == '^' && marks >= 2 && len(args) == 2 && p.hasUnit(args[1], ms.UnitNativeNameBit) {
			for i := 0; i < len(ms.ScriptEngineFlags) && i < len(ms.ScriptEngineExts); i++ {
				if sqlEqFold(args[0], ms.ScriptEngineFlags[i]) && taHasAnySuffix(args[1], ms.ScriptEngineExts[i]) {
					return true
				}
			}
			return false
		}
		if p.matchNativeCmd(cmdID, args) {
			return true
		}
	}
	if marks == 0 {
		return false
	}
	if taInFoldList(prog, ms.DownloadWords) {
		return len(args) == 1 && p.remoteFile(args[0], nil)
	}
	if taInFoldList(prog, ms.ObjectWords) {
		if escape != 0x60 || marks < 2 || len(args) != 1 {
			return false
		}
		for _, typ := range ms.ObjectTypes {
			if taMarkedSymbol(args[0], typ) {
				return true
			}
		}
		return false
	}
	return p.matchVerbNoun(prog, args, marks)
}

func (p *TokenAssemblyPlan) matchNativeCmd(cmdID int, args [][]byte) bool {
	ms := &p.marked
	for i := range ms.Signatures {
		sig := &ms.Signatures[i]
		if sig.CommandID != cmdID || len(sig.Args) != len(args) {
			continue
		}
		ok := true
		for j := range sig.Args {
			if !p.matchArgCheck(&sig.Args[j], args[j]) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	if cmdID == ms.PowerShellCmdID {
		return p.matchPowerShell(args)
	}
	return p.matchSpecialCmd(cmdID, args)
}

func (p *TokenAssemblyPlan) matchArgCheck(chk *MarkedArgCheck, arg []byte) bool {
	ms := &p.marked
	switch chk.Kind {
	case MarkedArgAnyWord:
		return taInFoldList(arg, chk.Words)
	case MarkedArgUnitMask:
		return p.hasUnit(arg, chk.UnitMask) && (len(chk.Suffixes) == 0 || taHasAnySuffix(arg, chk.Suffixes))
	case MarkedArgPathMask:
		return p.hasPathAll(arg, chk.PathMask) && (len(chk.Suffixes) == 0 || taHasAnySuffix(arg, chk.Suffixes))
	case MarkedArgSuffixes:
		return taHasAnySuffix(arg, chk.Suffixes)
	case MarkedArgRemoteFile:
		return p.remoteFile(arg, chk.Suffixes)
	case MarkedArgRemoteOrStaged:
		return p.remoteFile(arg, chk.Suffixes) || p.hasPathAll(arg, chk.PathMask) && taHasAnySuffix(arg, chk.Suffixes)
	case MarkedArgRegistryRoot:
		return p.isRegistryRoot(arg)
	case MarkedArgRemoteOption:
		return p.remoteOption(arg, chk.Prefix, chk.Suffixes)
	case MarkedArgUnitOrRemoteOpt:
		return p.hasUnit(arg, chk.UnitMask) || p.remoteOption(arg, chk.Prefix, chk.Suffixes)
	case MarkedArgNonEmpty:
		return len(arg) > 0
	case MarkedArgPrefixUnit:
		return len(arg) > len(chk.Prefix) && lineSliceHasPrefixFold(arg, chk.Prefix) && p.hasUnit(arg, chk.UnitMask)
	case MarkedArgEqualKV:
		return lineSliceHasPrefixFold(arg, chk.Prefix) && bytes.IndexByte(arg, '=') > len(chk.Prefix)
	case MarkedArgCommaPair:
		lhs, rhs, ok := taTakeOperand(arg, ',')
		return ok && taHasAnySuffix(lhs, chk.Suffixes) && p.hasUnit(rhs, ms.UnitNativeNameBit)
	case MarkedArgBase64:
		if len(arg) < 8 || len(arg)%4 != 0 {
			return false
		}
		w := arg
		for i := 0; i < 2 && w[len(w)-1] == '='; i++ {
			w = w[:len(w)-1]
		}
		for _, c := range w {
			if !sqlIsAlpha(c) && !sqlIsDigit(c) && c != '+' && c != '/' {
				return false
			}
		}
		return true
	case MarkedArgGUID:
		return len(arg) == 38 && arg[0] == '{' && arg[37] == '}'
	}
	return false
}

func (p *TokenAssemblyPlan) matchPowerShell(args [][]byte) bool {
	ps := &p.marked.PowerShellSpec
	ms := &p.marked
	for len(args) > 2 {
		switch {
		case taInFoldList(args[0], ps.CommandFlags):
			return p.matchPowerShellAction(args[1:])
		case taInFoldList(args[0], ps.SkipFlags):
			args = args[1:]
		case taInFoldList(args[0], ps.SkipValFlags):
			if !p.hasUnit(args[1], ms.UnitNativeNameBit) {
				return false
			}
			args = args[2:]
		default:
			return false
		}
	}
	if len(args) != 2 {
		return false
	}
	op, w := args[0], args[1]
	switch {
	case ps.DNSVerb != "" && sqlEqFold(op, ps.DNSVerb):
		return taProbeName(w)
	case taInFoldList(op, ps.CommandFlags):
		name, operand := taProgramWord(w)
		if len(operand) > 0 {
			var pair [2][]byte
			pair[0], pair[1] = name, operand
			return p.matchPowerShellAction(pair[:])
		}
		return taInFoldList(w, ps.SingleCmdWords)
	case taInFoldList(op, ps.FileFlags):
		return taHasSuffixFold(w, ps.FileSuffix) && len(w) > len(ps.FileSuffix) &&
			p.hasUnit(w, ms.UnitNativePathBit|ms.UnitNativeNameBit)
	case taInFoldList(op, ps.EncodedFlags):
		return p.matchArgCheck(&MarkedArgCheck{Kind: MarkedArgBase64}, w)
	}
	return false
}

func (p *TokenAssemblyPlan) matchPowerShellAction(w [][]byte) bool {
	ps := &p.marked.PowerShellSpec
	ms := &p.marked
	switch len(w) {
	case 2:
		if ps.DNSVerb != "" && sqlEqFold(w[0], ps.DNSVerb) {
			return taProbeName(w[1])
		}
		if taInFoldList(w[0], ps.ListVerbs) {
			return taInFoldList(w[1], ps.ListEnvArgs)
		}
		return taInFoldList(w[0], ps.WmiVerbs) && ps.WmiPrefix != "" &&
			lineSliceHasPrefixFold(w[1], ps.WmiPrefix) && len(w[1]) > len(ps.WmiPrefix) &&
			p.hasUnit(w[1], ms.UnitNativeNameBit)
	case 5:
		return ps.TransferVerb != "" && sqlEqFold(w[0], ps.TransferVerb) &&
			sqlEqFold(w[1], ps.TransferSrcFlag) && p.remoteFile(w[2], nil) &&
			sqlEqFold(w[3], ps.TransferDstFlag) && p.hasUnit(w[4], ms.UnitNativePathBit)
	}
	return false
}

func (p *TokenAssemblyPlan) matchSpecialCmd(cmdID int, w [][]byte) bool {
	n := len(w)
	if n == 0 {
		return false
	}
	sp := &p.marked.SpecialArgCmds
	ms := &p.marked
	last := w[n-1]
	switch cmdID {
	case sp.ScriptCmdID:
		for _, x := range w[:n-1] {
			if len(x) < 3 || x[0] != '/' || x[1] != '/' {
				return false
			}
			if !(p.hasUnit(x[2:], ms.UnitNativeNameBit) ||
				len(x) > 4 && lineSliceHasPrefixFold(x, "//e:") && p.hasUnit(x[4:], ms.UnitNativeNameBit)) {
				return false
			}
		}
		return p.hasPathAll(last, ms.UnitNativePathBit|ms.UnitOpaqueBit) && taHasAnySuffix(last, sp.ScriptExts)
	case sp.InstallerCmdID:
		source := false
		for i := 0; i < n; i++ {
			if taInFoldList(w[i], sp.InstallerSrcs) {
				if source || i+1 >= n || !p.remoteFile(w[i+1], sp.InstallerExts) {
					return false
				}
				i++
				source = true
			} else if !taInFoldList(w[i], sp.InstallerFlags) {
				return false
			}
		}
		return source
	case sp.BitsCmdID:
		if n < 5 || !sqlEqFold(w[0], sp.BitsVerb) || !p.remoteFile(w[n-2], nil) ||
			!p.hasUnit(last, ms.UnitNativePathBit) || !taHasAnySuffix(last, sp.BitsExts) {
			return false
		}
		for i := 2; i < n-2; i++ {
			if sqlEqFold(w[i], sp.BitsPrioFlag) && i+1 < n-2 && p.hasUnit(w[i+1], ms.UnitNativeNameBit) {
				i++
				continue
			}
			if !sqlEqFold(w[i], sp.BitsDLFlag) {
				return false
			}
		}
		return true
	case sp.RegSrvCmdID:
		if !taHasSuffixFold(last, sp.RegSrvExt) {
			return false
		}
		source := p.hasUnit(last, ms.UnitNativePathBit)
		for _, x := range w[:n-1] {
			if p.remoteOption(x, sp.RegSrvOptPrefix, []string{sp.RegSrvOptExt}) {
				source = true
				continue
			}
			if !taInFoldList(x, sp.RegSrvFlags) {
				return false
			}
		}
		return source
	case sp.RunDllCmdID:
		dll, method, ok := taTakeOperand(w[0], ',')
		if !ok || !taHasSuffixFold(dll, sp.RunDllExt) || !p.hasUnit(method, ms.UnitNativeNameBit) {
			return false
		}
		if n == 1 {
			return p.hasPathAll(dll, ms.UnitNativePathBit|ms.UnitOpaqueBit)
		}
		if n == 2 {
			path, _, _ := taTakeOperand(w[1], ',')
			return (p.hasUnit(path, ms.UnitNativePathBit) && taHasSuffixFold(path, sp.RunDllInfExt)) || p.remoteFile(path, nil)
		}
		return n == 4 && p.hasUnit(w[1], ms.UnitDecimalBit) && p.hasUnit(w[2], ms.UnitNativePathBit) && p.hasUnit(w[3], ms.UnitNativeNameBit)
	case sp.InstallUtilID:
		return p.hasUnit(last, ms.UnitNativePathBit) && taHasAnySuffix(last, sp.InstallUtilExts) &&
			(n == 1 || sqlEqFold(w[n-2], sp.InstallUtilFlag))
	case sp.OdbcCmdID:
		return n == 3 && sqlEqFold(w[0], sp.OdbcFlagA) && sqlEqFold(w[1], sp.OdbcFlagAction) &&
			len(last) > 1 && last[len(last)-1] == '}' &&
			p.hasUnit(last[:len(last)-1], ms.UnitNativePathBit) && taHasSuffixFold(last[:len(last)-1], sp.OdbcExt)
	case sp.WizardCmdID:
		return n == 3 && sqlEqFold(w[0], sp.WizardVerb) && len(w[1]) == 38 && w[1][0] == '{' && w[1][37] == '}' &&
			p.hasUnit(last, ms.UnitNativePathBit) && taHasSuffixFold(last, sp.WizardExt)
	}
	return false
}

func (p *TokenAssemblyPlan) matchVerbNoun(word []byte, args [][]byte, marks int) bool {
	vn := &p.marked.VerbNoun
	verb, noun, compound := taTakeOperand(word, '-')
	if !compound {
		return marks >= 2 && len(args) == 0 && taInFoldList(word, vn.BareWords)
	}
	isZeroVerb := vn.ZeroArgVerb != "" && sqlEqFold(verb, vn.ZeroArgVerb)
	if len(args) == 0 {
		return marks >= 2 && (isZeroVerb && taInFoldList(noun, vn.ZeroArgNouns) ||
			vn.AltZeroVerb != "" && sqlEqFold(verb, vn.AltZeroVerb) && sqlEqFold(noun, vn.AltZeroNoun))
	}
	if vn.StartVerb != "" && sqlEqFold(verb, vn.StartVerb) && sqlEqFold(noun, vn.StartNoun) {
		return len(args) == 1 && p.hasUnit(args[0], vn.StartArgUnit)
	}
	if taInFoldList(args[0], vn.PathOptFlags) {
		args = args[1:]
	}
	if len(args) == 0 {
		return false
	}
	ms := &p.marked
	arg0OK := p.hasUnit(args[0], vn.PathArgUnit) ||
		(len(args[0]) > 2 && args[0][0] == '.' && args[0][1] == '/' && p.hasUnit(args[0][2:], ms.UnitNativeNameBit))
	if !arg0OK {
		return false
	}
	if vn.PathSingleVerb != "" && sqlEqFold(verb, vn.PathSingleVerb) && taInFoldList(noun, vn.PathSingleNouns) {
		return len(args) == 1
	}
	if vn.PathForceVerb != "" && sqlEqFold(verb, vn.PathForceVerb) && sqlEqFold(noun, vn.PathForceNoun) {
		return len(args) == 1 || len(args) == 2 && sqlEqFold(args[1], vn.PathForceFlag)
	}
	if taInFoldList(verb, vn.PathValueVerbs) && sqlEqFold(noun, vn.PathValueNoun) {
		return len(args) == 3 && sqlEqFold(args[1], vn.PathValueFlag) && p.hasUnit(args[2], vn.PathValueUnit)
	}
	return false
}

// --- Low-level helpers (zero-alloc) ---

func (p *TokenAssemblyPlan) isMarkedStatus(b []byte) bool {
	if p.marked.StatusClassifier == nil || len(b) < 2 || len(b) > 20 {
		return false
	}
	return p.marked.StatusClassifier.Classify(b)&p.marked.StatusMask != 0
}

func (p *TokenAssemblyPlan) isMarkedOp(b []byte) bool {
	if p.marked.OpClassifier == nil || len(b) == 0 || len(b) > 128 {
		return false
	}
	return p.marked.OpClassifier.Classify(b)&p.marked.OpMask != 0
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

func (p *TokenAssemblyPlan) nativeCmdID(b []byte) int {
	if p.marked.NativeClassifier == nil || len(b) < 2 || len(b) > 20 {
		return -1
	}
	m := p.marked.NativeClassifier.Classify(b)
	if m == 0 {
		return -1
	}
	return bits.TrailingZeros64(m)
}

func (p *TokenAssemblyPlan) hasUnit(w []byte, mask uint64) bool {
	if p.marked.UnitClassifier == nil || len(w) == 0 {
		return false
	}
	u := p.marked.UnitClassifier.Classify(w)
	if len(w) > 128 {
		u &^= p.marked.OpMask
	}
	return u&mask != 0
}

func (p *TokenAssemblyPlan) hasPathAll(w []byte, mask uint64) bool {
	if p.marked.UnitClassifier == nil || len(w) == 0 {
		return false
	}
	var u uint64
	if p.marked.UnitOpaque != nil {
		base, op := p.marked.UnitClassifier.ClassifyWithOpaque(w, p.marked.UnitOpaque, 0)
		u = base
		if op != 0 {
			u |= p.marked.UnitOpaqueBit
		}
	} else {
		u = p.marked.UnitClassifier.Classify(w)
	}
	return u&mask == mask
}

func (p *TokenAssemblyPlan) isRegistryRoot(w []byte) bool {
	root, rest, ok := taTakeOperand(w, '\\')
	if !ok || len(rest) == 0 || !p.hasPathAll(rest, p.marked.UnitKeyBit) {
		return false
	}
	return taInFoldList(root, p.marked.RegistryRoots)
}

func (p *TokenAssemblyPlan) remoteFile(w []byte, suffixes []string) bool {
	if len(w) < 9 || (!lineSliceHasPrefixFold(w, "http://") && !lineSliceHasPrefixFold(w, "https://")) {
		return false
	}
	rest, ok := taNetworkRef(w)
	if !ok && len(suffixes) > 0 {
		i := 7
		if w[4] == 's' || w[4] == 'S' {
			i++
		}
		host, _, slash := taTakeOperand(w[i:], '/')
		if slash && len(host) <= 63 && p.hasUnit(host, p.marked.UnitNativeNameBit) && bytes.IndexByte(host, '.') < 0 && host[len(host)-1] != '-' {
			rest, ok = w[i+len(host):], true
		}
	}
	if !ok || len(rest) < 2 || rest[0] != '/' {
		return false
	}
	i := 1
	for i < len(rest) && rest[i] != '?' && rest[i] != '#' {
		i++
	}
	return i > 1 && (len(suffixes) == 0 || taHasAnySuffix(rest[1:i], suffixes))
}

func (p *TokenAssemblyPlan) remoteOption(w []byte, prefix string, suffixes []string) bool {
	if !lineSliceHasPrefixFold(w, prefix) {
		return false
	}
	uri := w[len(prefix):]
	if len(uri) >= 2 && uri[0] == '"' && uri[len(uri)-1] == '"' {
		uri = uri[1 : len(uri)-1]
	}
	return p.remoteFile(uri, suffixes)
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

func taProbeName(b []byte) bool {
	shape := InspectAddress(b)
	return shape&AddressQualified != 0 && shape&AddressLetters != 0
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

func taMarkedSymbol(b []byte, name string) bool {
	for i := 0; i < len(name); i++ {
		if len(b) != 0 && b[0] == 0x60 && sqlIsAlpha(name[i]) {
			b = b[1:]
		}
		if len(b) == 0 || asciiLowerLUT[b[0]] != asciiLowerLUT[name[i]] {
			return false
		}
		b = b[1:]
	}
	return len(b) == 0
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

func taHasSuffixFold(w []byte, suf string) bool {
	return len(w) > len(suf) && sqlHasSuffixFold(w, suf)
}

func taHasAnySuffix(w []byte, suffixes []string) bool {
	for i := 0; i < len(suffixes); i++ {
		if taHasSuffixFold(w, suffixes[i]) {
			return true
		}
	}
	return false
}
