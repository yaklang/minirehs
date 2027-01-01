package ragel

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
	"testing"
)

func TestPacketKernelP0EquivalenceCompressionAndABI(t *testing.T) {
	m := MustCompileMachine(MachineSpec{
		Start: "key",
		States: States{
			"key": {
				On("=", "val", Link(1)),
				On(";\r\n", "key", Emit(1)),
				Otherwise("key", Take(1)),
				AtEnd(Emit(1)),
			},
			"val": {
				On(";", "key", Emit(2)),
				On("\r", "cr", Emit(2)),
				On("\n", "key", Emit(2)),
				Otherwise("val", Take(2)),
				AtEnd(Emit(2)),
			},
			"cr": {
				On("\n", "key"),
				Otherwise("key", Take(1)),
				AtEnd(),
			},
		},
	})
	fp, err := CompileFlow(FlowSchema{
		Sources: []FlowSource{{
			Kind: 1,
			Plan: m,
			Bindings: []FlowPort{
				{Role: 1, Next: 2, Part: 1},
				{Role: 2, Part: 2},
			},
		}},
		Bindings: []FlowBinding{
			{Part: 1, Role: 1},
			{Part: 2, Role: 2},
		},
	})
	if err != nil {
		t.Fatalf("CompileFlow: %v", err)
	}

	pk, err := CompilePacketKernel(fp, 1, PacketKernelOptions{
		DropPropertyRoles: []Role{3, 7, 15},
		EnableActions:     true,
	})
	if err != nil {
		t.Fatalf("CompilePacketKernel: %v", err)
	}
	st := pk.Stats()
	if st.States != len(m.rows) {
		t.Fatalf("states=%d want %d", st.States, len(m.rows))
	}
	if st.EqClasses <= 0 || st.EqClasses > 16 {
		t.Fatalf("unexpected eq classes=%d for 4-delimiter machine", st.EqClasses)
	}
	if st.TransBytes >= 16384 {
		t.Fatalf("compressed table too large: %d bytes", st.TransBytes)
	}

	mp := fp.sources[1].plan
	for s := range mp.rows {
		row := &mp.rows[s]
		for b := 0; b < 256; b++ {
			want := row.table[b]
			got := pk.LookupEdge(uint16(s), byte(b))
			if got != want {
				t.Fatalf("Go LookupEdge(s=%d, b=%d) = %d want %d", s, b, got, want)
			}
			if pk.HasNative() {
				ngot, ok := pk.lookupEdgeNative(uint16(s), byte(b))
				if !ok || ngot != want {
					t.Fatalf("C99 lookupEdgeNative(s=%d, b=%d) = (%d,%v) want %d", s, b, ngot, ok, want)
				}
			}
		}
	}
}

func makePKTestRoleLUT() [256]byte {
	var lut [256]byte
	for b := 0; b < 256; b++ {
		switch {
		case b >= '0' && b <= '9':
			lut[b] = 1
		case b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z':
			lut[b] = 2
		case b == ' ' || b == '\t' || b == '\r' || b == '\n':
			lut[b] = 3
		case b < 0x20 || b == 0x7f:
			lut[b] = 4
		case b >= 0x80:
			lut[b] = 5
		default:
			lut[b] = 0
		}
	}
	return lut
}

func makePKTestSurfaceSpec() *SurfaceSpec {
	s := &SurfaceSpec{
		CheckUTF8:        true,
		Syntax:           true,
		Quotes:           "\"'`",
		Pairs:            "()[]{}<>",
		Escape:           '\\',
		LineOpen:         "//",
		BlockOpen:        "/*",
		BlockClose:       "*/",
		LineEnd:          '\n',
		ExceptBeforeLine: ':',
		Infix:            '\'',
		Prefixes:         "bfrBuU",
	}
	s.Trim[' '] = true
	s.Trim['\t'] = true
	return s
}

func makePKTestExprSpec(maxDepth int) *ExpressionSpec {
	return &ExpressionSpec{
		Prefix: []Operator{
			{Text: "-", Operation: Negative, Precedence: 6, RightAssociative: true},
			{Text: "+", Operation: Positive, Precedence: 6, RightAssociative: true},
		},
		Infix: []Operator{
			{Text: "==", Operation: Equal, Precedence: 1},
			{Text: "<", Operation: Less, Precedence: 2},
			{Text: "+", Operation: Add, Precedence: 3},
			{Text: "-", Operation: Subtract, Precedence: 3},
			{Text: "*", Operation: Times, Precedence: 4},
			{Text: "/", Operation: Divide, Precedence: 4},
		},
		Group:        "()",
		Exponent:     "eE",
		Decimal:      '.',
		Argument:     ',',
		HexPrefix:    "xX",
		Gaps:         GapSpace | GapLine | GapComment,
		MaxDepth:     maxDepth,
		OverflowOnly: true,
	}
}

func makePKRecordMachine(valProg *GrammarPlan) *MachinePlan {
	return MustCompileMachine(MachineSpec{
		Start: "key",
		States: States{
			"key": {
				On("=", "val", Link(1)),
				On("\r", "cr", Emit(1)),
				On("\n", "key", Emit(1)),
				Otherwise("key", Take(1)),
				AtEnd(Emit(1)),
			},
			"val": {
				On("\r", "cr", Emit(2)),
				On("\n", "key", Emit(2)),
				Otherwise("val", Take(2)),
				AtEnd(Emit(2)),
			},
			"cr": {
				On("\n", "key"),
				Otherwise("key", Take(1)),
				AtEnd(),
			},
		},
		Programs: []FieldProgram{
			{Role: 2, Plan: valProg},
		},
	})
}

func makePKTestPartPlan(t *testing.T) *PartitionPlan {
	t.Helper()
	pp, err := CompilePartitions(PartitionSpec{
		Surface:      *makePKTestSurfaceSpec(),
		Target:       1024,
		WideTarget:   2048,
		WideAfter:    2048,
		Short:        64,
		MaxParts:     32,
		ParagraphMin: 16,
		SafePrefix:   16,
		Backtrack:    16,
		MinRun:       3,
		MaxIndent:    4,
		Fence:        "`~",
		Indent:       " \t",
		Padding:      " \t",
		Whitespace:   " \t\r\n",
		Open:         "<pre",
		Close:        "</pre>",
		AfterOpen:    " >\t\r\n",
		Separator:    '\n',
		CR:           '\r',
		Statement:    ';',
	})
	if err != nil {
		t.Fatalf("CompilePartitions: %v", err)
	}
	return pp
}

func makePKPropProg(t *testing.T, keys []PropertyKey) *PropertyProgram {
	t.Helper()
	pp, err := CompilePropertyPlan(PropertySpec{
		Assign:    '=',
		End:       '\n',
		Tail:      '\r',
		Trim:      " \t",
		NameBytes: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
		Keys:      keys,
	})
	if err != nil {
		t.Fatalf("CompilePropertyPlan: %v", err)
	}
	prog, err := pp.Bind(nil)
	if err != nil {
		t.Fatalf("PropertyPlan.Bind: %v", err)
	}
	return prog
}

func disableNativeKernel(fp *FlowPlan, kind FlowKind) {
	if fp != nil && int(kind) < len(fp.sources) && fp.sources[kind] != nil {
		fp.sources[kind].kernelCache = nil
	}
}

type pkCapturedField struct {
	part      FlowPart
	role      Role
	propRole  Role
	rawStart  int
	rawEnd    int
	status    GrammarStatus
	rawStatus GrammarStatus
	mask      [4]uint64
	winKnown  bool
	win       SyntaxWindow
	unclosed  bool
	imbalance int
	validUTF8 bool
	hasAct    bool
	actBytes  int
	actMask   [4]uint64
	actFlags  [FlagWords]uint64
	actEnt    uint64
	actMinW   uint64
	actMaxW   uint64
	actSketch [12]uint32
	actHead   [6]uint16
	actTail   [6]uint16
	actTrans  [36]uint16
	actDigits int
	actUppers int
	actLowers int
	actHex    int
	actVowels int
	actWeird  int
	actCtrls  int
	actHigh   int
	actB64Len int
}

func collectFlowFields(t *testing.T, fp *FlowPlan, kind FlowKind, raw []byte, chunkMode int, seed int64, flagCheck []FlagID) []pkCapturedField {
	t.Helper()
	var out []pkCapturedField
	var cur FlowCursor
	sink := flowSinkFunc(func(o FlowOutput) {
		id := o.Identity()
		f := o.Facts()
		rv := f.Raw
		cf := pkCapturedField{
			part:      id.Part,
			role:      f.Role,
			propRole:  id.Property.Role,
			rawStart:  f.RawStart,
			rawEnd:    f.RawEnd,
			status:    f.Status,
			rawStatus: rv.Status,
			mask:      rv.Mask,
			winKnown:  rv.Surface.WindowKnown,
			win:       rv.Surface.Window,
			unclosed:  rv.Surface.Unclosed,
			imbalance: rv.Surface.Imbalance,
			validUTF8: rv.Surface.ValidUTF8,
		}
		if a, ok := o.Actions(); ok {
			cf.hasAct = true
			res := a.Results()
			for _, fid := range flagCheck {
				if res.Flag(TrackRaw, fid) {
					cf.actFlags[fid>>6] |= 1 << (fid & 63)
				}
			}
			if ent, okE := a.HistogramEntropy(); okE {
				cf.actEnt = math.Float64bits(ent)
			}
			if st, okSt := a.StatisticsPtr(); okSt {
				cf.actBytes = st.BytesTotal
				cf.actMask = st.RawByteMask
				cf.actMinW = math.Float64bits(st.MinWinEntropy)
				cf.actMaxW = math.Float64bits(st.MaxWinEntropy)
				for j := 0; j < 6; j++ {
					cf.actHead[j] = uint16(st.HeadRoles[j])
					cf.actTail[j] = uint16(st.TailRoles[j])
				}
				for j := 0; j < 36; j++ {
					cf.actTrans[j] = uint16(st.Trans[j])
				}
				cf.actDigits = st.Digits
				cf.actUppers = st.Uppers
				cf.actLowers = st.Lowers
				cf.actHex = st.HexChars
				cf.actVowels = st.Vowels
				cf.actWeird = st.WeirdSpaces
				cf.actCtrls = st.Ctrls
				cf.actHigh = st.HighBytes
				cf.actB64Len = st.B64Len
				var sk [12]float32
				if dsk := a.DeferredSketch(); !dsk.Write(&sk, false) {
					sk = st.RawSketch12
				}
				for j := 0; j < 12; j++ {
					cf.actSketch[j] = math.Float32bits(sk[j])
				}
			}
		}
		out = append(out, cf)
	})
	if err := cur.Reset(fp, kind, 0, sink); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	rng := rand.New(rand.NewSource(seed))
	if len(raw) == 0 {
		if _, err := cur.Feed(nil, true); err != nil {
			t.Fatalf("Feed empty: %v", err)
		}
		return out
	}
	for pos := 0; pos < len(raw); {
		step := len(raw)
		switch chunkMode {
		case 1:
			step = 1
		case 2:
			step = 1 + rng.Intn(13)
		}
		end := min(pos+step, len(raw))
		if _, err := cur.Feed(raw[pos:end], end == len(raw)); err != nil {
			t.Fatalf("Feed(%d..%d): %v", pos, end, err)
		}
		pos = end
	}
	return out
}

func assertCapturedFieldsEqual(t *testing.T, label string, got, want []pkCapturedField) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: field count=%d want %d", label, len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.part != w.part || g.role != w.role || g.propRole != w.propRole ||
			g.rawStart != w.rawStart || g.rawEnd != w.rawEnd ||
			g.status != w.status || g.rawStatus != w.rawStatus {
			t.Fatalf("%s field[%d] header mismatch: got=%+v want=%+v", label, i, g, w)
		}
		if g.mask != w.mask || g.winKnown != w.winKnown || g.win != w.win ||
			g.unclosed != w.unclosed || g.imbalance != w.imbalance || g.validUTF8 != w.validUTF8 {
			t.Fatalf("%s field[%d] surface mismatch:\n got=(mask=%x winKnown=%v win=%+v unclosed=%v imb=%d utf8=%v)\nwant=(mask=%x winKnown=%v win=%+v unclosed=%v imb=%d utf8=%v)",
				label, i, g.mask, g.winKnown, g.win, g.unclosed, g.imbalance, g.validUTF8,
				w.mask, w.winKnown, w.win, w.unclosed, w.imbalance, w.validUTF8)
		}
		if g.hasAct != w.hasAct {
			t.Fatalf("%s field[%d] hasAct=%v want %v", label, i, g.hasAct, w.hasAct)
		}
		if g.hasAct {
			if g.actBytes != w.actBytes || g.actMask != w.actMask || g.actFlags != w.actFlags ||
				g.actEnt != w.actEnt || g.actMinW != w.actMinW || g.actMaxW != w.actMaxW ||
				g.actSketch != w.actSketch || g.actHead != w.actHead || g.actTail != w.actTail ||
				g.actTrans != w.actTrans || g.actDigits != w.actDigits || g.actUppers != w.actUppers ||
				g.actLowers != w.actLowers || g.actHex != w.actHex || g.actVowels != w.actVowels ||
				g.actWeird != w.actWeird || g.actCtrls != w.actCtrls || g.actHigh != w.actHigh ||
				g.actB64Len != w.actB64Len {
				t.Fatalf("%s field[%d] action mismatch:\n got=(bytes=%d mask=%x flags=%x ent=%x minW=%x maxW=%x b64=%d head=%v tail=%v d=%d u=%d l=%d h=%d v=%d ws=%d ct=%d hi=%d)\nwant=(bytes=%d mask=%x flags=%x ent=%x minW=%x maxW=%x b64=%d head=%v tail=%v d=%d u=%d l=%d h=%d v=%d ws=%d ct=%d hi=%d)",
					label, i,
					g.actBytes, g.actMask, g.actFlags[0], g.actEnt, g.actMinW, g.actMaxW, g.actB64Len, g.actHead, g.actTail,
					g.actDigits, g.actUppers, g.actLowers, g.actHex, g.actVowels, g.actWeird, g.actCtrls, g.actHigh,
					w.actBytes, w.actMask, w.actFlags[0], w.actEnt, w.actMinW, w.actMaxW, w.actB64Len, w.actHead, w.actTail,
					w.actDigits, w.actUppers, w.actLowers, w.actHex, w.actVowels, w.actWeird, w.actCtrls, w.actHigh)
			}
		}
	}
}

// TestPacketKernelSurfaceLeanQuoteEscapeAndWindow32Parity validates exact parity
// between PacketKernel C99 lean surface evaluation (32-byte fused NEON window
// path, 16-byte quote/bracket/escape bitmask loop, comment/infix fallback, and
// SIMD UTF-8 validation) and the pure-Go FlowCursor across all boundary lengths
// and adversarial quoting, escaping, commenting, and UTF-8 alignments.
func TestPacketKernelSurfaceLeanQuoteEscapeAndWindow32Parity(t *testing.T) {
	b := NewBuilder()
	fHit := b.Flag("hit")
	b.RuleFlag(fHit, b.LitI("sentinel"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("compile prog: %v", err)
	}
	lut := makePKTestRoleLUT()
	partPlan := makePKTestPartPlan(t)
	actPlan, err := CompileFlowActions(prog, FlowActionSpec{
		Options: StreamOptions{
			CollectMorphology: true,
			RoleLUT:           &lut,
			MinC99Bytes:       1,
		},
		Partitions:       partPlan,
		MaxBytes:         4096,
		HistogramEntropy: true,
	})
	if err != nil {
		t.Fatalf("CompileFlowActions: %v", err)
	}
	valProg, err := CompileSchema(Schema{
		Surface: makePKTestSurfaceSpec(),
	})
	if err != nil {
		t.Fatalf("CompileSchema: %v", err)
	}
	propProg := makePKPropProg(t, []PropertyKey{{Name: "p", Role: 10}})
	buildFlow := func() *FlowPlan {
		m := makePKRecordMachine(valProg)
		fp, err := CompileFlow(FlowSchema{
			Sources: []FlowSource{{
				Kind: 1,
				Plan: m,
				Bindings: []FlowPort{
					{Role: 1, Next: 2, Part: 1, Properties: propProg},
					{Role: 2, Part: 2},
				},
			}},
			Bindings: []FlowBinding{
				{Part: 1, Role: 1},
				{Part: 2, Role: 2, Effective: true, EffectiveOnly: true, Actions: actPlan},
			},
			Kernel: &PacketKernelOptions{EnableActions: true},
		})
		if err != nil {
			t.Fatalf("CompileFlow: %v", err)
		}
		return fp
	}
	fpKernel := buildFlow()
	fpGo := buildFlow()
	disableNativeKernel(fpGo, 1)

	var vals []string
	// Sweep exact window & vector boundaries 0..100 + larger sizes.
	for _, n := range []int{0, 1, 7, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 79, 80, 95, 96, 97, 127, 128, 129, 256} {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			switch i % 11 {
			case 0:
				sb.WriteByte('(')
			case 3:
				sb.WriteByte(')')
			case 5:
				sb.WriteByte(',')
			case 7:
				sb.WriteByte(' ')
			default:
				sb.WriteByte(byte('a' + (i % 26)))
			}
		}
		vals = append(vals, sb.String())
	}
	// Quote, escape, bracket, comment, and infix corner cases.
	vals = append(vals,
		`""`,
		`"a\"b"`,
		`"a\\"`,
		`"a\\\"b"`,
		`"a\xb"`,
		`"a(b)c"`,
		`{"k":"v","arr":[1,2,3],"nest":{"x":"(y)"}}`,
		`{"k":"escaped \"quote\" and \\ slash","u":"a://b/c"}`,
		`"unclosed_trailing_escape\`,
		`"unclosed_after_double_escape\\`,
		`a"b(c)d"e)f`,
		`don't(x) and can't(y)`,
		`b'raw_prefix_quote(x)'`,
		`prefix // (unbalanced_line_comment`,
		"prefix // (unbalanced\n)after_line",
		`prefix /* (unbalanced_block */ [ok]`,
		`prefix /* unclosed_block (`,
		`scheme://host/path/(balanced) and //comment(`,
		// Cross-16B-lane escape: backslash at byte 15, quote at byte 16.
		`"`+strings.Repeat("a", 14)+`\"`+strings.Repeat("b", 16)+`"`,
		// Cross-16B-lane double backslash at bytes 14..15, closing quote at byte 16.
		`"`+strings.Repeat("a", 13)+`\\"`+`(unbalanced`+strings.Repeat("z", 20),
		// Cross-16B-lane triple backslash at bytes 14..16, escaped quote at byte 17.
		`"`+strings.Repeat("a", 13)+`\\\"`+strings.Repeat("c", 20)+`"`,
		// Syntax-free long ASCII (>96B) and mixed syntax-dense + sparse 32B chunks.
		strings.Repeat("abcdefghij012345", 8),
		strings.Repeat("a", 32)+strings.Repeat("!@#$%^&*()", 4)+strings.Repeat("b", 32),
	)
	// UTF-8 valid & invalid sequences at every alignment 0..15.
	utf8Payloads := []string{
		"\xc3\xa9",         // valid 2-byte
		"\xe4\xb8\xad",     // valid 3-byte
		"\xf0\x9f\x98\x80", // valid 4-byte
		"\xc0\xaf",         // overlong 2-byte (invalid)
		"\xed\xa0\x80",     // surrogate (invalid)
		"\x80",             // stray continuation (invalid)
		"\xe4\xb8",         // truncated 3-byte (invalid)
		"\xf4\x90\x80\x80", // > U+10FFFF (invalid)
	}
	for align := 0; align < 16; align++ {
		pad := strings.Repeat("x", align)
		for _, u := range utf8Payloads {
			vals = append(vals, pad+u+strings.Repeat("y", 20))
			vals = append(vals, pad+u)
		}
	}

	var pkt strings.Builder
	for _, v := range vals {
		// Ensure no raw CR/LF inside single-line test values except dedicated newline cases.
		if strings.ContainsAny(v, "\r\n") {
			continue
		}
		pkt.WriteString("p=")
		pkt.WriteString(v)
		pkt.WriteString("\r\n")
	}
	raw := []byte(pkt.String())
	gotK := collectFlowFields(t, fpKernel, 1, raw, 0, 1, []FlagID{fHit})
	wantGo := collectFlowFields(t, fpGo, 1, raw, 0, 1, []FlagID{fHit})
	assertCapturedFieldsEqual(t, "surface_lean_kernel_vs_go", gotK, wantGo)

	// Also verify chunked streaming matches single-chunk.
	gotChunk := collectFlowFields(t, fpKernel, 1, raw, 2, 77, []FlagID{fHit})
	assertCapturedFieldsEqual(t, "surface_lean_chunked_vs_go", gotChunk, wantGo)
}

// TestPacketKernelExpressionOverflowSoundness verifies that pk_expr_may_overflow
// never misses an expression stack/depth overflow, including prefix/infix +/-
// (fast_cls==4), hex/exponent literals, and nested grouping fences with full
// precedence ladders (fast_cls==5).
func TestPacketKernelExpressionOverflowSoundness(t *testing.T) {
	b := NewBuilder()
	fHit := b.Flag("hit")
	b.RuleFlag(fHit, b.LitI("sentinel"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("compile prog: %v", err)
	}
	lut := makePKTestRoleLUT()
	actPlan, err := CompileFlowActions(prog, FlowActionSpec{
		Options:  StreamOptions{CollectMorphology: true, RoleLUT: &lut, MinC99Bytes: 1},
		MaxBytes: 4096,
	})
	if err != nil {
		t.Fatalf("CompileFlowActions: %v", err)
	}
	valProg, err := CompileSchema(Schema{
		Surface:    makePKTestSurfaceSpec(),
		Expression: makePKTestExprSpec(8),
	})
	if err != nil {
		t.Fatalf("CompileSchema: %v", err)
	}
	propProg := makePKPropProg(t, []PropertyKey{{Name: "e", Role: 10}})
	buildFlow := func() *FlowPlan {
		m := makePKRecordMachine(valProg)
		fp, err := CompileFlow(FlowSchema{
			Sources: []FlowSource{{
				Kind:     1,
				Plan:     m,
				Bindings: []FlowPort{{Role: 1, Next: 2, Part: 1, Properties: propProg}, {Role: 2, Part: 2}},
			}},
			Bindings: []FlowBinding{
				{Part: 1, Role: 1},
				{Part: 2, Role: 2, Actions: actPlan},
			},
			Kernel: &PacketKernelOptions{EnableActions: true},
		})
		if err != nil {
			t.Fatalf("CompileFlow: %v", err)
		}
		return fp
	}
	fpKernel := buildFlow()
	fpGo := buildFlow()
	disableNativeKernel(fpGo, 1)

	exprs := []string{
		"plain_token_without_ops",
		"a-b-c-d-e-f-g-h-i-j-k",
		"---a+++b---c",
		"0x-1+1e-5-2E+3",
		"a==b<c+d*(a==b<c+d*(a))",
		"((((((((a))))))))",
		"((((a+b*(c-d))))+((((e+f*(g-h)))))",
		"a==b<c+d*g",
		`"a==b<c+d*(a==b<c+d*(a))"`,
		`scheme://a-b-c-d-e-f + 1`,
		`x // a==b<c+d*(a==b<c+d*(a))`,
		`a + - + - + - + - + - + x`,
	}
	var pkt strings.Builder
	for _, ex := range exprs {
		pkt.WriteString("e=")
		pkt.WriteString(ex)
		pkt.WriteString("\r\n")
	}
	raw := []byte(pkt.String())
	gotK := collectFlowFields(t, fpKernel, 1, raw, 0, 1, []FlagID{fHit})
	wantGo := collectFlowFields(t, fpGo, 1, raw, 0, 1, []FlagID{fHit})
	assertCapturedFieldsEqual(t, "expr_overflow_kernel_vs_go", gotK, wantGo)
}

// TestPacketKernelBase64Win24MorphAndNarrowingParity tests direct C99 vs pure-Go
// bit-exact parity across ragel_b64_fast32, ragel_win24_run/strided, morph_block.h
// tail loop, ragel_c_collect_narrowing NEON fast path, AC_GROUP_TRIM, and AC_GROUP_RDFA.
func TestPacketKernelBase64Win24MorphAndNarrowingParity(t *testing.T) {
	b := NewBuilder()
	fTrim := b.Flag("trim_eof")
	fRdfa := b.Flag("rdfa_hit")
	fLit := b.Flag("plain_lit")

	// Restarted non-autostart DFA (AC_GROUP_RDFA).
	rdfa := b.DefineParallelDFA("restarted_dfa", false, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("s1")
		d.OnByte(s0, ':', s1)
		d.OnDefault(s0, DeadDFAState)
		d.OnSet(s1, "0123456789", DeadDFAState, EffectSetFlag(fRdfa))
		d.OnDefault(s1, DeadDFAState)
	})
	b.RuleRestartDFA(rdfa, b.LitI("tag"))
	b.TrimSuffixFlag(true, fTrim, "endmark")
	b.RuleFlag(fLit, b.LitI("needle"))

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	narrMask, err := CompileLiteralMask([]LiteralBit{
		{Bit: 0, Text: "<tag"},
		{Bit: 1, Text: "tag>"},
	})
	if err != nil {
		t.Fatalf("CompileLiteralMask: %v", err)
	}
	lut := makePKTestRoleLUT()
	baseOpts := StreamOptions{
		EnableInlineDecode:  true,
		CollectMorphology:   true,
		EnableSketch12:      true,
		EnableBase64Peek:    true,
		EnableWindowEntropy: true,
		NarrowingMask:       narrMask,
		RoleLUT:             &lut,
	}
	optsC99 := baseOpts
	optsC99.MinC99Bytes = 1
	optsGo := baseOpts
	optsGo.MinC99Bytes = 1 << 30

	var inputs [][]byte
	// 1. Base64 lengths & 32-bit block positions (ragel_b64_fast32).
	b64Alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for _, n := range []int{11, 12, 15, 16, 23, 24, 31, 32, 33, 47, 48, 63, 64, 65, 96} {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			sb.WriteByte(b64Alphabet[(i*7+3)%len(b64Alphabet)])
		}
		inputs = append(inputs, []byte(sb.String()))
		inputs = append(inputs, []byte(sb.String()+"="))
		inputs = append(inputs, []byte(sb.String()+"=="))
	}
	for shift := 0; shift < 32; shift++ {
		s := strings.Repeat("!", shift) + "YWJjZGVmZ2hpamtsbW5vcHFy" + strings.Repeat("!", 32-shift)
		inputs = append(inputs, []byte(s))
	}
	// 2. Morphology lengths 0..70 with all byte classes, weird spaces, ctrls, high bytes.
	mixed := "AbCdEf0123456789 \t\n\v\f\r\x01\x1f\x7f\x80\xff'\"`()[]{}<>-./\\:;,!?@#$%^&*"
	for n := 0; n <= 70; n++ {
		buf := make([]byte, n)
		for i := 0; i < n; i++ {
			buf[i] = mixed[(i*5+n)%len(mixed)]
		}
		inputs = append(inputs, buf)
	}
	// 3. Narrowing NEON vs Go: plain runs 0..64, tabs/newlines, named vs numeric entities, %u/\u, fullwidth UTF-8.
	for _, padLen := range []int{0, 15, 16, 31, 32, 33, 48, 64} {
		pad := strings.Repeat("a", padLen)
		inputs = append(inputs,
			[]byte(pad+"\t\n\r"+pad),
			[]byte(pad+"&amp;plain_named_entity"+pad),
			[]byte(pad+"&#60;tag&#x3e;"+pad),
			[]byte(pad+"%u003ctag%u003e"+pad),
			[]byte(pad+`\u003ctag\u003e`+pad),
			[]byte(pad+"\xef\xbc\x9ctag\xef\xbc\x9e"+pad),
		)
	}
	// 4. AC_GROUP_TRIM & AC_GROUP_RDFA (surviving vs dying, EOF vs mid-field).
	inputs = append(inputs,
		[]byte("prefix endmark   \t"),
		[]byte("prefix endmark middle"),
		[]byte("tag:9 trailing needle"),
		[]byte("tag:x not_digit"),
		[]byte("tag! mismatch"),
		[]byte(strings.Repeat("0123456789abcdefABCDEF_- ", 80)+"tag:5 endmark  "),
	)

	scC99, err := prog.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch c99: %v", err)
	}
	scGo, err := prog.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch go: %v", err)
	}

	for ci, in := range inputs {
		if _, err := prog.ScanStream(in, 0, optsC99, scC99); err != nil {
			t.Fatalf("case %d c99: %v", ci, err)
		}
		if _, err := prog.ScanStream(in, 0, optsGo, scGo); err != nil {
			t.Fatalf("case %d go: %v", ci, err)
		}
		actC99 := scC99.Actions()
		actGo := scGo.Actions()
		for _, fl := range []FlagID{fTrim, fRdfa, fLit} {
			if actC99.Flag(TrackRaw, fl) != actGo.Flag(TrackRaw, fl) {
				t.Fatalf("case %d flag %d mismatch: c99=%v go=%v (len=%d)",
					ci, fl, actC99.Flag(TrackRaw, fl), actGo.Flag(TrackRaw, fl), len(in))
			}
		}
		a, bSt := &scC99.Stats, &scGo.Stats
		if a.BytesTotal != bSt.BytesTotal || a.RawByteMask != bSt.RawByteMask ||
			a.B64Len != bSt.B64Len ||
			math.Float64bits(a.MinWinEntropy) != math.Float64bits(bSt.MinWinEntropy) ||
			math.Float64bits(a.MaxWinEntropy) != math.Float64bits(bSt.MaxWinEntropy) ||
			a.HeadRoles != bSt.HeadRoles || a.TailRoles != bSt.TailRoles || a.Trans != bSt.Trans ||
			a.RepeatAdj != bSt.RepeatAdj || a.PeriodicAdj != bSt.PeriodicAdj ||
			a.TokenSwitches != bSt.TokenSwitches || a.CaseFlips != bSt.CaseFlips ||
			a.AlphaAdj != bSt.AlphaAdj || a.RawMaxBracketNest != bSt.RawMaxBracketNest ||
			a.RawBracketImb != bSt.RawBracketImb ||
			a.Narrowing != bSt.Narrowing || a.RawSketch12 != bSt.RawSketch12 {
			t.Fatalf("case %d (len=%d) stats mismatch:\n c99=(b64=%d minW=%x maxW=%x narr=%+v rep=%d per=%d sw=%d cf=%d aa=%d nest=%d imb=%d)\n  go=(b64=%d minW=%x maxW=%x narr=%+v rep=%d per=%d sw=%d cf=%d aa=%d nest=%d imb=%d)",
				ci, len(in),
				a.B64Len, math.Float64bits(a.MinWinEntropy), math.Float64bits(a.MaxWinEntropy), a.Narrowing,
				a.RepeatAdj, a.PeriodicAdj, a.TokenSwitches, a.CaseFlips, a.AlphaAdj, a.RawMaxBracketNest, a.RawBracketImb,
				bSt.B64Len, math.Float64bits(bSt.MinWinEntropy), math.Float64bits(bSt.MaxWinEntropy), bSt.Narrowing,
				bSt.RepeatAdj, bSt.PeriodicAdj, bSt.TokenSwitches, bSt.CaseFlips, bSt.AlphaAdj, bSt.RawMaxBracketNest, bSt.RawBracketImb)
		}
	}
}

type pkTestFastSink struct {
	cur       *FlowCursor
	flagCheck []FlagID
	records   []pkCapturedField
	fastHits  int
	dropHits  int
	zeroHits  int
	sketchRef int
}

func (s *pkTestFastSink) FastFieldMode() bool { return true }

func (s *pkTestFastSink) CommitWire(id FastFieldID, role Role, rawStart, rawEnd int, exact uint16, status GrammarStatus) {
	s.fastHits++
	s.records = append(s.records, pkCapturedField{
		part: id.Part, role: role, propRole: id.PropRole,
		rawStart: rawStart, rawEnd: rawEnd, status: status,
	})
}

func (s *pkTestFastSink) CommitEmpty(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, status GrammarStatus, hasItem bool) {
	s.fastHits++
	s.records = append(s.records, pkCapturedField{
		part: id.Part, role: role, propRole: id.PropRole,
		rawStart: rawStart, rawEnd: rawEnd, status: status,
	})
}

func (s *pkTestFastSink) CommitConstant(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, exact uint16, status GrammarStatus, hasItem bool) bool {
	return false
}

func (s *pkTestFastSink) CommitDropped(id FastFieldID, rawStart, rawEnd int, stats *CompactZeroStats) bool {
	s.fastHits++
	s.dropHits++
	cf := pkCapturedField{
		part: id.Part, role: 2, propRole: id.PropRole,
		rawStart: rawStart, rawEnd: rawEnd,
		hasAct:   true,
		actBytes: stats.BytesTotal,
		actMask:  stats.RawByteMask,
	}
	for _, fid := range s.flagCheck {
		if stats.Flag(fid) {
			cf.actFlags[fid>>6] |= 1 << (fid & 63)
		}
	}
	s.records = append(s.records, cf)
	return true
}

func (s *pkTestFastSink) CommitScalar(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, v *ViewFacts, sketch DeferredSketch12) bool {
	return false
}

func (s *pkTestFastSink) CommitZeroAction(id FastFieldID, role Role, rawStart, rawEnd int, view GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, unclosed bool, imbalance int, win SyntaxWindow, stats *CompactZeroStats) bool {
	s.fastHits++
	s.zeroHits++
	cf := pkCapturedField{
		part: id.Part, role: role, propRole: id.PropRole,
		rawStart: rawStart, rawEnd: rawEnd,
		mask:      stats.RawByteMask,
		winKnown:  true,
		win:       win,
		unclosed:  unclosed,
		imbalance: imbalance,
		validUTF8: stats.ValidUTF8,
		hasAct:    true,
		actBytes:  stats.BytesTotal,
		actMask:   stats.RawByteMask,
		actEnt:    math.Float64bits(stats.Entropy),
		actMinW:   math.Float64bits(stats.MinWinEntropy),
		actMaxW:   math.Float64bits(stats.MaxWinEntropy),
		actHead:   *stats.HeadRoles,
		actTail:   *stats.TailRoles,
		actTrans:  *stats.Trans,
		actDigits: stats.Digits,
		actUppers: stats.Uppers,
		actLowers: stats.Lowers,
		actHex:    stats.HexChars,
		actVowels: stats.Vowels,
		actWeird:  stats.WeirdSpaces,
		actCtrls:  stats.Ctrls,
		actHigh:   stats.HighBytes,
	}
	for _, fid := range s.flagCheck {
		if stats.Flag(fid) {
			cf.actFlags[fid>>6] |= 1 << (fid & 63)
		}
	}
	var sk [12]float32
	if stats.Sketch.Matches(false) {
		stats.Sketch.Write(&sk, false)
		if off, nw, pk := stats.Sketch.KeyRef(); nw > 0 && s.cur != nil {
			var sk2 [12]float32
			resolved := s.cur.ResolveDeferredSketch(off, nw, pk)
			if resolved.Write(&sk2, false) && sk2 == sk {
				s.sketchRef++
			}
		}
	} else if stats.RawSketch12 != nil {
		sk = *stats.RawSketch12
	}
	for j := 0; j < 12; j++ {
		cf.actSketch[j] = math.Float32bits(sk[j])
	}
	s.records = append(s.records, cf)
	return true
}

func (s *pkTestFastSink) CommitField(o FlowOutput) {
	id := o.Identity()
	f := o.Facts()
	rv := f.Raw
	cf := pkCapturedField{
		part:      id.Part,
		role:      f.Role,
		propRole:  id.Property.Role,
		rawStart:  f.RawStart,
		rawEnd:    f.RawEnd,
		status:    f.Status,
		rawStatus: rv.Status,
		mask:      rv.Mask,
		winKnown:  rv.Surface.WindowKnown,
		win:       rv.Surface.Window,
		unclosed:  rv.Surface.Unclosed,
		imbalance: rv.Surface.Imbalance,
		validUTF8: rv.Surface.ValidUTF8,
	}
	if a, ok := o.Actions(); ok {
		cf.hasAct = true
		res := a.Results()
		for _, fid := range s.flagCheck {
			if res.Flag(TrackRaw, fid) {
				cf.actFlags[fid>>6] |= 1 << (fid & 63)
			}
		}
		if ent, okE := a.HistogramEntropy(); okE {
			cf.actEnt = math.Float64bits(ent)
		}
		if st, okSt := a.StatisticsPtr(); okSt {
			cf.actBytes = st.BytesTotal
			cf.actMask = st.RawByteMask
			cf.actMinW = math.Float64bits(st.MinWinEntropy)
			cf.actMaxW = math.Float64bits(st.MaxWinEntropy)
			for j := 0; j < 6; j++ {
				cf.actHead[j] = uint16(st.HeadRoles[j])
				cf.actTail[j] = uint16(st.TailRoles[j])
			}
			for j := 0; j < 36; j++ {
				cf.actTrans[j] = uint16(st.Trans[j])
			}
			cf.actDigits = st.Digits
			cf.actUppers = st.Uppers
			cf.actLowers = st.Lowers
			cf.actHex = st.HexChars
			cf.actVowels = st.Vowels
			cf.actWeird = st.WeirdSpaces
			cf.actCtrls = st.Ctrls
			cf.actHigh = st.HighBytes
			cf.actB64Len = st.B64Len
			var sk [12]float32
			if dsk := a.DeferredSketch(); !dsk.Write(&sk, false) {
				sk = st.RawSketch12
			}
			for j := 0; j < 12; j++ {
				cf.actSketch[j] = math.Float32bits(sk[j])
			}
		}
	}
	s.records = append(s.records, cf)
}

// TestPacketKernelEndToEndFlowFastSinkAndDroppedVerify exercises FlowFastSink
// (FastFieldID, CommitDropped, CommitZeroAction, ResolveDeferredSketch),
// pk_finish_zero_out NEON histogram range sums, pk_bytes_no_b64 dropped-role
// screening vs real padded/unpadded base64 promotion, and workspace reuse.
func TestPacketKernelEndToEndFlowFastSinkAndDroppedVerify(t *testing.T) {
	b := NewBuilder()
	fAlert := b.Flag("alert_lit")
	fBenign := b.Flag("benign_lit")
	b.RuleFlag(fAlert, b.LitI("danger_tok"))
	b.RuleFlag(fBenign, b.LitI("ok_tok"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	lut := makePKTestRoleLUT()
	partPlan := makePKTestPartPlan(t)
	actPlan, err := CompileFlowActions(prog, FlowActionSpec{
		Options: StreamOptions{
			EnableInlineDecode:  true,
			CollectMorphology:   true,
			EnableSketch12:      true,
			EnableBase64Peek:    true,
			EnableWindowEntropy: true,
			RoleLUT:             &lut,
			MinC99Bytes:         1,
		},
		Partitions:       partPlan,
		MaxBytes:         4096,
		HistogramEntropy: true,
		DeferRawSketch:   true,
	})
	if err != nil {
		t.Fatalf("CompileFlowActions: %v", err)
	}
	valProg, err := CompileSchema(Schema{
		Surface: makePKTestSurfaceSpec(),
	})
	if err != nil {
		t.Fatalf("CompileSchema: %v", err)
	}
	propProg := makePKPropProg(t, []PropertyKey{
		{Name: "drop_prop", Role: 3},
		{Name: "keep_prop", Role: 4},
	})
	var zeroAllow [FlagWords]uint64
	zeroAllow[fBenign>>6] |= 1 << (fBenign & 63)
	var dropReject [FlagWords]uint64
	dropReject[fAlert>>6] |= 1 << (fAlert & 63)

	buildFlow := func() *FlowPlan {
		m := makePKRecordMachine(valProg)
		fp, err := CompileFlow(FlowSchema{
			Sources: []FlowSource{{
				Kind:     1,
				Plan:     m,
				Bindings: []FlowPort{{Role: 1, Next: 2, Part: 1, Properties: propProg}, {Role: 2, Part: 2}},
			}},
			Bindings: []FlowBinding{
				{Part: 1, Role: 1},
				{Part: 2, Role: 2, Effective: true, EffectiveOnly: true, Actions: actPlan},
			},
			Kernel: &PacketKernelOptions{
				DropPropertyRoles: []Role{3},
				ZeroAllowFlags:    &zeroAllow,
				DropRejectFlags:   &dropReject,
				EnableActions:     true,
			},
		})
		if err != nil {
			t.Fatalf("CompileFlow: %v", err)
		}
		return fp
	}
	fpKernel := buildFlow()
	fpGo := buildFlow()
	disableNativeKernel(fpGo, 1)

	packets := [][]byte{
		[]byte(strings.Join([]string{
			// Dropped property with uppercase hyphenated tokens (must pass pk_bytes_no_b64 -> CommitDropped).
			"drop_prop=en-US,en;q=0.9",
			"drop_prop=text/plain; charset=UTF-8",
			`drop_prop="Alpha";v="124", "Beta";v="9"`,
			// Dropped property with real padded/unpadded base64 (>=12B padded, >=24B unpadded -> promoted off track-only).
			"drop_prop=YWJjZGVmZ2hpamts",
			"drop_prop=YWJjZGVmZ2hpamtsbW5vcHFy",
			// Dropped property hitting reject flag.
			"drop_prop=prefix danger_tok suffix",
			// Kept properties exercising CommitZeroAction + NEON freq range sums + deferred sketch + entropy.
			"keep_prop=plain_alpha_0123456789_AEIOU_aeiou_ok_tok",
			"keep_prop=" + strings.Repeat("AbCd09!@#\t ", 6),
			"keep_prop=live_alert_danger_tok_with_signal",
			"keep_prop=",
		}, "\r\n") + "\r\n"),
		[]byte(fmt.Sprintf("keep_prop=%s\r\ndrop_prop=%s\r\n",
			strings.Repeat("0123456789abcdefXYZW ", 12),
			"Mon, 31 Dec 2026 12:00:00 GMT")),
	}

	flags := []FlagID{fAlert, fBenign}
	var curFast FlowCursor
	for round := 0; round < 2; round++ {
		idx := round
		if round == 1 {
			idx = 0
		}
		for _, pIdx := range []int{idx, 1 - idx} {
			raw := packets[pIdx]
			wantGo := collectFlowFields(t, fpGo, 1, raw, 0, 1, flags)
			gotStd := collectFlowFields(t, fpKernel, 1, raw, 0, 1, flags)
			if len(gotStd) != len(wantGo) {
				t.Fatalf("pkt%d_r%d std count=%d want %d", pIdx, round, len(gotStd), len(wantGo))
			}
			for i := range wantGo {
				g, w := gotStd[i], wantGo[i]
				if w.propRole == 3 && w.part == 2 && w.actFlags[fAlert>>6]&(1<<(fAlert&63)) == 0 && w.actB64Len == 0 {
					// Track-only dropped property intentionally omits full morphology & surface syntax window.
					if g.part != w.part || g.propRole != w.propRole || g.rawStart != w.rawStart || g.rawEnd != w.rawEnd ||
						g.actBytes != w.actBytes || g.actMask != w.actMask || g.actFlags != w.actFlags {
						t.Fatalf("pkt%d_r%d std dropped field[%d] mismatch: got=(n=%d mask=%x fl=%x) want=(n=%d mask=%x fl=%x)",
							pIdx, round, i, g.actBytes, g.actMask, g.actFlags[0], w.actBytes, w.actMask, w.actFlags[0])
					}
					continue
				}
				assertCapturedFieldsEqual(t, fmt.Sprintf("pkt%d_r%d_std_vs_go[%d]", pIdx, round, i), []pkCapturedField{g}, []pkCapturedField{w})
			}

			// Exercise FlowFastSink on the same reused cursor.
			fs := &pkTestFastSink{cur: &curFast, flagCheck: flags}
			if err := curFast.Reset(fpKernel, 1, 0, fs); err != nil {
				t.Fatalf("Reset fast: %v", err)
			}
			if _, err := curFast.Feed(raw, true); err != nil {
				t.Fatalf("Feed fast: %v", err)
			}
			if len(fs.records) != len(wantGo) {
				t.Fatalf("pkt%d_r%d fast count=%d want %d", pIdx, round, len(fs.records), len(wantGo))
			}
			for i := range wantGo {
				g, w := fs.records[i], wantGo[i]
				if g.part != w.part || g.propRole != w.propRole || g.rawStart != w.rawStart || g.rawEnd != w.rawEnd {
					t.Fatalf("pkt%d_r%d fast field[%d] id mismatch: got=%+v want=%+v", pIdx, round, i, g, w)
				}
				if w.propRole == 3 && g.part == 2 && w.actFlags[fAlert>>6]&(1<<(fAlert&63)) == 0 && w.actB64Len == 0 {
					// Track-only CommitDropped omits full morphology/sketch by contract; verify raw mask & bytes & flags.
					if g.actBytes != w.actBytes || g.actMask != w.actMask || g.actFlags != w.actFlags {
						t.Fatalf("pkt%d_r%d dropped field[%d] mismatch: got=(n=%d mask=%x fl=%x) want=(n=%d mask=%x fl=%x)",
							pIdx, round, i, g.actBytes, g.actMask, g.actFlags[0], w.actBytes, w.actMask, w.actFlags[0])
					}
					continue
				}
				if g.part == 2 && w.hasAct {
					if g.actBytes != w.actBytes || g.actMask != w.actMask || g.actFlags != w.actFlags ||
						g.actEnt != w.actEnt || g.actMinW != w.actMinW || g.actMaxW != w.actMaxW ||
						g.actSketch != w.actSketch || g.actHead != w.actHead || g.actTail != w.actTail ||
						g.actTrans != w.actTrans || g.actDigits != w.actDigits || g.actUppers != w.actUppers ||
						g.actLowers != w.actLowers || g.actHex != w.actHex || g.actVowels != w.actVowels ||
						g.actWeird != w.actWeird || g.actCtrls != w.actCtrls || g.actHigh != w.actHigh {
						t.Fatalf("pkt%d_r%d fast field[%d] zero/live mismatch:\n got=(n=%d ent=%x minW=%x maxW=%x d=%d u=%d l=%d h=%d v=%d)\nwant=(n=%d ent=%x minW=%x maxW=%x d=%d u=%d l=%d h=%d v=%d)",
							pIdx, round, i,
							g.actBytes, g.actEnt, g.actMinW, g.actMaxW, g.actDigits, g.actUppers, g.actLowers, g.actHex, g.actVowels,
							w.actBytes, w.actEnt, w.actMinW, w.actMaxW, w.actDigits, w.actUppers, w.actLowers, w.actHex, w.actVowels)
					}
				}
			}
			if fpKernel.sources[1].getKernel(fpKernel, 1) != nil && pIdx == 0 {
				if fs.dropHits == 0 || fs.zeroHits == 0 || fs.sketchRef == 0 {
					t.Fatalf("pkt%d_r%d expected FlowFastSink hits (drop=%d zero=%d sketchRef=%d)", pIdx, round, fs.dropHits, fs.zeroHits, fs.sketchRef)
				}
			}
		}
	}
}
