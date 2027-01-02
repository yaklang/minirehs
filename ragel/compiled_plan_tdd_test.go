package ragel

import (
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type fullFlowSnapshot struct {
	id           FlowIdentity
	source       Role
	alias        bool
	shared       int
	hasItem      bool
	item         ListEvent
	facts        FieldFacts
	rawExact     uint16
	hasRawExact  bool
	derExact     uint16
	hasDerExact  bool
	rawForms     uint64
	hasRawForms  bool
	derForms     uint64
	hasDerForms  bool
	rawWord      FlowWord
	hasRawWord   bool
	derWord      FlowWord
	hasDerWord   bool
	rawRoll      Rollup
	hasRawRoll   bool
	derRoll      Rollup
	hasDerRoll   bool
	rawTerm      TerminalFacts
	hasRawTerm   bool
	derTerm      TerminalFacts
	hasDerTerm   bool
	rawCol       ColumnFacts
	hasRawCol    bool
	derCol       ColumnFacts
	hasDerCol    bool
	rawPhrase    PhraseFacts
	hasRawPhrase bool
	derPhrase    PhraseFacts
	hasDerPhrase bool
}

type fullFlowCapture struct {
	fields []fullFlowSnapshot
	events []GrammarEvent
}

func (c *fullFlowCapture) Observe(ev GrammarEvent) {
	c.events = append(c.events, ev)
}

func (c *fullFlowCapture) CommitField(o FlowOutput) {
	f := o.Facts()
	s := fullFlowSnapshot{
		id:     o.Identity(),
		source: o.SourceRole(),
		alias:  o.Alias(),
		shared: o.SharedPrefix(),
		facts:  f,
	}
	s.item, s.hasItem = o.Item()
	s.rawExact, s.hasRawExact = o.Exact(RawView)
	s.rawForms, s.hasRawForms = o.Forms(RawView)
	s.rawWord, s.hasRawWord = o.Word(RawView)
	s.rawRoll, s.hasRawRoll = o.Rollup(RawView)
	s.rawTerm, s.hasRawTerm = o.Terminal(RawView)
	s.rawCol, s.hasRawCol = o.Column(RawView)
	s.rawPhrase, s.hasRawPhrase = o.Phrase(RawView)
	if dv := f.Derived.View; dv != RawView {
		s.derExact, s.hasDerExact = o.Exact(dv)
		s.derForms, s.hasDerForms = o.Forms(dv)
		s.derWord, s.hasDerWord = o.Word(dv)
		s.derRoll, s.hasDerRoll = o.Rollup(dv)
		s.derTerm, s.hasDerTerm = o.Terminal(dv)
		s.derCol, s.hasDerCol = o.Column(dv)
		s.derPhrase, s.hasDerPhrase = o.Phrase(dv)
	}
	c.fields = append(c.fields, s)
}

// unspecializedFlowPlan builds the reference byte-by-byte backend from a compiled FlowPlan
// by stripping span, wide, lexical, width, and linkedTail accelerations.
func unspecializedFlowPlan(p *FlowPlan) *FlowPlan {
	ref := *p
	ref.sources = make([]*flowSource, len(p.sources))
	for i, src := range p.sources {
		if src == nil {
			continue
		}
		cp := *src
		cp.kernelCache = nil
		cp.linkedTail = nil
		cp.plainTail = false
		cp.plainKey = false
		mp := *src.plan
		mp.edges = append([]machineEdge(nil), src.plan.edges...)
		for j := range mp.edges {
			mp.edges[j].span = nil
			mp.edges[j].delimSpan = nil
			mp.edges[j].probe = nil
			mp.edges[j].delim = 0
			mp.edges[j].width = 0
			mp.edges[j].delimWidth = 0
			mp.edges[j].lexical = false
			mp.edges[j].lexLoopID = 0
			mp.edges[j].lexPadID = 0
		}
		cp.plan = &mp
		ref.sources[i] = &cp
	}
	return &ref
}

func buildComprehensiveTDDPlan(t *testing.T, maxFields, derivedBudget, rollupLimit int) *FlowPlan {
	t.Helper()
	const (
		roleHeadKey Role = iota + 1
		roleHeadVal
		roleQKey
		roleQVal
		roleFKey
		roleFVal
		roleListKey
		roleListVal
		roleJKey
		roleJStr
		roleJLit
		roleBody
	)
	const (
		partHeadKey FlowPart = iota + 1
		partHeadVal
		partQKey
		partQVal
		partFKey
		partFVal
		partListKey
		partListVal
		partJKey
		partJStr
		partJLit
		partBody
	)

	wordSpec := WordSpec{Stride: 6, Trigrams: [][]uint64{make([]uint64, 36), make([]uint64, 36)}}
	wordSpec.Trigrams[0][1*6+2] = (1 << 3) | (1 << 4)
	wordSpec.Trigrams[1][2*6+3] = (1 << 1) | (1 << 5)
	wordSpec.FollowedBy['('>>6] |= 1 << ('(' & 63)
	wordSpec.FollowedBy['='>>6] |= 1 << ('=' & 63)
	for i := 0; i < 128; i++ {
		if grammarIdent(byte(i)) {
			wordSpec.Code[i] = 1 + byte(i%5)
			wordSpec.Tags[i] = 1 << byte(i%4)
		}
	}
	wp, err := CompileWordPlan(wordSpec)
	if err != nil {
		t.Fatal(err)
	}

	pop := &Population{}
	for i := 0; i < 256; i++ {
		b := byte(i)
		if b == ' ' || b == '\t' {
			pop.Trim[b] = true
			pop.Totals[b] |= 1
		}
		if grammarIdent(b) {
			pop.Totals[b] |= 2
		}
		if b == '.' || b == '/' || b == '-' {
			pop.Counted[b] = true
			pop.Totals[b] |= 4
		}
	}
	rSpec := testRollupSpec(8)
	rSpec.WideEntropy = true
	rSpec.MaxWidth = rollupLimit
	rSpec.Window = 8
	rSpec.FoldedSketch = true
	rSpec.Observations = pop
	part := [256]uint8{}
	for i := range part {
		part[i] = uint8(i % 6)
	}
	rSpec.Partition = &part
	rSpec.AlternativeLag2['.'] = true
	rp, err := CompileRollup(rSpec)
	if err != nil {
		t.Fatal(err)
	}

	forms, err := CompileASCIIClassifier([]string{
		"[A-Za-z]+",
		"[0-9]+",
		"[A-Za-z0-9_+/=-]*=",
		"[ \t]*[A-Za-z0-9_-]+[ \t]*",
		"([a-z]+[(])+[a-z]+[)]*",
		"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}",
	}, 256)
	if err != nil {
		t.Fatal(err)
	}

	phrase, err := CompilePhrase(PhraseSpec{
		MaxBytes:   128,
		Reject:     "\x00\r\n",
		Separators: " \t",
		States: []PhraseState{
			{Name: "entry", Rules: []PhraseRule{
				{Pattern: "(?:run|eval|exec)", Next: "arg", Entered: 1},
				{Pattern: "curl", Next: "tail", Entered: 8},
				{Pattern: "ping", Output: 2},
			}},
			{Name: "arg", SkipSeparators: true, Rules: []PhraseRule{
				{Pattern: "[A-Za-z0-9_./-]+", Max: 64, Output: 4},
			}},
			{Name: "tail", SkipSeparators: true, Tail: &PhraseTail{
				Endpoint: &EndpointSpec{Hosts: AddressSet{Any: AddressQualified | AddressIPv4}},
				Output:   16,
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	exactDict, err := CompileExactWords([]string{"alpha", "beta", "gamma", "json-mode", "list-mode"})
	if err != nil {
		t.Fatal(err)
	}

	textWords := []Word{
		{ID: 1, Text: "select", Match: WordBoundary, Class: 1, FoldASCII: true},
		{ID: 2, Text: "call", Match: WordBoundary, Class: 2, FoldASCII: true},
		{ID: 3, Text: "pre_", Match: WordPrefix, Class: 4},
		{ID: 4, Text: "_end", Match: WordSuffix, Class: 8},
		{ID: 5, Text: "whole", Match: WordExact, Class: 16},
		{ID: 6, Text: "mid", Match: WordContains, Class: 32},
	}
	surf := &SurfaceSpec{
		Quotes: "'\"", Pairs: "()[]{}", Escape: '\\', Infix: '\'', Prefixes: "xX",
		CheckUTF8: true, Syntax: true, LineOpen: "//", LineEnd: '\n', BlockOpen: "/*", BlockClose: "*/",
		Interior: 1 << 5, Markers: 1 << 0, Minimum: 5,
	}
	for i := 0; i < 256; i++ {
		surf.Flags[i] = uint16(i%13) + 1
	}
	baseText, err := CompileSchema(Schema{
		Terminal: &TerminalSpec{Forms: forms, Word: wp, Rollup: rp},
		Words:    textWords,
		Islands: &IslandSpec{
			Sequences: []GroupSequence{{ID: 1, Open: '(', Gap: " \t", MaxGap: 8}},
			Relations: []HeadRelation{{ID: 2, Ref: 1, RequireAll: 2}},
		},
		Surface: surf,
		Expression: &ExpressionSpec{
			Group: "()", Argument: ',', Decimal: '.', Exponent: "Ee", HexPrefix: "Xx",
			Gaps:   GapSpace | GapLine | GapComment,
			Prefix: []Operator{{Text: "-", Operation: Negative, Precedence: 90}},
			Infix: []Operator{
				{Text: "+", Operation: Add, Precedence: 50},
				{Text: "*", Operation: Times, Precedence: 70},
				{Text: "==", Operation: Equal, Precedence: 30},
				{Text: "=", Operation: AssignOrEqual, Precedence: 10, RightAssociative: true},
				{Text: ".", Operation: Member, Precedence: 95},
			},
		},
		Limits:  GrammarLimits{DerivedBytes: derivedBudget, Events: 128, Depth: 8},
		Grammar: Grammar{Triggers: []Trigger{{When: Always(), Enable: ProjectIslands}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pctText, err := baseText.WithView(PercentView)
	if err != nil {
		t.Fatal(err)
	}
	formText, err := baseText.WithView(FormView)
	if err != nil {
		t.Fatal(err)
	}
	jsonText, err := baseText.WithView(JSONView)
	if err != nil {
		t.Fatal(err)
	}

	propPlan, err := CompilePropertyPlan(PropertySpec{
		Assign: ':', End: '\n', Tail: '\r', Trim: " \t\r\n",
		NameBytes: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
		Keys: []PropertyKey{
			{Name: "x-mode", Role: 1, Class: 1},
			{Name: "x-list", Role: 2, Class: 2},
			{Name: "x-type", Role: 3, Class: 4},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	propVals, err := propPlan.CompileValues(map[string]*ExactWords{"x-mode": exactDict})
	if err != nil {
		t.Fatal(err)
	}
	propProg, err := propPlan.Bind(propVals, PropertyAction{Role: 2, List: true})
	if err != nil {
		t.Fatal(err)
	}

	listSchema := contractListSchema()
	listSchema.Fields.Syntax = ListSyntax{
		Separator: ';', Assign: '=', Quote: '"', Trim: " \t",
		NameBytes: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.",
	}
	listSchema.Fields.NameContains = []string{"tok", "id"}
	listSchema.Fields.NameExact = []string{"session", "auth"}
	listSchema.Fields.Forms = forms
	listSchema.Fields.MaxValueBytes = 128
	listSchema.Fields.MaxFormBytes = 128
	win, err := CompileFieldWindows(FieldWindow{0, 6, forms, 8}, FieldWindow{33, 2, forms, 16})
	if err != nil {
		t.Fatal(err)
	}
	listProg, err := CompileListSchema(listSchema)
	if err != nil {
		t.Fatal(err)
	}
	listProg, err = listProg.WithValueWindows(win)
	if err != nil {
		t.Fatal(err)
	}
	listProg, err = listProg.WithValueContains(1<<32, "admin", "root")
	if err != nil {
		t.Fatal(err)
	}
	listProg, err = listProg.WithValueDictionary(exactDict)
	if err != nil {
		t.Fatal(err)
	}

	frameSchema := Schema{
		Words: []Word{
			{ID: 1, Text: "x-list", Match: WordExact, Class: 1, FoldASCII: true},
			{ID: 2, Text: "x-json", Match: WordExact, Class: 2, FoldASCII: true},
			{ID: 3, Text: "x-form", Match: WordExact, Class: 4, FoldASCII: true},
		},
	}

	states := States{
		"qkey": {
			On("=", "qval", Link(roleQKey)),
			On("&", "qkey", Emit(roleQKey)),
			On("\n", "hdr", Emit(roleQKey)),
			Otherwise("", Take(roleQKey)),
		},
		"qval": {
			On("&", "qkey", Emit(roleQVal)),
			On("\n", "hdr", Emit(roleQVal)),
			Otherwise("", Take(roleQVal)),
		},
		"hdr": {
			On("\n", "body", Jump("json").If(2), Jump("form").If(4)),
			Otherwise("hname", Take(roleHeadKey)),
		},
		"hname": {
			On(":", "hval0", Link(roleHeadKey), Jump("lkey0").ForClass(1)),
			On("\n", "hdr", Flush(), Report(Invalid|Recovered)),
			Otherwise("", Take(roleHeadKey)),
		},
		"hval0": {
			On(" \t", ""),
			On("\n", "hdr", Emit(roleHeadVal)),
			Otherwise("hval", Take(roleHeadVal)),
		},
		"hval": {
			On(" \t", "", Pad(roleHeadVal)),
			On("\n", "hdr", Emit(roleHeadVal), Mark(2).ForClass(2), Mark(4).ForClass(4)),
			Otherwise("", Take(roleHeadVal)),
		},
		"lkey0": {
			On(" \t", ""),
			On(";", "lkey0", Report(Invalid|Recovered)),
			On("=", "lval", Link(roleListKey), Report(Invalid|Recovered)),
			On("\n", "hdr"),
			Otherwise("lkey", Take(roleListKey)),
		},
		"lkey": {
			On("=", "lval", Link(roleListKey)),
			On(";", "lkey0", Emit(roleListKey)),
			On("\n", "hdr", Emit(roleListKey)),
			Otherwise("", Take(roleListKey)),
		},
		"lval": {
			On(" \t", "", Pad(roleListVal)),
			On(";", "lkey0", Emit(roleListVal)),
			On("\n", "hdr", Emit(roleListVal)),
			On("\"", "lq", Take(roleListVal)),
			Otherwise("", Take(roleListVal)),
		},
		"lq": {
			On("\\", "lesc", Take(roleListVal)),
			On("\"", "lval", Take(roleListVal)),
			On("\n", "hdr", Emit(roleListVal), Report(Invalid|Recovered)),
			Otherwise("", Take(roleListVal)),
		},
		"lesc": {
			On("\n", "hdr", Emit(roleListVal), Report(Invalid|Recovered)),
			Otherwise("lq", Take(roleListVal)),
		},
		"form": {
			On("=", "fval", Link(roleFKey)),
			On("&", "form", Emit(roleFKey)),
			Otherwise("", Take(roleFKey)),
			AtEnd(Flush()),
		},
		"fval": {
			On("&", "form", Emit(roleFVal)),
			Otherwise("", Take(roleFVal)),
			AtEnd(Emit(roleFVal)),
		},
		"json": {
			On(" \t\r\n", ""),
			On("{", "jobj", Enter(1, "jdone", "body")),
			Otherwise("body", Report(Invalid|Recovered), Take(roleBody)),
			AtEnd(),
		},
		"jobj": {
			On(" \t\r\n", ""),
			On("\"", "jkey"),
			On("}", "", Leave(1, "jdone")),
			Otherwise("body", Report(Invalid|Recovered), Take(roleBody)),
		},
		"jkey": {
			On("\"", "jcolon", Emit(roleJKey)),
			On("\\", "jkey_esc", Take(roleJKey)),
			Otherwise("", Take(roleJKey)),
			AtEnd(Report(Partial), RecoverScope()),
		},
		"jkey_esc": {
			Otherwise("jkey", Take(roleJKey)),
			AtEnd(Report(Partial), RecoverScope()),
		},
		"jcolon": {
			On(" \t\r\n", ""),
			On(":", "jval"),
			Otherwise("body", Report(Invalid|Recovered), Take(roleBody)),
		},
		"jval": {
			On(" \t\r\n", ""),
			On("\"", "jstr"),
			On("{", "jobj", Enter(1, "jafter", "body")),
			Otherwise("jlit", Take(roleJLit)),
		},
		"jstr": {
			On("\"", "jafter", Emit(roleJStr)),
			On("\\", "jstr_esc", Take(roleJStr)),
			Otherwise("", Take(roleJStr)),
			AtEnd(Report(Partial), RecoverScope()),
		},
		"jstr_esc": {
			Otherwise("jstr", Take(roleJStr)),
			AtEnd(Report(Partial), RecoverScope()),
		},
		"jlit": {
			On(" \t\r\n", "jafter", Emit(roleJLit)),
			On(",", "jobj", Emit(roleJLit)),
			On("}", "", Emit(roleJLit), Leave(1, "jdone")),
			Otherwise("", Take(roleJLit)),
			AtEnd(Emit(roleJLit)),
		},
		"jafter": {
			On(" \t\r\n", ""),
			On(",", "jobj"),
			On("}", "", Leave(1, "jdone")),
			Otherwise("body", Report(Invalid|Recovered), Take(roleBody)),
		},
		"jdone": {
			On(" \t\r\n", ""),
			Otherwise("body", Report(Invalid|Recovered), Take(roleBody)),
			AtEnd(),
		},
		"body": {
			Otherwise("", Take(roleBody)),
			AtEnd(Flush()),
		},
	}

	litGuard, err := CompileASCIIClassifier([]string{"true|false|null|-?[0-9]+([.][0-9]+)?"}, 32)
	if err != nil {
		t.Fatal(err)
	}

	mp, err := CompileMachine(MachineSpec{
		Start:     "qkey",
		States:    states,
		Schema:    frameSchema,
		MaxFields: maxFields,
		MaxDepth:  8,
		OnShort:   Invalid,
		Programs: []FieldProgram{
			{Role: roleQKey, Plan: pctText},
			{Role: roleQVal, Plan: pctText},
			{Role: roleFKey, Plan: formText},
			{Role: roleFVal, Plan: formText},
			{Role: roleListKey, Plan: baseText},
			{Role: roleListVal, Plan: pctText},
			{Role: roleJKey, Plan: jsonText, IsolateSyntax: true},
			{Role: roleJStr, Plan: jsonText, IsolateSyntax: true},
			{Role: roleJLit, Plan: baseText, Validate: litGuard},
			{Role: roleBody, Plan: baseText},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	bindText := FlowBinding{Forms: forms, WholeWord: wp, Rollup: rp}
	bindVal := bindText
	bindVal.Phrase = phrase

	b := func(part FlowPart, role Role, proto FlowBinding) FlowBinding {
		proto.Part = part
		proto.Role = role
		return proto
	}

	fp, err := CompileFlow(FlowSchema{
		MaxFields: maxFields,
		Sources: []FlowSource{{
			Kind:         1,
			Plan:         mp,
			MaxNameBytes: 128,
			Bindings: []FlowPort{
				{Role: roleHeadKey, Part: partHeadKey, Next: roleHeadVal, Properties: propProg},
				{Role: roleHeadVal, Part: partHeadVal},
				{Role: roleQKey, Part: partQKey, Next: roleQVal},
				{Role: roleQVal, Part: partQVal},
				{Role: roleFKey, Part: partFKey, Next: roleFVal},
				{Role: roleFVal, Part: partFVal},
				{Role: roleListKey, Part: partListKey, Next: roleListVal, List: listProg, Inherit: roleHeadKey},
				{Role: roleListVal, Part: partListVal, Inherit: roleHeadKey},
				{Role: roleJKey, Part: partJKey},
				{Role: roleJStr, Part: partJStr},
				{Role: roleJLit, Part: partJLit},
				{Role: roleBody, Part: partBody},
			},
		}},
		Bindings: []FlowBinding{
			b(partHeadKey, 1, FlowBinding{}),
			b(partHeadVal, 1, FlowBinding{}),
			b(partQKey, 2, bindText),
			b(partQVal, 3, bindVal),
			b(partFKey, 4, bindText),
			b(partFVal, 4, bindVal),
			b(partListKey, 2, bindText),
			b(partListVal, 3, bindVal),
			b(partJKey, 2, bindText),
			b(partJStr, 3, bindText),
			b(partJLit, 3, bindText),
			b(partBody, 1, FlowBinding{}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func TestCompiledPlanDualBackendTDD(t *testing.T) {
	for _, rollupLimit := range []int{16, 64} {
		for _, derivedBudget := range []int{32, 128, 8192} {
			for _, maxFields := range []int{5, 1024} {
				compiled := buildComprehensiveTDDPlan(t, maxFields, derivedBudget, rollupLimit)
				reference := unspecializedFlowPlan(compiled)

				longAlpha := strings.Repeat("abCD12_", 20)
				longB64 := strings.Repeat("eyJhbGciOiJIUzI1NiJ9", 8) + "="
				longUUIDs := strings.Repeat("550e8400-e29b-41d4-a716-446655440000.", 4)
				dupCookies := "session=alpha; tok_1=run%20/bin/sh; session=beta; " +
					strings.Repeat("longkey_"+strings.Repeat("k", 20)+"=v1; ", 8) +
					"longkey_" + strings.Repeat("k", 20) + "=v2; " +
					"b64=" + longB64 + "; jwt=" + longAlpha + "%2e" + longAlpha + "; " +
					"quoted=\"a\\;b\\\"c%41\"; pad=  abc \t ; empty=; bare; =bad"

				cases := []string{
					// Empty input
					"",
					// Single-char & short boundary fields + benign adjacent
					"a=1&b=22&c=333&id=whole&x=pre_mid_end\nx-mode: alpha \t \n\n" + longAlpha,
					// Escapes, expressions, islands, comments, infix quotes, UTF-8
					"q1=call(1+2*3==7,a.b=4)&q2=select%20whole%281%29&q3=%2&q4=%GG&q5=x'a'y/*c*/1.5e2\nx-list: " + dupCookies + "\n\n" + longUUIDs + "😀" + strings.Repeat("Z", 700),
					// Form decoding ('+' and '%'), phrase match & tail & overflow, post-fork derived budget overflow, rollup 63/64/65 boundaries
					"k=" + strings.Repeat("a", 63) + "&k2=ab%20" + strings.Repeat("b", 80) + "&k3=" + strings.Repeat("c", 65) + "\nx-type: x-form\n\n" +
						"f1=run+arg_1&f2=eval+%2fusr%2fbin&f2b=curl+example.com+8080&f3=" + strings.Repeat("m", 140) + "+1+2&f4=",
					// Nested JSON, IsolateSyntax unbalanced group inside JSONView, invalid JSON literal guard, UTF-8 & \uXXXX escapes
					"a=0\nx-type: x-json\n\n{\"k1\":\"call(1+2\",\"nested\":{\"arr_like\":\"\\u0063all(9)\",\"long\":\"" + longAlpha + "\\n" + longAlpha + "\",\"utf\":\"語aB\"},\"num\":123,\"badlit\":12a}",
					// Truncated JSON / recovery / unmatched closer
					"a=call(1))\nx-type: x-json\n\n{\"unclosed\":\"abc\\u00",
				}

				rng := rand.New(rand.NewSource(99173))
				for r := 0; r < 24; r++ {
					var sb strings.Builder
					alphabet := []string{"a", "Z", "0", "9", "_", "-", ".", "/", "=", "&", ";", ":", "\n", " ", "\t", "\"", "'", "\\", "%41", "%20", "%2", "%zz", "+", "(", ")", "{", "}", "\\u0041", "select", "call(", "run ", "alpha", "😀"}
					nParts := 10 + rng.Intn(60)
					for j := 0; j < nParts; j++ {
						sb.WriteString(alphabet[rng.Intn(len(alphabet))])
						if rng.Intn(6) == 0 {
							sb.WriteString(strings.Repeat("xY9_", 1+rng.Intn(25)))
						}
					}
					cases = append(cases, sb.String())
				}

				// Reuse the same cursors across all cases & chunk modes to verify workspace reuse!
				var optCur, refCur FlowCursor
				for _, emitEvents := range []bool{false, true} {
					for ci, raw := range cases {
						data := []byte(raw)
						// Chunk modes: 0=whole, 1=byte-by-byte, 2=random cuts + empty chunks
						var baselineSnap fullFlowCapture
						var baselineStats FlowStats
						var baselineWork MachineStats
						var baselineStatus GrammarStatus

						for mode := 0; mode < 3; mode++ {
							var got, want fullFlowCapture
							if err := optCur.Reset(compiled, 1, 19, &got); err != nil {
								t.Fatal(err)
							}
							if err := refCur.Reset(reference, 1, 19, &want); err != nil {
								t.Fatal(err)
							}
							if emitEvents {
								if err := optCur.ObserveGrammar(got.Observe); err != nil {
									t.Fatal(err)
								}
								if err := refCur.ObserveGrammar(want.Observe); err != nil {
									t.Fatal(err)
								}
							}

							if len(data) == 0 {
								n1, e1 := optCur.Feed(nil, false)
								n2, e2 := refCur.Feed(nil, false)
								if n1 != n2 || e1 != e2 {
									t.Fatalf("empty non-final feed mismatch")
								}
								n1, e1 = optCur.Feed(nil, true)
								n2, e2 = refCur.Feed(nil, true)
								if n1 != n2 || e1 != e2 {
									t.Fatalf("empty final feed mismatch")
								}
							} else {
								for pos := 0; pos < len(data) && !optCur.Done(); {
									end := len(data)
									switch mode {
									case 1:
										end = pos + 1
									case 2:
										if rng.Intn(5) == 0 {
											// Inject zero-length non-final chunk
											if _, err := optCur.Feed(data[pos:pos], false); err != nil {
												t.Fatal(err)
											}
											if _, err := refCur.Feed(data[pos:pos], false); err != nil {
												t.Fatal(err)
											}
										}
										end = min(len(data), pos+1+rng.Intn(17))
									}
									final := end == len(data)
									n1, e1 := optCur.Feed(data[pos:end], final)
									n2, e2 := refCur.Feed(data[pos:end], final)
									if n1 != n2 || e1 != e2 || optCur.Done() != refCur.Done() || optCur.Status() != refCur.Status() {
										t.Fatalf("step mismatch limit=%d budget=%d maxF=%d case=%d mode=%d pos=%d..%d: n=(%d,%d) status=(%v,%v)",
											rollupLimit, derivedBudget, maxFields, ci, mode, pos, end, n1, n2, optCur.Status(), refCur.Status())
									}
									pos += n1
								}
							}

							if optCur.Stats() != refCur.Stats() {
								t.Fatalf("FlowStats mismatch limit=%d budget=%d maxF=%d case=%d mode=%d:\ngot:  %+v\nwant: %+v",
									rollupLimit, derivedBudget, maxFields, ci, mode, optCur.Stats(), refCur.Stats())
							}
							if optCur.Work() != refCur.Work() {
								t.Fatalf("MachineStats mismatch limit=%d budget=%d maxF=%d case=%d mode=%d:\ngot:  %+v\nwant: %+v",
									rollupLimit, derivedBudget, maxFields, ci, mode, optCur.Work(), refCur.Work())
							}
							if !reflect.DeepEqual(got, want) {
								for fi := 0; fi < min(len(got.fields), len(want.fields)); fi++ {
									if !reflect.DeepEqual(got.fields[fi], want.fields[fi]) {
										t.Fatalf("Output mismatch emit=%v limit=%d budget=%d maxF=%d case=%d mode=%d field[%d]:\ngot:  %+v\nwant: %+v",
											emitEvents, rollupLimit, derivedBudget, maxFields, ci, mode, fi, got.fields[fi], want.fields[fi])
									}
								}
								t.Fatalf("Output mismatch emit=%v limit=%d budget=%d maxF=%d case=%d mode=%d (fields %d vs %d, events %d vs %d)",
									emitEvents, rollupLimit, derivedBudget, maxFields, ci, mode, len(got.fields), len(want.fields), len(got.events), len(want.events))
							}
							if mode == 0 {
								baselineSnap = got
								baselineStats = optCur.Stats()
								baselineWork = optCur.Work()
								baselineStatus = optCur.Status()
							} else {
								// Cross-chunk invariance check: 1-byte and random chunks must equal whole-buffer!
								if !reflect.DeepEqual(got, baselineSnap) || optCur.Stats() != baselineStats || optCur.Work() != baselineWork || optCur.Status() != baselineStatus {
									t.Fatalf("Chunk invariance failed limit=%d budget=%d maxF=%d case=%d mode=%d",
										rollupLimit, derivedBudget, maxFields, ci, mode)
								}
							}
						}
					}
				}

				// Zero-allocation check on reused workspace
				sample := []byte(cases[2])
				var sink countFlow
				obs := sink.ObserveGrammar
				for _, emitEvents := range []bool{false, true} {
					allocs := testing.AllocsPerRun(50, func() {
						sink = countFlow{}
						if err := optCur.Reset(compiled, 1, 0, &sink); err != nil {
							t.Fatal(err)
						}
						if emitEvents {
							if err := optCur.ObserveGrammar(obs); err != nil {
								t.Fatal(err)
							}
						}
						if _, err := optCur.Feed(sample, true); err != nil {
							t.Fatal(err)
						}
					})
					if allocs != 0 {
						t.Fatalf("expected 0 allocs/op (emit=%v), got %v (case %s)", emitEvents, allocs, strconv.Itoa(maxFields))
					}
				}
			}
		}
	}
}

func TestCompiledDelimitedDualBackendTDD(t *testing.T) {
	basePlan := buildComprehensiveTDDPlan(t, 1024, 4096, 64)
	childProg := basePlan.sources[1].plan.program(12) // roleBody's GrammarPlan

	const (
		rolePartHdr  Role = 1
		rolePartBody Role = 2
	)
	mp, err := CompileMachine(MachineSpec{
		Start: "tok",
		Delimiter: &DelimiterSpec{
			Prefix:    "--",
			Final:     "--",
			Padding:   " \t",
			BeforeEnd: '\r',
			LineEnd:   '\n',
			Limit:     64,
			Continue:  "hdr",
			End:       "done",
			EmitEmpty: true,
			Tag:       3,
		},
		States: States{
			"tok": {
				On("\r", ""),
				On("\n", "body", SealToken()),
				Otherwise("", SaveToken()),
			},
			"hdr": {
				On("\r", ""),
				On("\n", "body", Emit(rolePartHdr)),
				Otherwise("", Take(rolePartHdr)),
			},
			"body": {
				Otherwise("", Delimited(rolePartBody)),
			},
			"done": {
				Otherwise("", Stop()),
				AtEnd(),
			},
		},
		Programs: []FieldProgram{
			{Role: rolePartBody, Plan: childProg},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	routeBody := basePlan.fields[4] // full terminal + phrase route
	fp, err := CompileFlow(FlowSchema{
		MaxFields: 1024,
		Sources: []FlowSource{{
			Kind: 1,
			Plan: mp,
			Bindings: []FlowPort{
				{Role: rolePartHdr, Part: 1},
				{Role: rolePartBody, Part: 2},
			},
		}},
		Bindings: []FlowBinding{
			{Part: 1, Role: 1},
			{Part: 2, Role: 2, Forms: routeBody.forms, WholeWord: routeBody.word, Rollup: routeBody.rollup, Phrase: routeBody.phrase},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := unspecializedFlowPlan(fp)

	payload := "BND123\r\n--BND123\r\nContent-Disposition: form-data\r\n" +
		strings.Repeat("alphaBeta0123_quoted(\"innerVal99\") ", 8) + "\r\n" +
		"--BND12_false_alarm_line_" + strings.Repeat("Z", 90) + "\r\n" +
		"short_line\r\n--BND123\r\nHeader2\r\n\r\n--BND123-- \t\r\n"

	rng := rand.New(rand.NewSource(7719))
	var optCur, refCur FlowCursor
	data := []byte(payload)
	for mode := 0; mode < 3; mode++ {
		var got, want fullFlowCapture
		if err := optCur.Reset(fp, 1, 0, &got); err != nil {
			t.Fatal(err)
		}
		if err := refCur.Reset(ref, 1, 0, &want); err != nil {
			t.Fatal(err)
		}
		for pos := 0; pos < len(data) && !optCur.Done(); {
			end := len(data)
			if mode == 1 {
				end = pos + 1
			} else if mode == 2 {
				end = min(len(data), pos+1+rng.Intn(13))
			}
			final := end == len(data)
			n1, e1 := optCur.Feed(data[pos:end], final)
			n2, e2 := refCur.Feed(data[pos:end], final)
			if n1 != n2 || e1 != e2 || optCur.Status() != refCur.Status() || optCur.Done() != refCur.Done() {
				t.Fatalf("delim mode=%d step mismatch at %d..%d", mode, pos, end)
			}
			pos += n1
		}
		if optCur.Stats() != refCur.Stats() || optCur.Work() != refCur.Work() || !reflect.DeepEqual(got, want) {
			t.Fatalf("delim mode=%d output/stats mismatch", mode)
		}
	}
}
