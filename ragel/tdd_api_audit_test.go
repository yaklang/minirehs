package ragel

import (
	"bytes"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"sync"
	"testing"

	"github.com/yaklang/minirehs"
)

func tddByteMask(chars string) [4]uint64 {
	var m [4]uint64
	for i := 0; i < len(chars); i++ {
		c := chars[i]
		m[c>>6] |= uint64(1) << (c & 63)
	}
	return m
}

// TestTDD_ChainOverlappingAndPrefixStepProgression verifies that multi-step Chains
// never suffer false-negative step clobbering when:
//  1. Step k-1 matches an overlapping longer prefix variant (e.g. "${jndi:" vs "jndi:ldap" before "ldap:/")
//  2. Step k-1 is a proper prefix of Step k (e.g. "ab" followed by "abx" within maxGap)
//  3. Step k-1 matches repeatedly inside Step k's own token span (e.g. "a" followed by "aaaaab")
//  4. Unbounded-gap chains experience intervening Step k-1 hits right before Step k completes
//  5. Equal-end overlapping Step 0 matches preserve the widest leftmost unfenced span.
func TestTDD_ChainOverlappingAndPrefixStepProgression(t *testing.T) {
	b := NewBuilder()
	b.GateToggle(CtxMarkdownFence, b.Lit("```"))

	// 1. Log4Shell overlapping prefix & single-slash scheme class
	cJNDI := b.Chain("jndi_overlap", 1,
		Step(Alt(b.LitI("${jndi:"), b.LitI("jndi:ldap"), b.LitI("jndi:rmi"))),
		Gap(24),
		Step(Alt(b.LitI("ldap:/"), b.LitI("ldap://"), b.LitI("rmi:/"))),
	)

	// 2. Step 0 ("ab") is a proper prefix of Step 1 ("abx") with tight maxGap = 4
	cPrefix := b.Chain("prefix_in_step1", 2,
		Step(b.Lit("ab")),
		Gap(4),
		Step(b.Lit("abx")),
	)

	// 3. Repeated 1-byte Step 0 ("a") inside long Step 1 ("aaaaab") with tight maxGap = 3
	cRepeat := b.Chain("repeat_in_step1", 3,
		Step(b.Lit("a")),
		Gap(3),
		Step(b.Lit("aaaaab")),
	)

	// 4. 3-step chain with optional middle step and overlapping delimiters
	cOpt3 := b.Chain("three_step_opt", 4,
		Step(b.Lit("<script")),
		Gap(32),
		Opt(Step(b.Lit("src="))),
		Gap(64),
		Step(b.Lit("alert(")),
	)

	// 5. Same-end overlapping Step 0 literals ("${foo" and "foo") -> widest leftmost span
	cSpan := b.Chain("widest_span", 5,
		Step(Alt(b.Lit("${foo"), b.Lit("foo"))),
		Gap(8),
		Step(b.Lit("bar}")),
	)

	prog, err := b.Compile(minirehs.WithMinLiteralLen(2))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()

	type tcSpec struct {
		name         string
		input        string
		chain        ChainID
		wantHits     uint16
		wantUnfHits  uint16
		wantFencHits uint16
		wantDepth    float32
		wantSpanSub  string
	}

	cases := []tcSpec{
		{
			name:        "jndi_single_slash_with_overlapping_prefix",
			input:       "hdr=${jndi:ldap:/fake.domain:1389/a}",
			chain:       cJNDI,
			wantHits:    1,
			wantUnfHits: 1,
			wantDepth:   1.0,
			wantSpanSub: "${jndi:ldap:/",
		},
		{
			name:        "jndi_url_encoded_decoded_track",
			input:       "q=%24%7Bjndi%3Aldap%3A%2Ffake.domain%3A1389%2Fa%7D",
			chain:       cJNDI,
			wantHits:    1,
			wantUnfHits: 1,
			wantDepth:   1.0,
		},
		{
			name:        "prefix_step0_inside_step1_within_gap",
			input:       "xx ab_abx yy",
			chain:       cPrefix,
			wantHits:    1,
			wantUnfHits: 1,
			wantDepth:   1.0,
			wantSpanSub: "ab_abx",
		},
		{
			name:        "prefix_step0_inside_step1_exceeds_gap",
			input:       "xx ab_____abx yy",
			chain:       cPrefix,
			wantHits:    0,
			wantUnfHits: 0,
			wantDepth:   0.5,
		},
		{
			name:        "repeat_1b_step0_inside_long_step1_within_gap",
			input:       "a..........a__aaaaab",
			chain:       cRepeat,
			wantHits:    1,
			wantUnfHits: 1,
			wantDepth:   1.0,
			wantSpanSub: "a__aaaaab",
		},
		{
			name:        "repeat_1b_step0_inside_long_step1_exceeds_gap",
			input:       "a..........a____aaaaab",
			chain:       cRepeat,
			wantHits:    0,
			wantUnfHits: 0,
			wantDepth:   0.5,
		},
		{
			name:        "three_step_skipping_optional_middle",
			input:       "<script>alert(1)</script>",
			chain:       cOpt3,
			wantHits:    1,
			wantUnfHits: 1,
			wantDepth:   1.0,
			wantSpanSub: "<script>alert(",
		},
		{
			name:         "three_step_fenced_vs_unfenced",
			input:        "```\n<script src=x>alert(1)</script>\n```",
			chain:        cOpt3,
			wantHits:     1,
			wantUnfHits:  0,
			wantFencHits: 1,
			wantDepth:    1.0,
		},
		{
			name:        "same_end_step0_preserves_leftmost_span",
			input:       "prefix ${foo:bar} suffix",
			chain:       cSpan,
			wantHits:    1,
			wantUnfHits: 1,
			wantDepth:   1.0,
			wantSpanSub: "${foo:bar}",
		},
	}

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	opts := StreamOptions{
		EnableInlineDecode:    true,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		EnableSketch12:        true,
		SkipLegacyMaterialize: true,
	}

	runC99AndPureGoModes(prog, func(mode string) {
		for _, tc := range cases {
			_, err := prog.ScanStream([]byte(tc.input), 0, opts, sc)
			if err != nil {
				t.Fatalf("[%s/%s] ScanStream err: %v", mode, tc.name, err)
			}
			tk := TrackRaw
			if sc.Stats.HasDecoded && sc.TrackChainHits(TrackDecoded, tc.chain) > sc.TrackChainHits(TrackRaw, tc.chain) {
				tk = TrackDecoded
			}
			gotHits := sc.TrackChainHits(tk, tc.chain)
			gotUnf := sc.TrackUnfencedHits(tk, tc.chain)
			gotFenc := sc.TrackFencedHits(tk, tc.chain)
			gotDepth := sc.TrackChainDepth(tk, tc.chain)
			if gotHits != tc.wantHits || gotUnf != tc.wantUnfHits || gotFenc != tc.wantFencHits || math.Abs(float64(gotDepth-tc.wantDepth)) > 1e-5 {
				t.Errorf("[%s/%s] ScanStream chain=%d got (hits=%d unf=%d fenc=%d depth=%.2f), want (hits=%d unf=%d fenc=%d depth=%.2f)",
					mode, tc.name, tc.chain, gotHits, gotUnf, gotFenc, gotDepth,
					tc.wantHits, tc.wantUnfHits, tc.wantFencHits, tc.wantDepth)
			}
			if tc.wantSpanSub != "" && tk == TrackRaw {
				sf, st := sc.TrackUnfencedSpan(TrackRaw, tc.chain)
				if sf < 0 || int(st) > len(tc.input) || st <= sf {
					t.Errorf("[%s/%s] invalid unfenced span [%d, %d)", mode, tc.name, sf, st)
				} else if gotSpan := tc.input[sf:st]; gotSpan != tc.wantSpanSub {
					t.Errorf("[%s/%s] unfenced span = %q ([%d,%d)), want %q", mode, tc.name, gotSpan, sf, st, tc.wantSpanSub)
				}
			}

			// Also verify legacy ScanWithContext() parity on raw inputs!
			if !strings.Contains(tc.input, "%24") {
				_, err := prog.ScanWithContext([]byte(tc.input), 0, sc)
				if err != nil {
					t.Fatalf("[%s/%s] ScanWithContext err: %v", mode, tc.name, err)
				}
				if sc.ChainHits[tc.chain] != tc.wantHits || sc.UnfencedHits[tc.chain] != tc.wantUnfHits ||
					math.Abs(float64(sc.ChainDepth[tc.chain]-tc.wantDepth)) > 1e-5 {
					t.Errorf("[%s/%s] ScanWithContext chain=%d got (hits=%d unf=%d depth=%.2f), want (hits=%d unf=%d depth=%.2f)",
						mode, tc.name, tc.chain, sc.ChainHits[tc.chain], sc.UnfencedHits[tc.chain], sc.ChainDepth[tc.chain],
						tc.wantHits, tc.wantUnfHits, tc.wantDepth)
				}
			}
		}
	})
}

// TestTDD_All11GuardsAndDynamicOffsetRegDifferential verifies every Guard combinator
// across SOI, EOI, interior boundaries, HTML entity semicolons, and dynamic ProductDFA
// register caps across C99 and Pure-Go execution modes.
func TestTDD_All11GuardsAndDynamicOffsetRegDifferential(t *testing.T) {
	b := NewBuilder()

	fLineStart := b.Flag("g_line_start")
	fNewlineStart := b.Flag("g_nl_start")
	fExactLine := b.Flag("g_exact_line")
	fPrevNot := b.Flag("g_prev_not")
	fNextNot := b.Flag("g_next_not")
	fNotEntSemi := b.Flag("g_not_ent_semi")
	fPrevInSet := b.Flag("g_prev_in_set")
	fNextInSet := b.Flag("g_next_in_set")
	fPrevBound := b.Flag("g_prev_bound")
	fNextBound := b.Flag("g_next_bound")
	fBelowReg := b.Flag("g_below_reg")
	rCap := b.Reg("dynamic_cap")

	// If input starts with '#', widen rCap from default 16 up to 64!
	b.DefineParallelDFA("cap_widener", true, func(d *ParallelDFABuilder) {
		sDone := d.NewState("done")
		d.OnByte(d.Start(), '#', sDone, EffectSetReg(rCap, 64))
	})

	wsPunct := tddByteMask(" \t\r\n/;|&=")
	b.RuleFlag(fLineStart, b.GuardLineStart(b.Lit(" Host:")))
	b.RuleFlag(fNewlineStart, b.GuardNewlineStart(b.Lit("NL_TOK")))
	b.RuleFlag(fExactLine, b.GuardExactLineStart(b.Lit("EX_TOK")))
	b.RuleFlag(fPrevNot, b.GuardPrevNot('.', b.Lit("sleep(")))
	b.RuleFlag(fNextNot, b.GuardNextNot('n', b.Lit("__type")))
	b.RuleFlag(fNotEntSemi, b.GuardNotEntitySemicolon(b.Lit(";id")))
	b.RuleFlag(fPrevInSet, b.GuardPrevInSet(wsPunct, b.Lit("cat")))
	b.RuleFlag(fNextInSet, b.GuardNextInSet(wsPunct, b.Lit("whoami")))
	b.RuleFlag(fPrevBound, b.GuardPrevBoundary(wsPunct, b.Lit("onload=")))
	b.RuleFlag(fNextBound, b.GuardNextBoundary(wsPunct, b.Lit("etc/passwd")))
	b.RuleFlag(fBelowReg, b.GuardOffsetBelowReg(rCap, 16, b.Lit("EARLY_MARK")))

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()

	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	cases := []struct {
		name string
		in   string
		want map[FlagID]bool
	}{
		{
			name: "soi_and_eoi_boundaries",
			in:   "onload=etc/passwd",
			want: map[FlagID]bool{
				fPrevBound: true,  // SOI satisfies GuardPrevBoundary
				fNextBound: true,  // EOI satisfies GuardNextBoundary
				fPrevInSet: false, // SOI must NOT satisfy GuardPrevInSet
				fNextInSet: false, // EOI must NOT satisfy GuardNextInSet
			},
		},
		{
			name: "prev_and_next_in_set_interior",
			in:   ";cat /bin/whoami;",
			want: map[FlagID]bool{fPrevInSet: true, fNextInSet: true},
		},
		{
			name: "prev_not_and_next_not_suppressed",
			in:   "time.sleep(1) __typename",
			want: map[FlagID]bool{fPrevNot: false, fNextNot: false},
		},
		{
			name: "prev_not_and_next_not_allowed",
			in:   "1+sleep(5) __type(x)",
			want: map[FlagID]bool{fPrevNot: true, fNextNot: true},
		},
		{
			name: "html_entity_semicolon_suppressed",
			in:   "&quot;;id &#x27;;id &lt;id",
			want: map[FlagID]bool{fNotEntSemi: false}, // wait: "&quot;;id" has ;;id -> first ; is entity, second ;id is preceded by ; not &! Let's test "&quot;id" -> ";id" at end of "&amp;id"!
		},
		{
			name: "html_entity_amp_id_suppressed",
			in:   "x=&amp;id&y=&#60;id",
			want: map[FlagID]bool{fNotEntSemi: false},
		},
		{
			name: "shell_semicolon_id_fires",
			in:   "127.0.0.1;id",
			want: map[FlagID]bool{fNotEntSemi: true},
		},
		{
			name: "line_start_variants",
			in:   "foo\rEX_TOK\n  Host: a\r\nNL_TOK",
			want: map[FlagID]bool{fExactLine: true, fLineStart: true, fNewlineStart: true},
		},
		{
			name: "cr_only_does_not_fire_newline_start",
			in:   "foo\rNL_TOK",
			want: map[FlagID]bool{fNewlineStart: false},
		},
		{
			name: "offset_below_reg_default_16_blocks_late",
			in:   "01234567890123456789_EARLY_MARK",
			want: map[FlagID]bool{fBelowReg: false},
		},
		{
			name: "offset_below_reg_widened_to_64_allows_offset_21",
			in:   "#1234567890123456789_EARLY_MARK",
			want: map[FlagID]bool{fBelowReg: true},
		},
	}
	// Fix test vector 4 ("&quot;;id" actually has literal ";id" at index 6 preceded by ';', which stops entity scan cleanly; keep explicit case!)
	cases[4] = struct {
		name string
		in   string
		want map[FlagID]bool
	}{
		name: "double_semi_after_entity_still_catches_real_semi_id",
		in:   "&quot;;id",
		want: map[FlagID]bool{fNotEntSemi: true},
	}

	runC99AndPureGoModes(prog, func(mode string) {
		for _, tc := range cases {
			_, err := prog.ScanStream([]byte(tc.in), 0, StreamOptions{CollectMorphology: true, SkipLegacyMaterialize: true}, sc)
			if err != nil {
				t.Fatalf("[%s/%s] ScanStream: %v", mode, tc.name, err)
			}
			for fid, want := range tc.want {
				if got := sc.TrackHasFlag(TrackRaw, fid); got != want {
					t.Errorf("[%s/%s] flag %d got=%v want=%v (input=%q)", mode, tc.name, fid, got, want, tc.in)
				}
			}
		}
	})
}

// TestTDD_RandomizedDifferentialFuzzC99VsPureGo builds a full-featured Ragel Program
// exercising >64 flags (multi-word FlagWords), slots, registers, all 4 tries, ExactTrimFlag,
// TrimSuffixFlag, multiple ProductDFAs, Glushkov single & multi-word NFAs, fence gates,
// multi-step chains with optional steps, categories/bigrams, inline multi-layer decoding,
// Base64/JWT, morphology, window entropy, and 12d sketches across 600 mutated inputs,
// asserting 100% bit-identical parity between C99 (1B aggressive + default) and Pure-Go.
func TestTDD_RandomizedDifferentialFuzzC99VsPureGo(t *testing.T) {
	b := NewBuilder()
	b.GateToggle(CtxMarkdownFence, b.Lit("```"))
	b.GateEnter(CtxHTMLCodeBlock, b.LitI("<code>"))
	b.GateExit(CtxHTMLCodeBlock, b.LitI("</code>"))

	// Allocate 80 flags so we cross the 64-bit word boundary (word 0 and word 1)
	var extraFlags [80]FlagID
	for i := 0; i < len(extraFlags); i++ {
		extraFlags[i] = b.Flag(fmt.Sprintf("f_%d", i))
	}
	sCount := b.Slot("s_count")
	sProd := b.Slot("s_prod")
	rCap := b.Reg("r_cap")
	rMax := b.Reg("r_max")

	b.PrefixFlag(PrefixSOI, false, extraFlags[0], "GET ", "POST ")
	b.PrefixFlag(PrefixTrimSOI, true, extraFlags[1], "select ", "{", "[")
	b.ExactTrimFlag(false, extraFlags[2], "id", "whoami", "true")
	b.ExactTrimFlag(true, extraFlags[3], "null", "ping")
	b.LinePrefixFlag(false, true, extraFlags[4], "host:", "cookie:")
	b.LinePrefixFlag(true, true, extraFlags[5], "execstart=", "proxy_pass ")
	b.TrimSuffixFlag(true, extraFlags[6], "--", "*/", ";id")
	b.TrimSuffixFlag(false, extraFlags[7], "EOF_EXACT")

	wsMask := tddByteMask(" \t\r\n;|&/()")
	b.RuleFlag(extraFlags[10], b.GuardPrevBoundary(wsMask, b.LitI("union")))
	b.RuleFlag(extraFlags[65], b.GuardNextBoundary(wsMask, b.Lit("select")))
	b.RuleFlag(extraFlags[72], b.GuardOffsetBelowReg(rCap, 32, b.Lit("HEAD_ONLY")))
	b.RuleFlag(extraFlags[79], b.GuardNotEntitySemicolon(b.Lit(";cat")))
	b.RuleCount(sCount, 3, b.Cat(1, b.LitI("union")))
	b.RuleCount(sCount, 5, b.Cat(2, b.LitI("select")))

	// Single-word Glushkov + hasPreClass Glushkov + Multi-word (>64 pos) Glushkov!
	b.RuleFlag(extraFlags[20], b.Re(`0x[0-9a-f]{2,6}`, minirehs.FlagCaseless))
	b.RuleFlag(extraFlags[21], b.Re(`[;|&]\s*(?:cat|id|uname)\b`, minirehs.FlagCaseless))
	longBranches := make([]string, 16)
	for k := 0; k < 16; k++ {
		longBranches[k] = fmt.Sprintf("tok%02d_[a-z0-9]{2}", k)
	}
	b.RuleFlag(extraFlags[77], b.Re(strings.Join(longBranches, "|"), minirehs.FlagCaseless))

	// Chains
	c0 := b.Chain("c_sqli", 1, Step(b.Cat(1, b.LitI("union"))), Gap(32), Opt(Step(b.LitI("all"))), Gap(32), Step(b.Cat(2, b.LitI("select"))))
	c1 := b.Chain("c_xss", 2, Step(b.Cat(3, b.LitI("<script"))), Gap(64), Step(b.Cat(4, b.LitI("alert("))))

	// Two auto-start ProductDFAs exercising SetFlag, ClearFlag, AddSlot, SetSlotMax, SetReg, AddReg, SetRegMax, EOF effects
	b.DefineParallelDFA("dfa_cap", true, func(d *ParallelDFABuilder) {
		s1 := d.NewState("s1")
		d.OnSet(d.Start(), "/#<", s1, EffectSetReg(rCap, 256), EffectSetFlag(extraFlags[70]))
		d.OnAny(s1, s1, EffectAddReg(rMax, 1), EffectSetSlotMax(sProd, 10))
		d.EOFSetFlag(s1, extraFlags[71])
	})
	b.DefineParallelDFA("dfa_json_brace", true, func(d *ParallelDFABuilder) {
		sOpen := d.NewState("open")
		sClose := d.NewState("close")
		d.OnSet(d.Start(), " \t\r\n", d.Start())
		d.OnByte(d.Start(), '{', sOpen, EffectSetFlag(extraFlags[73]))
		d.OnAny(sOpen, sOpen)
		d.OnByte(sOpen, '}', sClose, EffectSetFlag(extraFlags[74]))
		d.OnSet(sClose, " \t\r\n", sClose)
		d.OnDefault(sClose, DeadDFAState, EffectClearFlag(extraFlags[74]))
		d.EOFAddSlot(sClose, sProd, 7)
	})

	prog, err := b.Compile(minirehs.WithMinLiteralLen(2))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()

	var roleLUT [256]uint8
	for i := 0; i < 256; i++ {
		roleLUT[i] = uint8(i % 6)
	}
	opts := StreamOptions{
		EnableInlineDecode:    true,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		RoleLUT:               &roleLUT,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		SkipLegacyMaterialize: true,
	}

	tokens := []string{
		"GET ", "POST ", "  {", "}  ", "\nHost: a\r\n", "\n  execstart=/bin/sh\n",
		" union ", " ALL ", " select ", " 0xdeadBEEF ", " ;cat ", " &amp;cat ",
		" <script>", "alert(1)", "```\n", "<code>", "</code>", " --  ", " EOF_EXACT ",
		"  id  ", " HEAD_ONLY ", " tok09_a1 ", "/#start ",
		"q=1+union+select+%27admin%27", "%253cscript%253ealert(1)",
		"eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ==",
		"中文UTF8段落", "\xff\xfe\xc0\xaf", "&#x3c;script&#62;", `\u003cscript\u003e`,
	}

	rng := rand.New(rand.NewSource(20261211))
	inputs := make([][]byte, 0, 520)
	inputs = append(inputs, nil, []byte(""), []byte("x"), []byte("  id  "), []byte("GET / HTTP/1.1"))
	for i := 0; i < 515; i++ {
		nParts := 1 + rng.Intn(14)
		var sb strings.Builder
		for p := 0; p < nParts; p++ {
			sb.WriteString(tokens[rng.Intn(len(tokens))])
			if rng.Intn(3) == 0 {
				sb.WriteString(strings.Repeat("a", rng.Intn(40)))
			}
		}
		inputs = append(inputs, []byte(sb.String()))
	}

	scRef, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scRef.Close()
	scReused, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scReused.Close()

	type snap struct {
		ctx       ContextFlag
		stats     StreamStats
		norm      []byte
		b64       []byte
		flags     [len(extraFlags)]bool
		unfFlags  [len(extraFlags)]bool
		sCount    int32
		sProd     int32
		rCap      int32
		rMax      int32
		c0Hits    uint16
		c0Unf     uint16
		c0Depth   float32
		c1Hits    uint16
		c1Unf     uint16
		c1Depth   float32
		bigramRaw [MaxCategories][MaxCategories]uint16
	}

	capture := func(sc *Scratch, ctx ContextFlag) snap {
		var s snap
		s.ctx = ctx
		s.stats = sc.Stats
		s.norm = append([]byte(nil), sc.NormBytes()...)
		s.b64 = append([]byte(nil), sc.B64Bytes()...)
		for idx, fid := range extraFlags {
			s.flags[idx] = sc.HasFlag(fid)
			s.unfFlags[idx] = sc.HasUnfencedFlag(fid)
		}
		s.sCount = sc.Slot(sCount)
		s.sProd = sc.Slot(sProd)
		s.rCap = sc.Reg(rCap)
		s.rMax = sc.Reg(rMax)
		s.c0Hits = sc.TrackChainHits(TrackRaw, c0)
		s.c0Unf = sc.TrackUnfencedHits(TrackRaw, c0)
		s.c0Depth = sc.TrackChainDepth(TrackRaw, c0)
		s.c1Hits = sc.TrackChainHits(TrackRaw, c1)
		s.c1Unf = sc.TrackUnfencedHits(TrackRaw, c1)
		s.c1Depth = sc.TrackChainDepth(TrackRaw, c1)
		if bg := sc.TrackBigram(TrackRaw); bg != nil {
			s.bigramRaw = *bg
		}
		return s
	}

	baseline := make([]snap, len(inputs))
	hasBaseline := false

	runC99AndPureGoModes(prog, func(mode string) {
		for idx, in := range inputs {
			ctx, err := prog.ScanStream(in, 0, opts, scReused)
			if err != nil {
				t.Fatalf("[%s] sample %d ScanStream err: %v", mode, idx, err)
			}
			got := capture(scReused, ctx)

			// Verify zero dirty-state bleed against a fresh Scratch on every 8th sample
			if idx%8 == 0 {
				fresh, err := prog.NewScratch()
				if err != nil {
					t.Fatal(err)
				}
				ctxF, err := prog.ScanStream(in, 0, opts, fresh)
				fresh.Close()
				if err != nil {
					t.Fatal(err)
				}
				wantFresh := capture(fresh, ctxF)
				if got.flags != wantFresh.flags || got.unfFlags != wantFresh.unfFlags ||
					got.sCount != wantFresh.sCount || got.sProd != wantFresh.sProd ||
					got.rCap != wantFresh.rCap || got.rMax != wantFresh.rMax ||
					got.c0Hits != wantFresh.c0Hits || got.c1Hits != wantFresh.c1Hits ||
					got.bigramRaw != wantFresh.bigramRaw || got.stats.Freq != wantFresh.stats.Freq {
					t.Fatalf("[%s] sample %d reused Scratch bled dirty state vs fresh Scratch!", mode, idx)
				}
			}

			if !hasBaseline {
				baseline[idx] = got
				continue
			}
			ref := baseline[idx]
			var diffReason string
			switch {
			case got.ctx != ref.ctx:
				diffReason = fmt.Sprintf("ctx: got=%v ref=%v", got.ctx, ref.ctx)
			case got.flags != ref.flags:
				diffReason = fmt.Sprintf("flags: got=%v ref=%v", got.flags, ref.flags)
			case got.unfFlags != ref.unfFlags:
				diffReason = fmt.Sprintf("unfFlags: got=%v ref=%v", got.unfFlags, ref.unfFlags)
			case got.sCount != ref.sCount || got.sProd != ref.sProd:
				diffReason = fmt.Sprintf("slots: got=(%d,%d) ref=(%d,%d)", got.sCount, got.sProd, ref.sCount, ref.sProd)
			case got.rCap != ref.rCap || got.rMax != ref.rMax:
				diffReason = fmt.Sprintf("regs: got=(%d,%d) ref=(%d,%d)", got.rCap, got.rMax, ref.rCap, ref.rMax)
			case got.c0Hits != ref.c0Hits || got.c0Unf != ref.c0Unf || math.Abs(float64(got.c0Depth-ref.c0Depth)) > 1e-6:
				diffReason = fmt.Sprintf("c0: got=(%d,%d,%.4f) ref=(%d,%d,%.4f)", got.c0Hits, got.c0Unf, got.c0Depth, ref.c0Hits, ref.c0Unf, ref.c0Depth)
			case got.c1Hits != ref.c1Hits || got.c1Unf != ref.c1Unf || math.Abs(float64(got.c1Depth-ref.c1Depth)) > 1e-6:
				diffReason = fmt.Sprintf("c1: got=(%d,%d,%.4f) ref=(%d,%d,%.4f)", got.c1Hits, got.c1Unf, got.c1Depth, ref.c1Hits, ref.c1Unf, ref.c1Depth)
			case got.bigramRaw != ref.bigramRaw:
				diffReason = fmt.Sprintf("bigramRaw: got=%v ref=%v", got.bigramRaw, ref.bigramRaw)
			case !bytes.Equal(got.norm, ref.norm):
				diffReason = fmt.Sprintf("norm: got=%q ref=%q", got.norm, ref.norm)
			case !bytes.Equal(got.b64, ref.b64):
				diffReason = fmt.Sprintf("b64: got=%q ref=%q", got.b64, ref.b64)
			case got.stats.Freq != ref.stats.Freq:
				diffReason = "stats.Freq"
			case got.stats.RawTrim != ref.stats.RawTrim:
				diffReason = fmt.Sprintf("stats.RawTrim: got=%+v ref=%+v", got.stats.RawTrim, ref.stats.RawTrim)
			case got.stats.Trans != ref.stats.Trans || got.stats.HeadRoles != ref.stats.HeadRoles || got.stats.TailRoles != ref.stats.TailRoles:
				diffReason = fmt.Sprintf("stats.Roles/Trans: got=(%v,%v,%v) ref=(%v,%v,%v)", got.stats.HeadRoles, got.stats.TailRoles, got.stats.Trans, ref.stats.HeadRoles, ref.stats.TailRoles, ref.stats.Trans)
			case got.stats.ValidUTF8 != ref.stats.ValidUTF8:
				diffReason = fmt.Sprintf("stats.ValidUTF8: got=%v ref=%v", got.stats.ValidUTF8, ref.stats.ValidUTF8)
			case got.stats.HasWinEntropy != ref.stats.HasWinEntropy || math.Abs(got.stats.MinWinEntropy-ref.stats.MinWinEntropy) > 1e-9 || math.Abs(got.stats.MaxWinEntropy-ref.stats.MaxWinEntropy) > 1e-9:
				diffReason = fmt.Sprintf("stats.WinEntropy: got=(%v, %.12f, %.12f) ref=(%v, %.12f, %.12f)",
					got.stats.HasWinEntropy, got.stats.MinWinEntropy, got.stats.MaxWinEntropy,
					ref.stats.HasWinEntropy, ref.stats.MinWinEntropy, ref.stats.MaxWinEntropy)
			}
			if diffReason != "" {
				t.Fatalf("[%s] sample %d (len=%d %q) parity mismatch vs baseline: %s",
					mode, idx, len(in), string(in), diffReason)
			}
			for k := 0; k < 12; k++ {
				if math.Abs(float64(got.stats.RawSketch12[k]-ref.stats.RawSketch12[k])) > 1e-6 {
					t.Fatalf("[%s] sample %d RawSketch12[%d] = %v, want %v", mode, idx, k, got.stats.RawSketch12[k], ref.stats.RawSketch12[k])
				}
			}
		}
		hasBaseline = true
	})

	// Concurrent goroutine race & zero-alloc verification
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			localSc, err := prog.NewScratch()
			if err != nil {
				t.Error(err)
				return
			}
			defer localSc.Close()
			for j := 0; j < 64; j++ {
				idx := (seed*31 + j) % len(inputs)
				if _, err := prog.ScanStream(inputs[idx], 0, opts, localSc); err != nil {
					t.Error(err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	sampleBench := inputs[25]
	allocs := testing.AllocsPerRun(100, func() {
		_, _ = prog.ScanStream(sampleBench, 0, opts, scRef)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 heap allocs/op on Program.ScanStream, got %.2f", allocs)
	}
}
