package ragel

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs"
)

func TestC99PureGoScanStreamParity(t *testing.T) {
	b := NewBuilder()

	fRawPref := b.Flag("raw_pref")
	fTrimPref := b.Flag("trim_pref")
	fSolStrict := b.Flag("sol_strict")
	fSolIndent := b.Flag("sol_indent")
	fTrimSuff := b.Flag("trim_suff")
	fWord := b.Flag("word_hit")
	fRegex := b.Flag("regex_hit")
	fProdDigit := b.Flag("prod_digit")
	sHits := b.Slot("hits")

	b.PrefixFlag(PrefixSOI, true, fRawPref, "GET ", "POST ")
	b.PrefixFlag(PrefixTrimSOI, true, fTrimPref, "http://", "https://")
	b.LinePrefixFlag(false, true, fSolStrict, "server:", "location ")
	b.LinePrefixFlag(true, true, fSolIndent, "proxy_pass", "allow ")
	b.TrimSuffixFlag(true, fTrimSuff, "--", ";")
	b.RuleFlag(fWord, b.Lit("union"))
	b.RuleFlag(fWord, b.Lit("select"))
	b.RuleFlag(fWord, b.Lit("<script"))
	b.OnMatch(b.Re(`0x[0-9a-f]{4,}`, minirehs.FlagCaseless), func(ctx *ActionCtx) {
		ctx.SetFlag(fRegex)
		ctx.AddSlot(sHits, 1)
	})
	b.Chain("sqli_chain", 1, b.Lit("union"), b.Lit("select"))
	b.GateToggle(CtxMarkdownFence, b.Lit("```"))

	// Auto-starting Product DFA checking pure ASCII digits
	b.DefineParallelDFA("pure_digits", true, func(d *ParallelDFABuilder) {
		sDigit := d.NewState("digit")
		d.OnRange(d.Start(), '0', '9', sDigit)
		d.OnRange(sDigit, '0', '9', sDigit)
		d.EOFSetFlag(sDigit, fProdDigit)
	})

	prog, err := b.Compile(minirehs.WithMinLiteralLen(3))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	defer prog.Close()

	var roleLUT [256]uint8
	for i := 0; i < 256; i++ {
		switch {
		case i >= 'a' && i <= 'z', i >= 'A' && i <= 'Z':
			roleLUT[i] = 1
		case i >= '0' && i <= '9':
			roleLUT[i] = 2
		case i == ' ' || i == '\t' || i == '\n' || i == '\r':
			roleLUT[i] = 3
		case i >= 0x80:
			roleLUT[i] = 5
		default:
			roleLUT[i] = 4
		}
	}

	opts := StreamOptions{
		CollectMorphology:     true,
		RoleLUT:               &roleLUT,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		EnableInlineDecode:    true,
		EnableBase64Peek:      true,
		SkipLegacyMaterialize: true,
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"clean_ascii_prose", []byte("The quick brown fox jumps over the lazy dog repeatedly in a clean paragraph without any attack triggers or escapes at all. (foo [bar {baz}]) 'quoted' \"double\" `tick`.")},
		{"clean_utf8_cjk", []byte("这是一段正常的中文技术文档，包含多字节 UTF-8 字符、数字 1234567890、括号（正常）以及 ASCII 英文标识符 service_handler_v2，用于验证 C99 单趟快路径与纯 Go 逐字节一致。")},
		{"normalized_invalid_leads", []byte("lead%C0%80%20%C1%BF%20%CF%80tail")},
		{"invalid_utf8", []byte("prefix valid text \xff\xfe\xc0\xaf suffix normal text to keep scanning past invalid utf8 bytes 0123456789abcdef")},
		{"multiline_tries", []byte("  https://example.com/api/v1/items\nserver: nginx/1.25\n    proxy_pass http://127.0.0.1:8080;\nnormal line trailing spaces   \n")},
		{"pure_digits", []byte("0123456789012345678901234567890123456789")},
		{"sqli_and_hex", []byte("GET /search?q=1+union+select+0xdeadbeef+from+users--   ")},
		{"fenced_markdown", []byte("Intro prose before code block.\n```\nunion select 1,2,3\n```\nAfter code block with normal prose and 0x1234abcd.")},
		{"url_encoded_and_jwt", []byte("payload=%253cscript%253ealert(1)%253c%252fscript%253e&token=eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ==&tail=abcdefghijklmnopqrstuvwxyz")},
		{"large_64k_clean", []byte(strings.Repeat("2026-04-12T10:15:30Z INFO worker=7 latency_ms=12.4 status=200 path=/api/v2/healthz ok=true\n", 750))},
		{"large_mixed_triggers", []byte(strings.Repeat("normal log line without matches here (a+b)=c [x,y] {k:v}\n", 100) + "  union select 0xabcdef --\n" + strings.Repeat("trailing benign prose line 1234567890\n", 100))},
	}

	// Span boundaries include the minimum fused batch, an incomplete
	// trailing vector, a second histogram tile, and an event at each of
	// the first three positions of a rolling trigram.
	for _, n := range []int{31, 32, 33, 47, 48, 49, 63, 64, 65, 65519, 65520, 65521, 65552, 65567} {
		data := make([]byte, n)
		for j := range data {
			data[j] = byte(j*197 + 97)
		}
		cases = append(cases, struct {
			name string
			data []byte
		}{"tile_" + strconv.Itoa(n), data})
	}
	for i := 0; i <= 3; i++ {
		data := []byte(strings.Repeat("X", i) + "0x1234" + strings.Repeat("qAzY0387", 29))
		cases = append(cases, struct {
			name string
			data []byte
		}{"resume_" + strconv.Itoa(i), data})
	}
	scC, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scC.Close()
	scGo, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scGo.Close()

	savedCProg := prog.cProg
	savedMinBytes, savedMinChunk := c99MinBytes, c99MinChunk
	c99MinBytes, c99MinChunk = 1, 1
	defer func() {
		prog.cProg = savedCProg
		c99MinBytes = savedMinBytes
		c99MinChunk = savedMinChunk
	}()

	optModes := []struct {
		label string
		opts  StreamOptions
	}{
		{"full", opts},
		{"triage_tail", StreamOptions{
			CollectMorphology:     true,
			EnableWindowEntropy:   true,
			EnableInlineDecode:    true,
			EnableBase64Peek:      true,
			MaxDecodeBytes:        256,
			SkipLegacyMaterialize: true,
		}},
	}

	for _, om := range optModes {
		for _, tc := range cases {
			// 1. Run with C99 fast path enabled
			prog.cProg = savedCProg
			ctxC, err := prog.ScanStream(tc.data, 0, om.opts, scC)
			if err != nil {
				t.Fatalf("%s/%s C99 ScanStream err: %v", om.label, tc.name, err)
			}

			// 2. Run with pure-Go path (cProg disabled)
			prog.cProg = nil
			ctxGo, err := prog.ScanStream(tc.data, 0, om.opts, scGo)
			if err != nil {
				t.Fatalf("%s Go ScanStream err: %v", tc.name, err)
			}

			if ctxC != ctxGo {
				t.Fatalf("%s ctx mismatch: C99=%v Go=%v", tc.name, ctxC, ctxGo)
			}
			if scC.Stats.BytesTotal != scGo.Stats.BytesTotal ||
				scC.Stats.RawTrim != scGo.Stats.RawTrim ||
				scC.Stats.Freq != scGo.Stats.Freq ||
				scC.Stats.HeadRoles != scGo.Stats.HeadRoles ||
				scC.Stats.TailRoles != scGo.Stats.TailRoles ||
				scC.Stats.Trans != scGo.Stats.Trans ||
				scC.Stats.Digits != scGo.Stats.Digits ||
				scC.Stats.Alphas != scGo.Stats.Alphas ||
				scC.Stats.Uppers != scGo.Stats.Uppers ||
				scC.Stats.Lowers != scGo.Stats.Lowers ||
				scC.Stats.Symbols != scGo.Stats.Symbols ||
				scC.Stats.DistinctSyms != scGo.Stats.DistinctSyms ||
				scC.Stats.RepeatAdj != scGo.Stats.RepeatAdj ||
				scC.Stats.PeriodicAdj != scGo.Stats.PeriodicAdj ||
				scC.Stats.TokenSwitches != scGo.Stats.TokenSwitches ||
				scC.Stats.CaseFlips != scGo.Stats.CaseFlips ||
				scC.Stats.AlphaAdj != scGo.Stats.AlphaAdj ||
				scC.Stats.RawMaxBracketNest != scGo.Stats.RawMaxBracketNest ||
				scC.Stats.RawBracketImb != scGo.Stats.RawBracketImb ||
				scC.Stats.ValidUTF8 != scGo.Stats.ValidUTF8 ||
				scC.Stats.HasWinEntropy != scGo.Stats.HasWinEntropy ||
				scC.Stats.HasDecoded != scGo.Stats.HasDecoded ||
				scC.Stats.NormLen != scGo.Stats.NormLen ||
				scC.Stats.NormOverlongLeads != scGo.Stats.NormOverlongLeads ||
				scC.Stats.B64Len != scGo.Stats.B64Len ||
				scC.Stats.HasFences != scGo.Stats.HasFences {
				t.Fatalf("%s Stats mismatch:\nC99=%+v\nGo =%+v", tc.name, scC.Stats, scGo.Stats)
			}
			if math.Abs(scC.Stats.MinWinEntropy-scGo.Stats.MinWinEntropy) > 1e-9 ||
				math.Abs(scC.Stats.MaxWinEntropy-scGo.Stats.MaxWinEntropy) > 1e-9 {
				t.Fatalf("%s WinEntropy mismatch: C99=(%.12f, %.12f) Go=(%.12f, %.12f)",
					tc.name, scC.Stats.MinWinEntropy, scC.Stats.MaxWinEntropy,
					scGo.Stats.MinWinEntropy, scGo.Stats.MaxWinEntropy)
			}
			for k := 0; k < 12; k++ {
				if math.Float32bits(scC.Stats.RawSketch12[k]) != math.Float32bits(scGo.Stats.RawSketch12[k]) {
					t.Fatalf("%s RawSketch12[%d] mismatch: C99=%v Go=%v", tc.name, k, scC.Stats.RawSketch12[k], scGo.Stats.RawSketch12[k])
				}
			}
			if !bytes.Equal(scC.NormBytes(), scGo.NormBytes()) {
				t.Fatalf("%s NormBytes mismatch", tc.name)
			}
			if !bytes.Equal(scC.B64Bytes(), scGo.B64Bytes()) {
				t.Fatalf("%s B64Bytes mismatch", tc.name)
			}
			for _, f := range []FlagID{fRawPref, fTrimPref, fSolStrict, fSolIndent, fTrimSuff, fWord, fRegex, fProdDigit} {
				if scC.HasFlag(f) != scGo.HasFlag(f) || scC.TrackHasFlag(TrackRaw, f) != scGo.TrackHasFlag(TrackRaw, f) {
					t.Fatalf("%s flag %d mismatch: C99=%v Go=%v", tc.name, f, scC.HasFlag(f), scGo.HasFlag(f))
				}
			}
			if scC.Slot(sHits) != scGo.Slot(sHits) {
				t.Fatalf("%s slot mismatch: C99=%d Go=%d", tc.name, scC.Slot(sHits), scGo.Slot(sHits))
			}
			if scC.TrackChainHits(TrackRaw, 0) != scGo.TrackChainHits(TrackRaw, 0) ||
				scC.TrackChainDepth(TrackRaw, 0) != scGo.TrackChainDepth(TrackRaw, 0) {
				t.Fatalf("%s/%s chain 0 mismatch: C99=(%d,%v) Go=(%d,%v)",
					om.label, tc.name, scC.TrackChainHits(TrackRaw, 0), scC.TrackChainDepth(TrackRaw, 0),
					scGo.TrackChainHits(TrackRaw, 0), scGo.TrackChainDepth(TrackRaw, 0))
			}
		}
	}
}
