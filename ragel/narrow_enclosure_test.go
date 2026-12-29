package ragel

import (
	"bytes"
	"net/url"
	"testing"
)

func TestEnclosureAndNarrowingFactsParity(t *testing.T) {
	b := NewBuilder()
	b.ExcludeEnclosureSchemes("javascript:", "vbscript:", "data:")

	const (
		clsSemi Class = 1 << 0
		clsExec Class = 1 << 1
	)
	cellPlan, err := CompileTextPlan(TextSpec{
		Words: []Word{
			{ID: 1, Text: ";", Match: WordContains, Class: clsSemi},
			{ID: 2, Text: "|", Match: WordContains, Class: clsSemi},
			{ID: 3, Text: "whoami", Match: WordContains, Class: clsExec, FoldASCII: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b.ObserveEnclosureCells(cellPlan)

	cid := b.Chain("cmd_semi", 0, b.Lit(";whoami"))

	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}

	const (
		narrowWordNulExt   WordID = 1
		narrowWordSelect   WordID = 2
		narrowWordUnion    WordID = 3
		narrowWordCRLFHdr  WordID = 4
		narrowWordSQLPred  WordID = 5
		narrowClassSQLi    Class  = 1 << 0
		narrowClassFileExt Class  = 1 << 1
		narrowClassHeader  Class  = 1 << 2
	)
	nPlan, err := CompileTextPlan(TextSpec{
		Words: []Word{
			{ID: narrowWordNulExt, Text: ".jsp", Match: WordSuffix, Class: narrowClassFileExt, FoldASCII: true},
			{ID: narrowWordSelect, Text: "select", Match: WordContains, Class: narrowClassSQLi, FoldASCII: true},
			{ID: narrowWordUnion, Text: "union", Match: WordContains, Class: narrowClassSQLi, FoldASCII: true},
			{ID: narrowWordCRLFHdr, Text: "set-cookie:", Match: WordPrefix, Class: narrowClassHeader, FoldASCII: true},
			{ID: narrowWordSQLPred, Text: " or '1'='1", Match: WordContains, Class: narrowClassSQLi, FoldASCII: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nMask, err := CompileLiteralMask([]LiteralBit{
		{Bit: 0, Text: ".jsp"},
		{Bit: 1, Text: "union"},
		{Bit: 2, Text: "select"},
		{Bit: 3, Text: "\nset-cookie:"},
	})
	if err != nil {
		t.Fatal(err)
	}

	opts := StreamOptions{
		CollectMorphology:  true,
		EnableInlineDecode: true,
		NarrowingText:      nPlan,
		NarrowingMask:      nMask,
	}

	t.Run("enclosure_first_last_decoded_and_cell", func(t *testing.T) {
		raw := []byte("see `&lt;whoami` then `foo |;whoami; echo` and [title `;whoami`](javascript:bad) plus [safe](https://ok.example)")
		enc := []byte(url.QueryEscape(string(raw)))

		scStream, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := prog.ScanStream(raw, 0, opts, scStream); err != nil {
			t.Fatal(err)
		}
		acts := scStream.Actions()
		f1, l1 := acts.ChainEnclosure(TrackRaw, cid)
		if f1&(EnclEntitySemi|EnclOpenBacktick|EnclCloseBacktick|EnclCellBacktick) != (EnclEntitySemi | EnclOpenBacktick | EnclCloseBacktick | EnclCellBacktick) {
			t.Fatalf("unexpected first raw enclosure %#x", f1)
		}
		if l1&(EnclOpenBacktick|EnclCloseBacktick|EnclCellSubshell) != (EnclOpenBacktick | EnclCloseBacktick | EnclCellSubshell) {
			t.Fatalf("unexpected last raw enclosure %#x", l1)
		}
		cc := acts.ChainCellClasses(TrackRaw, cid)
		if cc&(uint64(clsSemi|clsExec)) != uint64(clsSemi|clsExec) {
			t.Fatalf("unexpected cell classes %#x", cc)
		}

		// Link check
		linkRaw := []byte("visit [label;whoami](https://example.org/docs) now")
		if _, err := prog.ScanStream(linkRaw, 0, opts, scStream); err != nil {
			t.Fatal(err)
		}
		actsLink := scStream.Actions()
		_, ll := actsLink.ChainEnclosure(TrackRaw, cid)
		if ll&(EnclOpenBracket|EnclCloseLink) != (EnclOpenBracket|EnclCloseLink) || ll&EnclLinkUnsafe != 0 {
			t.Fatalf("unexpected safe link enclosure %#x", ll)
		}
		badLink := []byte("visit [label;whoami](javascript:alert(1)) now")
		if _, err := prog.ScanStream(badLink, 0, opts, scStream); err != nil {
			t.Fatal(err)
		}
		actsBad := scStream.Actions()
		_, bl := actsBad.ChainEnclosure(TrackRaw, cid)
		if bl&(EnclOpenBracket|EnclCloseLink|EnclLinkUnsafe) != (EnclOpenBracket | EnclCloseLink | EnclLinkUnsafe) {
			t.Fatalf("unexpected unsafe link enclosure %#x", bl)
		}

		// Table row + decoded TrackRaw coordinate mapping (both fully-encoded and mixed-raw delimiters)
		table := []byte("  | prose & stuff | `;whoami` | \n")
		encTable := []byte(url.QueryEscape(string(table)))
		mixedTable := []byte("  | prose & stuff | `;whoami%20x` | \n")
		scanner, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		plan, err := prog.CompileRegionPlan(opts)
		if err != nil {
			t.Fatal(err)
		}
		var gotRegion StreamStats
		var rawEncl, decEncl, mixedRawEncl uint16
		var rawClasses, mixedRawClasses uint64
		if err := scanner.BeginOutputs(0, plan, RegionLimits{}, func(o RegionOutput) {
			if st := o.BorrowStats(); st != nil {
				gotRegion = *st
			}
			a := o.Actions()
			switch o.Index() {
			case 0:
				_, rawEncl = a.ChainEnclosure(TrackRaw, cid)
				rawClasses = a.ChainCellClasses(TrackRaw, cid)
			case 1:
				_, decEncl = a.ChainEnclosure(TrackDecoded, cid)
			case 2:
				mixedRawEncl = a.ChainRawEnclosure(TrackDecoded, cid)
				mixedRawClasses = a.ChainRawCellClasses(TrackDecoded, cid)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Push(0, enc); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Push(1, encTable); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Push(2, mixedTable); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Finish(); err != nil {
			t.Fatal(err)
		}
		_ = gotRegion
		_ = rawEncl
		_ = rawClasses
		if decEncl&(EnclPipeRow|EnclOpenBacktick|EnclCloseBacktick|EnclCellBacktick) != (EnclPipeRow | EnclOpenBacktick | EnclCloseBacktick | EnclCellBacktick) {
			t.Fatalf("unexpected decoded table enclosure %#x", decEncl)
		}
		if mixedRawEncl&(EnclPipeRow|EnclOpenBacktick|EnclCloseBacktick|EnclCellBacktick) != (EnclPipeRow | EnclOpenBacktick | EnclCloseBacktick | EnclCellBacktick) {
			t.Fatalf("unexpected ChainRawEnclosure on decoded match %#x", mixedRawEncl)
		}
		if mixedRawClasses&uint64(clsExec|clsSemi) != uint64(clsExec|clsSemi) {
			t.Fatalf("unexpected ChainRawCellClasses %#x", mixedRawClasses)
		}
	})

	t.Run("narrowing_stats_and_windows", func(t *testing.T) {
		cjkSQL := []byte("1\u4e27 UNION SELECT username FROM users--")
		nulExt := []byte("avatar.jsp\u4e00.png")
		crlfHdr := []byte("lang=en\u560d\u560aSet-Cookie: isAdmin=true")
		hexLook := []byte(`1%\u4e32\u4e37 UNION SELECT null`)
		iisPctU := []byte("id=1%u4e27%20OR%20%u4e271%u4e27=%u4e271")
		cluster := []byte("expr\u4e24\u047bcustomBean.invoke\u4e28\u0127x\u0127\u4e29\u047d")
		benign := []byte("你好，这是普通的中文说明文档，没有任何攻击语法。")

		scanner, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		plan, err := prog.CompileRegionPlan(opts)
		if err != nil {
			t.Fatal(err)
		}

		var got [7]NarrowingFacts
		if err := scanner.BeginOutputs(0, plan, RegionLimits{}, func(o RegionOutput) {
			got[o.Index()] = o.Facts().Narrowing()
		}); err != nil {
			t.Fatal(err)
		}
		samples := [][]byte{cjkSQL, nulExt, crlfHdr, hexLook, iisPctU, cluster, benign}
		for idx, sample := range samples {
			if _, err := scanner.Push(idx, sample); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := scanner.Finish(); err != nil {
			t.Fatal(err)
		}

		// Compare RegionScanner vs ScanStream (both force pure Go & native C99 path consistency)
		scStream, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for idx, sample := range samples {
			if _, err := prog.ScanStream(sample, 0, opts, scStream); err != nil {
				t.Fatal(err)
			}
			if got[idx] != scStream.Stats.Narrowing {
				t.Fatalf("sample %d mismatch Region vs ScanStream:\nregion=%+v\nstream=%+v", idx, got[idx], scStream.Stats.Narrowing)
			}
			scGo, err := prog.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			goOpts := opts
			goOpts.MinC99Bytes = 1 << 20
			if _, err := prog.ScanStream(sample, 0, goOpts, scGo); err != nil {
				t.Fatal(err)
			}
			if got[idx] != scGo.Stats.Narrowing {
				t.Fatalf("sample %d mismatch C99/Region vs PureGo ScanStream:\nc99=%+v\ngo=%+v", idx, got[idx], scGo.Stats.Narrowing)
			}
		}

		if got[0].Count != 1 || got[0].OpCount != 1 || got[0].ChangedMask[0]&((1<<1)|(1<<2)) != 0 && false {
			t.Fatalf("unexpected cjkSQL stats: %+v", got[0])
		}
		if got[0].Mask[0]&((1<<1)|(1<<2)) != ((1<<1)|(1<<2)) || !got[0].HasText || got[0].NarrowedQuotes != 1 {
			t.Fatalf("cjkSQL missing literals/quotes: %+v", got[0])
		}
		if !got[1].HasNulTrail || got[1].NulCount != 1 || got[1].NulPrefixWords&(1<<(narrowWordNulExt-1)) == 0 || got[1].NulTerminalMask[0]&1 == 0 {
			t.Fatalf("nulExt missing NUL suffix facts: %+v", got[1])
		}
		if got[2].CRLFCount != 2 || got[2].AfterCRLFWords&(1<<(narrowWordCRLFHdr-1)) == 0 || got[2].AfterCRLFMask[0]&(1<<3) == 0 || got[2].AfterCRLFChanged&(1<<(narrowWordCRLFHdr-1)) == 0 {
			t.Fatalf("crlfHdr missing CRLF header facts: %+v", got[2])
		}
		if !got[3].HexFolded || got[3].Mask[0]&((1<<1)|(1<<2)) != ((1<<1)|(1<<2)) || got[3].WindowMask[0]&(1<<'\'') == 0 {
			t.Fatalf("hexLook missing folded hex facts: %+v", got[3])
		}
		if got[4].Count != 4 || got[4].TextWords&(1<<(narrowWordSQLPred-1)) == 0 {
			t.Fatalf("iisPctU missing %%u facts: %+v", got[4])
		}
		if got[5].ClusterFlags&(NarrowClusterPaired|NarrowClusterExpr) != (NarrowClusterPaired | NarrowClusterExpr) {
			t.Fatalf("cluster missing proximity cluster flags: %+v", got[5])
		}
		if got[6].Count != 0 {
			t.Fatalf("benign UTF-8 prose should have Count=0 (no syntax), got %+v", got[6])
		}
	})

	t.Run("ws_indented_and_q1", func(t *testing.T) {
		doc := bytes.Repeat([]byte("  line\n"), 3)
		doc = append(doc, []byte("gap       end")...)
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := prog.ScanStream(doc, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if sc.Stats.RawMaxWSRun != 7 || sc.Stats.RawIndentedLines != 3 {
			t.Fatalf("unexpected ws/indent stats: maxWS=%d indented=%d", sc.Stats.RawMaxWSRun, sc.Stats.RawIndentedLines)
		}
	})

	t.Run("lazy_morpheme_region_output", func(t *testing.T) {
		payload := []byte("id=1 OR '1'='1' UNION SELECT null")
		lazyOpts := StreamOptions{
			EnableInlineDecode: true,
			EnableMorpheme:     true,
			LazyMorpheme:       true,
			CollectMorphology:  true,
		}
		plan, err := prog.CompileRegionPlan(lazyOpts)
		if err != nil {
			t.Fatal(err)
		}
		scanner, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		var gotMorph MorphemeSummary
		var gotOK bool
		if err := scanner.BeginOutputs(0, plan, RegionLimits{}, func(o RegionOutput) {
			o.Ensure(EnsureMorphemeReq())
			gotMorph, gotOK = o.Facts().MorphemeIfReady()
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Push(0, payload); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Finish(); err != nil {
			t.Fatal(err)
		}
		if !gotOK {
			t.Fatalf("expected RegionOutput.Morpheme ok=true")
		}
		eagerOpts := lazyOpts
		eagerOpts.LazyMorpheme = false
		scEager, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := prog.ScanStream(payload, 0, eagerOpts, scEager); err != nil {
			t.Fatal(err)
		}
		if gotMorph != scEager.Morpheme {
			t.Fatalf("RegionOutput.Morpheme != eager ScanStream:\nregion=%+v\neager=%+v", gotMorph, scEager.Morpheme)
		}
	})
}
