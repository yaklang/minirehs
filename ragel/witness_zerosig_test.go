package ragel

import (
	"bytes"
	"testing"
)

func TestBehaviorWitnessAndZeroSignalParity(t *testing.T) {
	b := NewBuilder()
	flSQL := b.Flag("sql_select")
	flAuth := b.Flag("url_auth")
	flShape := b.Flag("json_brace")
	slThreat := b.Slot("threat_slot")

	b.RuleFlag(flSQL, b.LitI("select "))
	b.RuleFlag(flAuth, b.Lit("://"))
	b.RuleFlag(flShape, b.Lit("{"))
	b.RuleCount(slThreat, 1, b.LitI("union all"))

	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	defer prog.Close()

	var reject [FlagWords]uint64
	reject[flSQL>>6] |= uint64(1) << (flSQL & 63)
	prog.SetZeroSignalRejectFlags(&reject)

	cases := []string{
		"",
		"a",
		"1234567890",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
		"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"_ga=GA1.2.123456789.987654321; _gid=GA1.2.987654321.123456789",
		"https://example.com/api/v1/users/profile?tab=settings",
		"prefs=%7B%22theme%22%3A%22dark%22%2C%22lang%22%3A%22en-US%22%7D",
		"wireless+mechanical+keyboard%20pro",
		"Alice%20Smith",
		"../../etc/passwd",
		"%2e%2e%2f%2e%2e%2fetc%2fpasswd",
		";../admin/login.jsp",
		"zip -T -TT 'sh -c id' out.zip",
		"avatar.php.jpg",
		"Host: evil.example.com",
		"__proto__[isAdmin]=true",
		"constructor.prototype.polluted=1",
		"class.module.classLoader.resources",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
		"gASVIAAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAJpZJSlUpQu",
		"aced0005737200116a6176612e7574696c",
		"${jndi:ldap://127.0.0.1:1389/a}",
		"{{7*7}}",
		"<script>alert(1)</script>",
		"1' OR '1'='1' -- ",
		"1/*comment*/UNION ALL SELECT 1",
		"a=1&b=2&a=3",
		"line1\r\nSet-Cookie: admin=1",
		"SELECT * FROM users WHERE id = 1",
		"%53%45%4c%45%43%54+1",
		"&#x3c;svg/onload=alert(1)&#x3e;",
		"0x61646d696e313233",
		"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=",
	}

	// Caller-declared WitnessSpec verifies full declarative parity with the
	// frozen reference oracle while keeping Minirehs itself domain-pure.
	testSpec := &WitnessSpec{
		DoubleUnderscore: true,
		TokenSubstrs5:    []string{"proto", "const", "class"},
		LeadWords2:       []string{"mv", "cp", "dd", "id", "sh", "nc", "rm", "ls"},
		LeadWords:        []string{"exec"},
		PrefixLeads: []WitnessPrefixRule{
			{Prefix: []byte("+a"), FoldASCII: true},
			{Prefix: []byte("eyj"), FoldASCII: true},
			{Prefix: []byte("%2b"), FoldASCII: true},
			{Prefix: []byte("ro0a"), FoldASCII: true},
			{Prefix: []byte("gasv"), FoldASCII: true},
			{Prefix: []byte("aced"), FoldASCII: true},
			{Prefix: []byte("http"), FoldASCII: true},
			{Prefix: []byte("data"), FoldASCII: true},
			{Prefix: []byte("phar"), FoldASCII: true},
			{Prefix: []byte{'P', 'K', 3, 4}, FoldASCII: false},
		},
	}

	// Frozen while the original Go and C implementations agreed on
	// each input. Keep this independent oracle after retiring the C copy.
	expected := [...]uint32{
		0x0000, 0x0000, 0x1000, 0x0110, 0x0610, 0x0400, 0x00a2,
		0x1000, 0x1000, 0x1000, 0x0003, 0x1000, 0x0017, 0x0218,
		0x0010, 0x0030, 0x0040, 0x0040, 0x0040, 0x1080, 0x1080,
		0x1080, 0x1080, 0x0122, 0x0100, 0x0100, 0x0618, 0x0200,
		0x0400, 0x0c20, 0x0400, 0x1000, 0x0700, 0x1080, 0x1000,
	}
	if len(expected) != len(cases) {
		t.Fatal("missing witness expectations")
	}
	for i, tc := range cases {
		raw := []byte(tc)
		if got := ComputeBehaviorWitnessWithSpec(raw, nil, false, testSpec); got != expected[i] {
			t.Fatalf("witness16 mismatch on %q: got=%#x want=%#x", tc, got, expected[i])
		}
		next := (i + 1) % len(cases)
		if got, want := ComputeBehaviorWitnessWithSpec(raw, []byte(cases[next]), true, testSpec), expected[i]|expected[next]<<WitnessNormShift; got != want {
			t.Fatalf("packed witness %d: got=%#x want=%#x", i, got, want)
		}
	}
	// Pure default ComputeBehaviorWitness (nil spec) must stay domain-free:
	// "0x..." hex prefix still sets WitnessMagicLead, while unconfigured vendor
	// prefixes do not set WitnessMagicLead.
	if got := ComputeBehaviorWitness([]byte("0x61646d696e313233"), nil, false); got&WitnessMagicLead == 0 {
		t.Fatalf("expected 0x prefix to set WitnessMagicLead, got %#x", got)
	}
	if got := ComputeBehaviorWitness([]byte("rO0ABXNyABFqYXZh"), nil, false); got&WitnessMagicLead != 0 {
		t.Fatalf("expected nil-spec witness to omit vendor magic bit, got %#x", got)
	}

	optsRef := StreamOptions{
		EnableInlineDecode:    true,
		MaxDecodeBytes:        8192,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		SkipLegacyMaterialize: true,
		MinC99Bytes:           1,
	}
	optsFast := optsRef
	optsFast.EnableZeroSignalFast = true
	optsFast.ZeroSignalRejectFlags = &reject

	scRef, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scRef.Close()

	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()

	// Enable local field token plan on region index 7 to verify EnableArena + syntax plan coexistence.
	if err := rs.SetLocalFieldTokenPlan(func(index int) (SyntaxOptions, TokenReducer) {
		if index == 7 {
			return SyntaxOptions{Languages: SyntaxJSON}, func(regs *TokenRegisters, tok SyntaxToken) {
				_ = regs
				_ = tok
			}
		}
		return SyntaxOptions{}, nil
	}); err != nil {
		t.Fatal(err)
	}

	var batchInputs [][]byte
	for _, tc := range cases {
		if len(tc) > 0 {
			batchInputs = append(batchInputs, []byte(tc))
		}
	}
	// Append a >regionDecodeMin (4096B) region at index 18 to test placeLongLanesArena.
	longClean := bytes.Repeat([]byte("clean_segment_value_"), 205) // 4100B
	batchInputs = append(batchInputs[:18], append([][]byte{longClean}, batchInputs[18:]...)...)

	certifiedCount := 0
	err = rs.Begin(0, optsFast, RegionLimits{}, func(index int, data []byte, sc *Scratch) {
		if _, err := prog.ScanStream(data, 0, optsRef, scRef); err != nil {
			t.Fatalf("ref ScanStream(%d) failed: %v", index, err)
		}
		if sc.witnessReady {
			t.Fatalf("region %d (%q) unexpectedly computed eager witnessReady", index, data)
		}
		if sc.EnsureBehaviorWitness(data) != scRef.EnsureBehaviorWitness(data) {
			t.Fatalf("region %d (%q) BehaviorWitness=%#x, want %#x", index, data, sc.Stats.BehaviorWitness, scRef.Stats.BehaviorWitness)
		}
		if sc.Stats.ZeroSignalCertified {
			certifiedCount++
			st, ref := &sc.Stats, &scRef.Stats
			if st.BytesTotal != ref.BytesTotal ||
				st.RawByteMask != ref.RawByteMask ||
				st.NormByteMask != ref.NormByteMask ||
				st.RawTrim != ref.RawTrim ||
				st.NormTrim != ref.NormTrim ||
				st.Digits != ref.Digits || st.Alphas != ref.Alphas ||
				st.Uppers != ref.Uppers || st.Lowers != ref.Lowers ||
				st.Spaces != ref.Spaces || st.Slashes != ref.Slashes ||
				st.Symbols != ref.Symbols || st.DistinctSyms != ref.DistinctSyms ||
				st.QuotesSingle != ref.QuotesSingle || st.QuotesDouble != ref.QuotesDouble ||
				st.RawMaxBracketNest != ref.RawMaxBracketNest ||
				st.RawBracketImb != ref.RawBracketImb ||
				st.LexUnclosedQuote != ref.LexUnclosedQuote ||
				st.Freq['%'] != ref.Freq['%'] ||
				st.HasDecoded != ref.HasDecoded ||
				st.SingleLayerURL != ref.SingleLayerURL ||
				st.QueryPlusDecoded != ref.QueryPlusDecoded ||
				st.URLDecodedUpper != ref.URLDecodedUpper ||
				st.NormLen != ref.NormLen ||
				st.URLEncBytes != ref.URLEncBytes ||
				st.NormDigits != ref.NormDigits || st.NormAlphas != ref.NormAlphas ||
				st.NormSlashes != ref.NormSlashes || st.NormSpaces != ref.NormSpaces ||
				st.NormSymbols != ref.NormSymbols ||
				sc.ZeroTrackEffects() != scRef.ZeroTrackEffects() ||
				sc.TrackHasFlag(TrackRaw, flAuth) != scRef.TrackHasFlag(TrackRaw, flAuth) ||
				sc.TrackHasFlag(TrackRaw, flShape) != scRef.TrackHasFlag(TrackRaw, flShape) ||
				(st.HasDecoded && !bytes.Equal(sc.NormBytes(), scRef.NormBytes())) {
				t.Fatalf("region %d (%q) certified stats mismatch:\ngot:  %+v\nwant: %+v", index, data, *st, *ref)
			}
			// Verify MaterializeCurrent restores full Sketch12 and full Freq on demand.
			if index == 3 {
				if err := rs.MaterializeCurrent(data, sc); err != nil {
					t.Fatalf("MaterializeCurrent failed: %v", err)
				}
				if sc.Stats.ZeroSignalCertified || sc.Stats.RawSketch12 != scRef.Stats.RawSketch12 || sc.Stats.Freq != scRef.Stats.Freq {
					t.Fatalf("MaterializeCurrent did not restore full stats on region %d", index)
				}
			}
		} else {
			if sc.TrackHasFlag(TrackRaw, flSQL) != scRef.TrackHasFlag(TrackRaw, flSQL) ||
				sc.TrackSlot(TrackRaw, slThreat) != scRef.TrackSlot(TrackRaw, slThreat) ||
				sc.Stats.B64Len != scRef.Stats.B64Len {
				t.Fatalf("uncertified region %d (%q) mismatch vs ref", index, data)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rs.EnableArena() {
		t.Fatalf("expected EnableArena() to succeed with local syntax plan active")
	}
	for i, in := range batchInputs {
		if _, err := rs.PushZeroSignal(i, in); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rs.Finish(); err != nil {
		t.Fatal(err)
	}
	if certifiedCount < 6 {
		t.Fatalf("expected at least 6 certified clean regions, got %d", certifiedCount)
	}
	// Verify secondary arena scratches [8..23] never grew > regionDecodeMin decode buffers!
	for i := 8; i < len(rs.arena.lanes); i++ {
		if sc := rs.arena.lanes[i]; sc != nil && cap(sc.normBuf) > 4096 {
			t.Fatalf("secondary arena lane %d grew large normBuf cap=%d (expected <= 4096)", i, cap(sc.normBuf))
		}
	}
}
