package ragel

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs"
)

func TestTryFastPureASCIIFlagsParity(t *testing.T) {
	b := NewBuilder()
	fAlpha := b.Flag("pure_alpha")
	fHTTP := b.Flag("http_scheme")
	fEnd := b.Flag("json_end")
	fExact := b.Flag("exact_true")
	fGuardHost := b.Flag("guard_hosts")
	fGlushkov := b.Flag("glushkov_semispace")
	fReject := b.Flag("attack_tok")
	rAuthEnd := b.Reg("auth_end")

	b.ExactTrimFlag(true, fExact, "true", "false")
	b.PrefixFlag(PrefixSOI, true, fHTTP, "http://", "https://")
	b.TrimSuffixFlag(true, fEnd, ".json", ".js")
	b.RuleFlag(fGuardHost, b.GuardPrevInSet(BuildByteSetMask("/\\"), b.LitI("hosts")))
	b.RuleFlag(fGlushkov, b.Re(`; [0-9]+x`, 0))
	b.CaptureEndOrCall(rAuthEnd, b.LitI("https://"), func(c *ActionCtx) {
		c.SetFlag(fReject)
	})
	b.RuleFlag(fReject, b.LitI("<script"))

	b.DefineParallelDFA("alpha_dfa", true, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("s1")
		for c := byte('a'); c <= 'z'; c++ {
			d.OnByte(s0, c, s1)
			d.OnByte(s0, c-32, s1)
			d.OnByte(s1, c, s1)
			d.OnByte(s1, c-32, s1)
		}
		d.OnEOFState(s1, EffectSetFlag(fAlpha))
	})

	prog, err := b.Compile(minirehs.WithMinLiteralLen(3))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	var reject [FlagWords]uint64
	reject[fReject>>6] |= uint64(1) << (fReject & 63)

	cases := []struct {
		in     string
		wantOK bool
	}{
		{"", true},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/105.0.0.0 Safari/537.36", true},
		{"https://www.shutterfly.com/prints/catalog.json", true},
		{"  true  ", true},
		{"ghosts_in_the_shell", true}, // GuardPrevInSet fails -> stays on fast path without setting fGuardHost
		{"/etc/hosts", true},          // GuardPrevInSet passes -> sets fGuardHost cleanly
		{"HelloWorld", true},
		{"<script>alert(1)</script>", false}, // hits fReject -> returns false
		{"percent%20encoded", false},         // hits inline decode trigger -> returns false
		{"line1\nline2", false},              // non-printable newline -> returns false
		{"utf8_\xc3\xa9", false},             // high byte -> returns false
	}

	opts := StreamOptions{
		EnableInlineDecode:    true,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		SkipLegacyMaterialize: true,
	}
	for _, tc := range cases {
		raw := []byte(tc.in)
		var gotFlags [FlagWords]uint64
		ok := prog.TryFastPureASCIIFlags(raw, &reject, 0, false, &gotFlags)
		if ok != tc.wantOK {
			t.Fatalf("input %q: TryFastPureASCIIFlags ok=%v, want %v", tc.in, ok, tc.wantOK)
		}
		if ok {
			if _, err := prog.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if sc.Stats.HasDecoded {
				t.Fatalf("input %q: fast path admitted input with HasDecoded=true", tc.in)
			}
			if sc.rawTrack.flags != gotFlags {
				t.Fatalf("input %q: flags mismatch:\n got=%x\nwant=%x", tc.in, gotFlags[:2], sc.rawTrack.flags[:2])
			}
		}
	}

	// Differential bit-exactness test for TryScanPureASCIIStats vs RegionScanner.
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	fullOpts := StreamOptions{
		EnableSyntaxWindow:    true,
		EnableInlineDecode:    true,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		RoleLUT:               &roles,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		SkipLegacyMaterialize: true,
	}
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()

	statSamples := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36",
		"https://www.shutterfly.com/prints?page=2&sort=popular&cachebuster=461843.4575",
		"item; 64x64_thumb.json",
		`"Google Chrome";v="105", "Not)A;Brand";v="8", "Chromium";v="105"`,
		"diner-web-grubhub",
		"WNvzWPeZKYf~oDwBcViqCwoNvF4q1crEF5NLORV_aJM6nbw03xD4bwZ~0mO47~1j5vVkprqjPrOgyIr7xXtRqnsIg4wMq5B~noEDgVP~mvWL9HJARw447s77j06CBOiE",
		"qIgPgKMW90kmrTb1XOJLGg==",
		"U2FsdGVkX19v6+8UtIAdsIhnufM7pBYxas5UMIf3olW7VMJMl9KKcrTM/dHA0s1/jMYfjnJnmVoV60+aYAj+Tw==",
		"dWlkPVlXRmxNMkUzWm1FdE1UWXhNQzAwTkRZMExXSXpPRGt0TnpNMk1UVTFOVGMzWTJNNA", // printable b64 -> must return false!
	}
	for _, s := range statSamples {
		raw := []byte(s)
		var fastSt StreamStats
		var fastEnt float64
		var fastFlags [FlagWords]uint64
		var fastRegs [MaxRegs]int32
		_, ok := prog.TryScanPureASCIIStats(raw, &roles, true, false, &reject, 0, false, &fastSt, &fastEnt, &fastFlags, &fastRegs, nil)

		var refSt StreamStats
		var refEnt float64
		var refFlags [FlagWords]uint64
		var refRegs [MaxRegs]int32
		if err := rs.Begin(0, fullOpts, RegionLimits{}, func(_ int, _ []byte, lsc *Scratch) {
			refSt = lsc.Stats
			refEnt, _ = lsc.CachedRawEntropy()
			refFlags = lsc.rawTrack.flags
			refRegs = lsc.rawTrack.regs
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.PushLiteralPlus(0, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
		if refSt.B64Len > 0 {
			if ok {
				t.Fatalf("sample %q had B64Len=%d but TryScanPureASCIIStats returned ok=true", s, refSt.B64Len)
			}
			continue
		}
		if !ok {
			t.Fatalf("expected sample %q to pass TryScanPureASCIIStats", s)
		}
		if fastSt != refSt {
			t.Fatalf("sample %q StreamStats mismatch:\ngot =%+v\nwant=%+v", s, fastSt, refSt)
		}
		if fastEnt != refEnt {
			t.Fatalf("sample %q CachedRawEntropy mismatch: got=%v want=%v", s, fastEnt, refEnt)
		}
		if fastFlags != refFlags {
			t.Fatalf("sample %q flags mismatch", s)
		}
		if fastRegs != refRegs {
			t.Fatalf("sample %q regs mismatch: got=%v want=%v", s, fastRegs, refRegs)
		}
	}

	// Second https:// in same value must fall back so CaptureEndOrCall callback runs.
	doubleURL := []byte("https://a.example.com/?next=https://b.example.com/")
	var dummySt StreamStats
	var dummyEnt float64
	var dummyFlags [FlagWords]uint64
	if _, ok := prog.TryScanPureASCIIStats(doubleURL, &roles, true, false, &reject, 0, false, &dummySt, &dummyEnt, &dummyFlags, nil, nil); ok {
		t.Fatalf("expected second CaptureEndOrCall occurrence to fall back")
	}

	// Differential bit-exactness test for TryScanHTTPFieldASCIIStats (B64Len > 0, %HH URL-encoded, and >512B).
	httpSamples := []struct {
		in          string
		literalPlus bool
		wantOK      bool
	}{
		{"dWlkPVlXRmxNMkUzWm1FdE1UWXhNQzAwTkRZMExXSXpPRGt0TnpNMk1UVTFOVGMzWTJNNA", true, true},
		{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", true, true},
		{"dkpj2n%7C2%7Cfpx%7C0%7C1745", false, true},
		{"octane%2Fshopify%2Fuid=06c528a1-3b7e-4c91-8a10-991122334455", false, true},
		{"sdk_version%3A5.10.0%2Capi%3Afetch%2Cenv%3Aproduction%2CPlatform%3AWeb", true, true},
		{"https%3A%2F%2Fwww.wayfair.com%2Frugs%2Fpdp%2Farea-rug.html%3Fpiid%3D98426028%2C98426029", true, true},
		{"{%22customer%22:1728672419%2C%22cart%22:%22empty%22%2C%22region%22:%22US-CA%22}", false, true},
		{"%20abc%20", true, true},
		{"%20ab", true, true},
		{"%3cscript%3ealert(1)%3c%2fscript%3e", true, false}, // hits fReject on TrackDecoded -> must reject!
		{"double%2520encode", true, false},                   // %25 decodes to '%' -> must fall back!
	}
	for _, tc := range httpSamples {
		raw := []byte(tc.in)
		var normBuf [2048]byte
		var packed [512]uint32
		var fastSt StreamStats
		var fastEnt float64
		var rawFlags, decFlags [FlagWords]uint64
		var rawRegs, decRegs [MaxRegs]int32
		var rawCat, decCat uint32
		gotNorm, _, _, ok := prog.TryScanHTTPFieldASCIIStats(
			raw, &roles, true, false, tc.literalPlus, false,
			&reject, &reject, 0, normBuf[:],
			&fastSt, &fastEnt, &rawFlags, &decFlags, &rawRegs, &decRegs, &rawCat, &decCat, packed[:0],
		)
		if ok != tc.wantOK {
			t.Fatalf("TryScanHTTPFieldASCIIStats(%q): ok=%v, want %v", tc.in, ok, tc.wantOK)
		}
		if !ok {
			continue
		}
		var refSt StreamStats
		var refEnt float64
		var refRawFlags, refDecFlags [FlagWords]uint64
		var refRawRegs, refDecRegs [MaxRegs]int32
		var refNorm []byte
		if err := rs.Begin(0, fullOpts, RegionLimits{}, func(_ int, _ []byte, lsc *Scratch) {
			refSt = lsc.Stats
			refEnt, _ = lsc.CachedRawEntropy()
			refRawFlags = lsc.rawTrack.flags
			refRawRegs = lsc.rawTrack.regs
			if lsc.Stats.HasDecoded {
				refDecFlags = lsc.decTrack.flags
				refDecRegs = lsc.decTrack.regs
				refNorm = append([]byte(nil), lsc.NormBytes()...)
			}
		}); err != nil {
			t.Fatal(err)
		}
		var pushErr error
		if tc.literalPlus {
			_, pushErr = rs.PushLiteralPlus(0, raw)
		} else {
			_, pushErr = rs.Push(0, raw)
		}
		if pushErr != nil {
			t.Fatal(pushErr)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
		if fastSt != refSt {
			t.Fatalf("HTTP sample %q StreamStats mismatch:\ngot =%+v\nwant=%+v", tc.in, fastSt, refSt)
		}
		if fastEnt != refEnt {
			t.Fatalf("HTTP sample %q entropy mismatch: got=%v want=%v", tc.in, fastEnt, refEnt)
		}
		if rawFlags != refRawFlags || rawRegs != refRawRegs {
			t.Fatalf("HTTP sample %q raw flags/regs mismatch", tc.in)
		}
		if fastSt.HasDecoded {
			if !bytes.Equal(gotNorm, refNorm) {
				t.Fatalf("HTTP sample %q norm mismatch: got=%q want=%q", tc.in, gotNorm, refNorm)
			}
			if decFlags != refDecFlags || decRegs != refDecRegs {
				t.Fatalf("HTTP sample %q dec flags/regs mismatch", tc.in)
			}
		}
	}
}
