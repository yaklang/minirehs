package ragel

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestBase64PriorityPrefixConfigAndParity(t *testing.T) {
	prevPfx, _ := Base64PriorityPrefix()
	prevAliases := PercentAliasTable()
	defer func() {
		SetBase64PriorityPrefix(prevPfx)
		_ = SetPercentAliasTable(prevAliases)
	}()

	// 1. Default disabled (b64_pfx_len == 0): "eyJ" has no special priority over a longer Base64 run.
	SetBase64PriorityPrefix([3]byte{})
	bOff := NewBuilder()
	bOff.RuleFlag(bOff.Flag("probe"), bOff.Lit("probe"))
	pOff, err := bOff.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer pOff.Close()
	goOff := pOff.PureGoView()

	shortTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) // starts with "eyJ", len 18
	longTok := base64.StdEncoding.EncodeToString([]byte("longer payload text 0123456789"))
	sample := []byte("hdr=" + shortTok + ".x&body=" + longTok)
	opts := StreamOptions{
		EnableBase64Peek:    true,
		EnableInlineDecode:  true,
		CollectMorphology:   true,
		EnableSketch12:      true,
		EnableWindowEntropy: true,
	}

	scC, err := pOff.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scC.Close()
	scGo, err := goOff.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer scGo.Close()

	if _, err := pOff.ScanStream(sample, 0, opts, scC); err != nil {
		t.Fatal(err)
	}
	if _, err := goOff.ScanStream(sample, 0, opts, scGo); err != nil {
		t.Fatal(err)
	}
	if scC.Stats != scGo.Stats || !bytes.Equal(scC.B64Bytes(), scGo.B64Bytes()) {
		t.Fatalf("disabled prefix parity mismatch: C=%q Go=%q", scC.B64Bytes(), scGo.B64Bytes())
	}
	if bytes.Contains(scC.B64Bytes(), []byte(`"alg":"none"`)) {
		t.Fatalf("expected disabled priority prefix to skip shorter eyJ token, got %q", scC.B64Bytes())
	}
	if string(scC.B64Bytes()) != "longer payload text 0123456789" {
		t.Fatalf("expected longest token only, got %q", scC.B64Bytes())
	}

	// 2. Arbitrary custom 3-byte prefixes (including repeated leading byte "SSB", all-lowercase "amd", and "eyJ").
	for _, tc := range []struct {
		name string
		pfx  [3]byte
		tok  string
	}{
		{
			name: "repeated_lead_SSB",
			pfx:  [3]byte{'S', 'S', 'B'},
			tok:  base64.RawURLEncoding.EncodeToString([]byte("I am demo text!!")),
		},
		{
			name: "lowercase_amd",
			pfx:  [3]byte{'a', 'm', 'd'},
			tok:  base64.RawURLEncoding.EncodeToString([]byte("jga demo text!")),
		},
		{
			name: "json_b64_eyJ",
			pfx:  [3]byte{'e', 'y', 'J'},
			tok:  shortTok,
		},
	} {
		tok := tc.tok
		if !strings.HasPrefix(tok, string(tc.pfx[:])) {
			t.Fatalf("%s: generated token %q does not start with %q", tc.name, tok, tc.pfx[:])
		}
		SetBase64PriorityPrefix(tc.pfx)
		b := NewBuilder()
		b.GateToggle(CtxMarkdownFence, b.Lit("```"))
		b.RuleFlag(b.Flag("hit"), b.Lit("hit"))
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		ref := p.PureGoView()
		cSc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		gSc, err := ref.NewScratch()
		if err != nil {
			t.Fatal(err)
		}

		// Test every alignment offset 0..33 across NEON 16B / AVX2 32B boundaries,
		// overlapping prefix runs ("a" + tok), whole-token path, and fences.
		var inputs [][]byte
		for pad := 0; pad <= 33; pad++ {
			pre := strings.Repeat("!", pad)
			inputs = append(inputs,
				[]byte(pre+tok+"."+longTok),
				[]byte(pre+string(tc.pfx[0])+tok+"."+longTok),
			)
		}
		inputs = append(inputs,
			[]byte(tok),
			[]byte("```\n"+tok+"\n``` "+longTok),
		)

		for idx, in := range inputs {
			if _, err := p.ScanStream(in, 0, opts, cSc); err != nil {
				t.Fatal(err)
			}
			if _, err := ref.ScanStream(in, 0, opts, gSc); err != nil {
				t.Fatal(err)
			}
			if cSc.Stats != gSc.Stats || !bytes.Equal(cSc.B64Bytes(), gSc.B64Bytes()) ||
				cSc.b64State.pfxMatched != gSc.b64State.pfxMatched ||
				cSc.b64State.pfxStart != gSc.b64State.pfxStart ||
				cSc.b64State.pfxEnd != gSc.b64State.pfxEnd {
				t.Fatalf("%s[%d] parity mismatch: C=(matched=%v [%d:%d] %q) Go=(matched=%v [%d:%d] %q)",
					tc.name, idx,
					cSc.b64State.pfxMatched, cSc.b64State.pfxStart, cSc.b64State.pfxEnd, cSc.B64Bytes(),
					gSc.b64State.pfxMatched, gSc.b64State.pfxStart, gSc.b64State.pfxEnd, gSc.B64Bytes())
			}
			if !cSc.b64State.pfxMatched {
				t.Fatalf("%s[%d]: expected pfxMatched=true for input %q", tc.name, idx, in)
			}
		}

		// Also verify ScanStreamBatch parity across the whole slice.
		batchC := make([]*Scratch, len(inputs))
		batchG := make([]*Scratch, len(inputs))
		for i := range inputs {
			batchC[i], err = p.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			batchG[i], err = ref.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := p.ScanStreamBatch(inputs, 0, opts, batchC); err != nil {
			t.Fatal(err)
		}
		if err := ref.ScanStreamBatch(inputs, 0, opts, batchG); err != nil {
			t.Fatal(err)
		}
		for i := range inputs {
			if batchC[i].Stats != batchG[i].Stats || !bytes.Equal(batchC[i].B64Bytes(), batchG[i].B64Bytes()) {
				t.Fatalf("%s batch[%d] mismatch: C=%q Go=%q", tc.name, i, batchC[i].B64Bytes(), batchG[i].B64Bytes())
			}
			batchC[i].Close()
			batchG[i].Close()
		}
		cSc.Close()
		gSc.Close()
		p.Close()
	}
}

func TestPercentAliasTableConfigAndParity(t *testing.T) {
	prevAliases := PercentAliasTable()
	defer func() { _ = SetPercentAliasTable(prevAliases) }()

	// Validation checks.
	if err := SetPercentAliasTable(make([]PercentAlias, MaxPercentAliases+1)); err == nil {
		t.Fatal("expected error when exceeding MaxPercentAliases")
	}
	if err := SetPercentAliasTable([]PercentAlias{{Pair1: [2]byte{'b', 'g'}, Pair2: [2]byte{'q', 'f'}, Out: 0}}); err == nil {
		t.Fatal("expected error for zero Out byte")
	}
	if err := SetPercentAliasTable([]PercentAlias{{Pair1: [2]byte{'%', 'g'}, Pair2: [2]byte{'q', 'f'}, Out: '/'}}); err == nil {
		t.Fatal("expected error for '%' inside pair")
	}
	if err := SetPercentAliasTable([]PercentAlias{
		{Pair1: [2]byte{'b', 'g'}, Pair2: [2]byte{'q', 'f'}, Out: '/'},
		{Pair1: [2]byte{'B', 'G'}, Pair2: [2]byte{'Q', 'F'}, Out: '\\'},
	}); err == nil {
		t.Fatal("expected error for duplicate case-insensitive pair")
	}

	opts := StreamOptions{EnableInlineDecode: true, CollectMorphology: true}

	// 1. Empty table: %bg%qf is NOT decoded.
	if err := SetPercentAliasTable(nil); err != nil {
		t.Fatal(err)
	}
	bEmpty := NewBuilder()
	bEmpty.RuleFlag(bEmpty.Flag("x"), bEmpty.Lit("etc"))
	pEmpty, err := bEmpty.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer pEmpty.Close()
	goEmpty := pEmpty.PureGoView()
	scEC, _ := pEmpty.NewScratch()
	defer scEC.Close()
	scEG, _ := goEmpty.NewScratch()
	defer scEG.Close()
	rawNoAlias := []byte("..%bg%qfetc%BG%QFpasswd")
	if _, err := pEmpty.ScanStream(rawNoAlias, 0, opts, scEC); err != nil {
		t.Fatal(err)
	}
	if _, err := goEmpty.ScanStream(rawNoAlias, 0, opts, scEG); err != nil {
		t.Fatal(err)
	}
	if scEC.Stats != scEG.Stats || scEC.Stats.HasDecoded {
		t.Fatalf("expected empty alias table not to decode %%bg%%qf: C.HasDecoded=%v Go.HasDecoded=%v",
			scEC.Stats.HasDecoded, scEG.Stats.HasDecoded)
	}

	// 2. Registered alias table (including hex-lead & printable-hex-lead custom alias).
	if err := SetPercentAliasTable([]PercentAlias{
		{Pair1: [2]byte{'b', 'g'}, Pair2: [2]byte{'q', 'f'}, Out: '/'},
		{Pair1: [2]byte{'c', '0'}, Pair2: [2]byte{'q', 'f'}, Out: '/'},
		{Pair1: [2]byte{'c', '0'}, Pair2: [2]byte{'9', 'v'}, Out: '/'},
		{Pair1: [2]byte{'c', '1'}, Pair2: [2]byte{'p', 'c'}, Out: '\\'},
		{Pair1: [2]byte{'2', 'f'}, Pair2: [2]byte{'z', 'z'}, Out: '/'},
	}); err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	b.RuleFlag(b.Flag("etc"), b.Lit("etc"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	scC, _ := p.NewScratch()
	defer scC.Close()
	scGo, _ := ref.NewScratch()
	defer scGo.Close()

	cases := []struct {
		in   string
		want string
	}{
		{"..%bg%qfetc%BG%QFpasswd", "../etc/passwd"},
		{"..%c0%qfetc%C0%9Vpasswd", "../etc/passwd"},
		{"..%c1%pcwindows%C1%PCsystem32", `..\windows\system32`},
		{"%25bg%25qfetc%25c0%25qfpasswd", "/etc/passwd"},
		{"prefix%20..%2f%zzetc%2F%ZZpasswd", "prefix ../etc/passwd"},
		{"prefix%20..%2f%20etc", "prefix ../ etc"},
	}
	for _, tc := range cases {
		in := []byte(tc.in)
		if _, err := p.ScanStream(in, 0, opts, scC); err != nil {
			t.Fatal(err)
		}
		if _, err := ref.ScanStream(in, 0, opts, scGo); err != nil {
			t.Fatal(err)
		}
		if string(scC.NormBytes()) != tc.want {
			t.Fatalf("C99 decode(%q) = %q, want %q", tc.in, scC.NormBytes(), tc.want)
		}
		if string(scGo.NormBytes()) != tc.want {
			t.Fatalf("Go decode(%q) = %q, want %q", tc.in, scGo.NormBytes(), tc.want)
		}
		if scC.Stats != scGo.Stats {
			t.Fatalf("Stats mismatch for %q:\n  C =%+v\n  Go=%+v", tc.in, scC.Stats, scGo.Stats)
		}
	}
}
