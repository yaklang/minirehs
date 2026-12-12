package ragel

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// Exercise all post-fork byte classes, including continuations that cannot
// start a decode on their own. Reuse both scratch buffers for every case.
func TestDecoderAndProductParity(t *testing.T) {
	b := NewBuilder()
	hits, calls := b.Slot("hits"), b.Slot("calls")
	last := b.Reg("last")
	seen := b.Flag("seen")
	b.OnMatch(b.Lit("resume"), func(ctx *ActionCtx) { ctx.AddSlot(calls, 1) })
	b.DefineParallelDFA("counter", true, func(d *ParallelDFABuilder) {
		d.OnSet(d.Start(), "%+", d.Start(), EffectAddSlot(hits, 1))
		d.OnByte(d.Start(), 'X', d.Start(), EffectSetReg(last, 42))
		d.OnByte(d.Start(), 'e', d.Start(), EffectAddReg(last, 1))
		d.OnDefault(d.Start(), d.Start())
		d.EOFSetFlag(d.Start(), seen)
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	got, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	want, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer want.Close()
	opts := StreamOptions{CollectMorphology: true, EnableWindowEntropy: true, EnableSketch12: true,
		EnableInlineDecode: true, EnableSyntaxWindow: true, MaxDecodeBytes: 128 << 10}
	check := func(label string, raw []byte) {
		t.Helper()
		ctx, err := p.ScanStream(raw, 0, opts, got)
		if err != nil {
			t.Fatal(err)
		}
		refCtx, err := ref.ScanStream(raw, 0, opts, want)
		if err != nil {
			t.Fatal(err)
		}
		if ctx != refCtx || got.Stats != want.Stats || !bytes.Equal(got.NormBytes(), want.NormBytes()) {
			t.Fatalf("%s context, stats or normalization mismatch (lengths %d/%d, layers %d/%d)",
				label, got.Stats.NormLen, want.Stats.NormLen, got.Stats.NestedLayers, want.Stats.NestedLayers)
		}
		if got.Slot(hits) != want.Slot(hits) || got.Slot(calls) != want.Slot(calls) ||
			got.Reg(last) != want.Reg(last) || !got.HasFlag(seen) {
			t.Fatalf("%s product or callback effects differ", label)
		}
		for i := range got.NormBytes() {
			a, z := got.NormRawRange(i, i+1)
			c, d := want.NormRawRange(i, i+1)
			if a != c || z != d {
				t.Fatalf("%s byte %d mapped to %d..%d, want %d..%d", label, i, a, z, c, d)
			}
		}
	}
	for i := 0; i < 256; i++ {
		check(fmt.Sprintf("byte-%02x", i), []byte("a%20X+ABC"+string([]byte{byte(i)})+"20resume%2526tail"))
	}
	for _, n := range []int{9, 10, 11, 23, 24, 25, 511, 512, 1079, 1080, 1081, 2047, 2048, 2049, 8200} {
		check(fmt.Sprintf("stable-%d", n), []byte("%20"+strings.Repeat("a", n-3)))
		pad := strings.Repeat("X", n)
		check(fmt.Sprintf("short-%d", n), []byte("%20"+pad+"%252Fresume"))
		check(fmt.Sprintf("nested-%d", n), []byte("%2520"+pad+"http%2509s:abc"+pad+"%252520resume"))
	}
	for i, s := range []string{
		"x%20b''c;d\"\"e", "%20a\\\\b\\\\c\\\\d\\\\e;", "%20abcdef$\\{key\\}::tail",
		"%20a\\\",\\\"b\\\",\\\"c", "a+%20b*/*c*/resume", "%20abc\\41\\42\\43end",
		"a%20bc/*" + strings.Repeat("1", 1022) + "*/d", "%20name%09attr%0D%0Atail",
	} {
		check(fmt.Sprintf("strip-%d", i), []byte(s))
	}
}

func TestFormPrefixAndDecodeLimit(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("word"), b.LitI("word"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	keys := strings.Repeat("&size=2", 2048)
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			raw, want string
			budget    int
		}{
			{"a+b" + keys + "%20end", "a b" + keys + " end", 128 << 10},
			{"a+b" + keys + "%20end", "", len(keys) + 3},
			{"a+b" + keys + " %20end", "a+b" + keys + "  end", 128 << 10},
			{"a" + keys + "x+y&size=2%20end", "a" + keys + "x y&size=2 end", 128 << 10},
			{"a" + keys + "%20end", "a" + keys + " end", 128 << 10},
			{"alpha+beta&size=2", "", 128 << 10},
		} {
			_, err := engine.ScanStream([]byte(tc.raw), 0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: tc.budget}, sc)
			if err != nil {
				t.Fatal(err)
			}
			if string(sc.NormBytes()) != tc.want {
				t.Fatalf("length %d budget %d normalized length %d, want %d", len(tc.raw), tc.budget, len(sc.NormBytes()), len(tc.want))
			}
		}
		sc.Close()
	}
}

func BenchmarkStreamDecode(b *testing.B) {
	builder := NewBuilder()
	builder.RuleFlag(builder.Flag("word"), builder.LitI("word"))
	p, err := builder.Compile()
	if err != nil {
		b.Fatal(err)
	}
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		b.Fatal(err)
	}
	defer sc.Close()
	opts := StreamOptions{EnableInlineDecode: true, EnableSketch12: true, CollectMorphology: true, EnableWindowEntropy: true}
	opts.MaxDecodeBytes = 128 << 10
	for _, tc := range []struct{ name, s string }{
		{"keys", strings.Repeat("&size=2", 32)},
		{"plain", "Simple-plain-text-Item-042-itemXXname "},
		{"form", "%20This-is-ordinary-MiXed-Text.12345+one"},
		{"nested", "%2574est%2520and%2520others%2F%2526"},
	} {
		for _, k := range []int{1, 8, 128} {
			in := []byte(strings.Repeat(tc.s, k))
			if tc.name == "keys" {
				in = append(in, "&label=local%20time"...)
			}
			b.Run(fmt.Sprintf("%s/%d", tc.name, len(in)), func(b *testing.B) {
				b.SetBytes(int64(len(in)))
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if _, err := p.ScanStream(in, 0, opts, sc); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
