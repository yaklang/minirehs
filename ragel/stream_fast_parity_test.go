package ragel

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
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
	// Exercise specialized and general modes on the same scratch.
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	opts.EnableBase64Peek = true
	opts.RoleLUT = &roles
	// Compare first-occurrence accumulation against the independent Go
	// implementation, with both native-only and split windows. Reuse the
	// same frequency buffer across all-distinct and repeated inputs.
	for _, window := range []string{
		"abcdefghijklmnopqrstuvwx", strings.Repeat("\x00", 24),
		"aaabbbbbbbcccccddxxxyyzz", "yrzrt0123456789\xffaaaaaaxy",
	} {
		check("win24", []byte(window+window+window))
		check("win24-resume", []byte(window+"resume"+window+window))
	}
	// The entropy stride changes above 512 bytes. Two completed
	// windows can overlap, touch or have a gap. Try mixed first-seen
	// orders, an unpaired tail and a callback splitting the next pair.
	const motif = "abaabaabaccddddeefghijkllllliimnop"
	for _, n := range []int{48, 59, 60, 511, 512, 513, 767, 768, 799, 800, 1024} {
		raw := bytes.Repeat([]byte(motif), n/len(motif)+1)[:n]
		check("win24-pair", raw)
		copy(raw[n/2:], "resume")
		check("win24-pair-resume", raw)
	}
	// A literal tag may be followed by an unrelated escape that reads
	// the tag age. A later entity must also survive a non-entity prefix.
	for _, suffix := range []string{
		"%3Citem%5Cz", "%3Citem%20%5Cz", "a%3Cz%3Eb", "%3Cxyz%3E",
		"%26page=1%26amp%3Btail", "%26q=%26%2335%3B", "%26amp",
		"%3Cn%26k%2520v", "%3Ca" + strings.Repeat("a", 24) + "%5Cz",
		"%22%22%26", "%24%7Bv%7D", "%2F%2A%2A%2F", "%30x2e0x2e",
	} {
		for _, n := range []int{0, 1079, 2200} {
			check("queued-lookahead", []byte("%20"+strings.Repeat("a", n)+suffix+"resume"))
		}
	}
	// The first queue folds the escaped lead. Exercise the last lane
	// of a 16-byte lookahead block and the first lane of its successor.
	for _, pos := range []int{1, 14, 15, 16, 31, 32} {
		prefix := "%41" + strings.Repeat("a", pos-1)
		for _, value := range []string{
			"%2F%2Atext%2A%2F", "%22%22", "%27%27", "%24%7B1%7D",
			"%30%582e0x2e", "%2525", "%26amp%3B", "%3Cx%3E", "%5Cu0041",
			"%00", "%C0%AF", "%0A%09%20%20", "%0D%0Aword", "雪",
		} {
			check("queued-block", []byte(prefix+value+"aa%20b%20%09c%20%0A%20"))
		}
	}
	// Cross the live drain watermark. A block ends at the last
	// unambiguous byte even if a later stage creates another escape.
	for _, prefix := range []string{"%20%20", "%41%20%20", "%41%0A", "%E4", "%3Ctag"} {
		for _, edge := range []string{"%252541", "%20", "%0A", "雪", "%3E%2526amp%253B"} {
			group := strings.Repeat("Ab/0'd+*", 4)
			text := prefix + group + edge + strings.Repeat(group, 72) + "resume%250A"
			check("live-literal-block", []byte(text))
		}
	}
	// The first whitespace can see a colon 23 bytes ahead, but not
	// 24. Introduce it on different passes, including a live drain.
	for _, colon := range []string{"%3A", "%253A", "%25253A", "x"} {
		for _, width := range []int{1, 22, 23} {
			for _, sep := range []string{"\r", "\n", "\t"} {
				piece := " htt" + strings.Repeat(sep, width) + "p" + colon + "//example.test/"
				check("queued-scheme", []byte("%20"+piece+"resume"+strings.Repeat("a", 2313)+piece))
			}
		}
	}
	// In a forked span, zero, one or three emitted bytes can precede
	// a raw callback. Check offsets and decoded state around each drain.
	for _, n := range []int{8, 1076, 1077, 1078, 1079, 1080, 1333, 1335, 2159, 3519} {
		for _, suffix := range []string{
			"\ufffd\ufeffz", "\ufffdA\ufffd", "0x2e0x2e0x2f", "0X2E0x2E0X5c",
			"%00%2526amp;", "\\41\\42", "a&amp;b", "%EF%BF%BD", "\xe2\x80\x8f",
		} {
			check("fork-step", []byte("%20"+strings.Repeat("a", n)+suffix+"resume%2Ftail"))
		}
	}
	// Move a queued escape or tag through every position of a literal
	// group. Start after the first live drain and continue across the
	// next compaction with unequal source widths and a late callback.
	for pad := 0; pad < 4; pad++ {
		for _, mid := range []string{"%2526amp%253B", "%3Cxy%5Cz%3E", "%2541", "%30x2e0x2e"} {
			text := "%20" + strings.Repeat("a", 1335+pad) + mid +
				strings.Repeat("b%43雪", 400) + "resume%2521"
			check(fmt.Sprintf("literal-group-%d-%s", pad, mid), []byte(text))
		}
	}
	// A close queued in an earlier layer cannot see a later comment.
	// Straddle the combined two-stage lookahead, also across a Go action.
	for _, closeToken := range []string{"%2a%2f", "%252a%252f"} {
		for _, gap := range []int{2159, 2160, 2161, 2267} {
			check(fmt.Sprintf("comment-order-%d-%d", len(closeToken), gap),
				[]byte("%41"+closeToken+strings.Repeat("z", gap)+"/*note*/resume"))
		}
	}
	// The length of a version run depends on the exact queue frontier.
	// Cover a drain at the end of a full queue, then a second such run.
	// Moving consumed history into the queue shifts the next capacity
	// boundary even if a single run produced the same normalized bytes.
	const version = "%252f%252a%2521"
	for _, start := range []int{962, 967, 968} {
		first := "%41" + strings.Repeat("v", start-1) + version + strings.Repeat("0", 2048-start-3)
		for _, seam := range []string{"", "resume", "0x2e0x2e0x2f"} {
			check(fmt.Sprintf("queue-history-%d-%d", start, len(seam)),
				[]byte(first+seam+strings.Repeat("r", 933)+version+strings.Repeat("1", 1190)+"x"))
		}
	}
	// Exercise event-free raw spans, raw DFA actions on hex digits,
	// identity on the second layer, and a late change after a stable prefix.
	for x := 0; x < 256; x++ {
		check(fmt.Sprintf("cookie-byte-%02x", x),
			[]byte(fmt.Sprintf("v0%%20item%%2Fkey%02d%%%02x%%20X%%2Cnext%%20resume-tail", x, x)))
	}
	for _, text := range []string{
		"%20%200%20%2F%22tag%22+0%2A%20x%20%20",
		"%20%20%20%20", "%20%20abc+0%20雪%20x%20%20",
		"%20%22%22%3B%20alpha%2F%2A%2A%2Fomega",
		"%20a%2Fb0%22xyz%22%252541%20tail",
		"%20a0%78%32%650%78%32%65", "%20a%2A%2F%252B",
		"%20a%20b%20c%0a%0D%20", "%20%00bad%80%22%20text",
	} {
		check("stable-or-fallback", []byte(text))
		check("resume-after-span", []byte(text+"resume"+text))
	}
	for _, n := range []int{7, 8, 9, 15, 31, 32, 63, 64, 65, 511, 512, 1079, 1080, 1081, 1336} {
		pad := strings.Repeat("0", n)
		check("nested-boundary", []byte("%20"+pad+"%2520abc%20resume"))
		check("packed-prefix", []byte("%20"+pad+"%20%20雪\tword +%20"))
	}
	for _, suffix := range []string{"0", "0x", "0x2e0x2e", "/", "/*", "/**/", "'", "''", "\"", "\"\""} {
		check("trigger-at-end", []byte("plain"+suffix))
		check("trigger-before-fork", []byte("plain"+suffix+"resume%20<item\ntext>"))
	}
	for b := range 256 {
		check(fmt.Sprintf("post-fork-%02x", b), append([]byte("a%20<item"), byte(b), 'a', 'Z', '>'))
	}
	for _, n := range []int{1080, 2044, 2047, 2048, 2050, 4100, 8200} {
		pad := strings.Repeat("z", n)
		check(fmt.Sprintf("queue-tail-%d", n), []byte("%20"+pad+"a%09b"+pad+"http%2509s:abc%252520resume"))
		check(fmt.Sprintf("queue-compact-%d", n), []byte("%20"+pad+"/*!"+strings.Repeat("5", 2048)+"*/x%20resume"))
	}
	opts.RoleLUT = nil
	opts.EnableBase64Peek = false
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
	// Adjacent blocks can combine packed offsets, a >255-byte source
	// gap, UTF-8 and a late substitution. Exercise all three endpoint
	// layouts, reusing the scratch with a partial final block.
	unit := "v%252520" + strings.Repeat("ab音", 13) + "/*" + strings.Repeat("z", 291) +
		"*/<x data=中文>Field_%25%32%30a/  end " + strings.Repeat("Pq", 31) + "resume"
	runs := []byte(strings.Repeat(unit, 255))
	for _, tc := range []struct {
		n      int
		bitmap bool
	}{{2267, false}, {46243, false}, {len(runs) - 3, true}, {61441, false}, {1631, false}} {
		opts.CompactLargeOffsets = tc.bitmap
		opts.MaxDecodeBytes = tc.n
		check(fmt.Sprintf("literal-span-%d", tc.n), runs[:tc.n])
	}
	// Stop partway through a plain run, including the byte that would
	// wake a decoded track. A later callback must still fire on raw.
	opts.CompactLargeOffsets = true
	buf := []byte("%252520" + strings.Repeat("xyz9", 17000) + "resume")
	for _, limit := range []int{1080, 1336, 2160, 3200, 65536, len(buf) - 4} {
		opts.MaxDecodeBytes = limit
		check(fmt.Sprintf("budget-%d", limit), buf)
	}
}

func TestStarterPairParity(t *testing.T) {
	b := NewBuilder()
	one, pair := b.Slot("one"), b.Slot("pair")
	b.RuleCount(one, 1, b.Re(`[!?][xy]?`, 0))
	b.RuleCount(pair, 1, b.Re(`[!:][a-z][0-9]?`, 0))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cm := &p.machines[0]
	if cm.starterAccept1Mask[0]&(1<<'!') == 0 || !cm.mayStart(':', []byte(":a"), 0) {
		t.Fatal("need both single and paired dormant starters")
	}
	q := p.PureGoView()
	got, ref := newContentScratch(t, p), newContentScratch(t, q)
	for _, start := range []byte("!?:.") {
		for next := -1; next < 256; next++ {
			raw := []byte("a long enough prefix ")
			raw = append(raw, start)
			if next >= 0 {
				raw = append(raw, byte(next))
			}
			if _, err := p.ScanStream(raw, 0, contentOptions(), got); err != nil {
				t.Fatal(err)
			}
			if _, err := q.ScanStream(raw, 0, contentOptions(), ref); err != nil {
				t.Fatal(err)
			}
			if got.Slot(one) != ref.Slot(one) || got.Slot(pair) != ref.Slot(pair) {
				t.Fatalf("starter %q followed by %d changed the accepted set", start, next)
			}
		}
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

// Force four separate products, then retire them one by one. A scalar
// byte with an effect must commit earlier and later transitions exactly
// once, regardless of which product produces it or where C yields.
func TestSmallProductCommitParity(t *testing.T) {
	b := NewBuilder()
	seen := b.Slot("touch")
	last := b.Reg("order")
	b.OnMatch(b.Lit("resume"), func(c *ActionCtx) { c.AddSlot(seen, 11) })
	for idx, period := range []int{23, 29, 31, 37} {
		idx, period := idx, period
		b.DefineParallelDFA(fmt.Sprintf("ring%d", idx), true, func(d *ParallelDFABuilder) {
			ring := make([]DFAState, period)
			ring[0] = d.Start()
			for i := 1; i < len(ring); i++ {
				ring[i] = d.NewState("")
			}
			for i, state := range ring {
				next := ring[(i+1)%len(ring)]
				d.OnByte(state, byte('A'+idx), DeadDFAState)
				d.OnByte(state, '!', next, EffectAddSlot(seen, int32(i+1)), EffectSetReg(last, int32(idx*100+i)))
				d.OnDefault(state, next)
			}
		})
	}
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	if len(p.prodDFAs) < 4 {
		t.Fatalf("expected independent rings, got %d products", len(p.prodDFAs))
	}
	ref := p.PureGoView()
	a, e := p.NewScratch()
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	z, e := ref.NewScratch()
	if e != nil {
		t.Fatal(e)
	}
	defer z.Close()
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	full := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableWindowEntropy: true, EnableSketch12: true, EnableInlineDecode: true, EnableSyntaxWindow: true, EnableBase64Peek: true, MaxDecodeBytes: 128 << 10}
	for _, order := range []string{"DCBA", "CADB", "ACBD", "ABCD", "DCAB"} {
		var s strings.Builder
		for _, c := range order {
			s.WriteString("%25" + strings.Repeat("91sample", 13) + "!resume!" + string(c) + "!%2520")
		}
		input := []byte(s.String())
		for _, opts := range []StreamOptions{full, {}, full} {
			ctx, e := p.ScanStream(input, 0, opts, a)
			if e != nil {
				t.Fatal(e)
			}
			want, e := ref.ScanStream(input, 0, opts, z)
			if e != nil {
				t.Fatal(e)
			}
			if ctx != want || a.Stats != z.Stats || a.Reg(last) != z.Reg(last) || a.Slot(seen) != z.Slot(seen) || !bytes.Equal(a.NormBytes(), z.NormBytes()) {
				t.Fatalf("state or effects differ in order %s", order)
			}
		}
	}
}

// A non-ASCII byte can be in either the current block or its three-byte
// history. Include callback boundaries and reuse with morphology disabled.
func TestSketchASCIIHistory(t *testing.T) {
	b := NewBuilder()
	calls := b.Slot("calls")
	b.OnMatch(b.Lit("/checkpoint/"), func(c *ActionCtx) { c.AddSlot(calls, 1) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sc := newContentScratch(t, p)
	var roles [256]byte
	for i := range roles {
		roles[i] = byte(i % 6)
	}
	for _, prefix := range []string{"", "abc/checkpoint/", strings.Repeat("A", 53) + "/checkpoint/"} {
		data := append([]byte(prefix), bytes.Repeat([]byte("abcDZ12="), 25)...)
		for high := -1; high < 132; high++ {
			if high >= 0 {
				data[len(prefix)+high] = 0x80 | byte(high)
			}
			var ref sketchAccum
			for _, x := range data {
				ref.push(x)
			}
			var want [12]float32
			ref.finish(&want)
			for _, opts := range []StreamOptions{
				{EnableSketch12: true},
				{EnableSketch12: true, CollectMorphology: true},
				{EnableSketch12: true, CollectMorphology: true, RoleLUT: &roles,
					EnableInlineDecode: true, EnableWindowEntropy: true, EnableBase64Peek: true},
			} {
				if _, err := p.ScanStream(data, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				if got := sc.Stats.RawSketch12; got != want {
					t.Fatalf("prefix=%d high=%d morphology=%t roles=%t got %v want %v",
						len(prefix), high, opts.CollectMorphology, opts.RoleLUT != nil, got, want)
				}
			}
			if high >= 0 {
				data[len(prefix)+high] = "abcDZ12="[high%8]
			}
		}
	}
}

// Exercise an interrupted sketch block, a JWT start inside a body run,
// and the range where regrouping float additions would no longer be exact.
func TestSketchCommittedBoundaries(t *testing.T) {
	b := NewBuilder()
	calls := b.Slot("callbacks")
	b.OnMatch(b.Lit("resume"), func(c *ActionCtx) { c.AddSlot(calls, 1) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	got, ref := newContentScratch(t, p), newContentScratch(t, q)
	var roles [256]byte
	for i := range roles {
		roles[i] = byte(i % 6)
	}
	o := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, EnableSketch12: true,
		EnableWindowEntropy: true, CollectMorphology: true, RoleLUT: &roles}
	for _, n := range []int{0, 1, 2, 3, 11, 12, 62, 63, 64, 65, 126, 127, 128, 129, 4095, 4096, 4097, 2396746} {
		data := bytes.Repeat([]byte("A"), n)
		data = append(data, "resume.eyJ0aXRsZSI6ImJsdWUifQ==%20"...)
		for _, windows := range []bool{true, false} {
			o.EnableSyntaxWindow = windows
			o.MaxDecodeBytes = n + 8 + n%25
			if _, err := p.ScanStream(data, 0, o, got); err != nil {
				t.Fatal(err)
			}
			if _, err := q.ScanStream(data, 0, o, ref); err != nil {
				t.Fatal(err)
			}
			if got.Slot(calls) != 1 || got.Stats != ref.Stats || !bytes.Equal(got.B64Bytes(), ref.B64Bytes()) || !bytes.Equal(got.NormBytes(), ref.NormBytes()) {
				t.Fatalf("n=%d windows=%t callback or track mismatch", n, windows)
			}
		}
	}
}

func TestStarterFilterAllPairs(t *testing.T) {
	for _, distinct := range []int{1, 7, 8, 9, 64, 256} {
		var m compiledMachine
		for b := 0; b < distinct; b++ {
			tr := starterTrigger{canAccept1: b == 0}
			j := (17*b + 11) & 255
			tr.nextValid[j>>6] |= uint64(1) << (j & 63)
			m.starters[b] = append(m.starters[b], tr)
			if tr.canAccept1 {
				m.starterAccept1Mask[b>>6] |= uint64(1) << (b & 63)
			} else if b%2 == 0 {
				m.starters[b] = append(m.starters[b], starterTrigger{nextValid: [4]uint64{1}})
			}
		}
		m.compileStarterPairs()
		for b := range m.starters {
			if m.mayStart(byte(b), []byte{byte(b)}, 0) != (b == 0) {
				t.Fatalf("incorrect EOF filter at %d", b)
			}
			for next := range 256 {
				var match bool
				for _, tr := range m.starters[b] {
					match = match || tr.canAccept1 || tr.nextValid[next>>6]&(uint64(1)<<(next&63)) != 0
				}
				got := m.mayStart(byte(b), []byte{byte(b), byte(next)}, 0)
				if got != match && (match || distinct <= 8 || b < 7) {
					t.Fatalf("rows=%d pair %02x %02x got %t want %t", distinct, b, next, got, match)
				}
			}
		}
	}
}

func TestQuarterSketchAcrossYields(t *testing.T) {
	// Model a continuation of the same-sign collision stream. No
	// prefix is replayed when crossing the float32 integer limit.
	var a sketchAccum
	for i := 0; i < 3; i++ {
		a.push('r')
	}
	a.cnt = exactSketchBytes - 320
	h, h4 := sketchHash3(a.g3), sketchHash4(a.g3<<8|'r')
	if h%12 != h4%12 || (h>>5)&1 != (h4>>6)&1 {
		t.Fatal("expected a same-sign collision")
	}
	a.acc[h%12] = float32(a.cnt-3) * signedGram(1.75, h>>5)
	for _, split := range []int{0, 1, 15, 31, 32, 63, 67, 128, 256, 287, 288, 319, 320, 321, 512} {
		buff := bytes.Repeat([]byte{'r'}, 768)
		copy(buff[688:], bytes.Repeat([]byte("abcd"), 20))
		incremental, scalar := a, a
		for _, chunk := range [][]byte{buff[:split], buff[split : split+128], buff[split+128:]} {
			incremental.pushSlice(chunk)
			for _, b := range chunk {
				scalar.push(b)
			}
			if incremental != scalar {
				t.Fatalf("mismatch at split %d count %d", split, scalar.cnt)
			}
		}
	}
}

// A silent span can end at a decoder yield, at an AC output, at the first
// byte of a dormant runner, at a line break or at the final one-byte match.
func TestDerivedTrackSilentSpan(t *testing.T) {
	type event struct {
		track                              TrackKind
		kind, start, end, rawStart, rawEnd int
	}
	var log []event
	record := func(kind int) ActionFunc {
		return func(c *ActionCtx) {
			log = append(log, event{c.Track(), kind, c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd()})
		}
	}
	b := NewBuilder()
	b.OnMatch(b.Lit("resume"), record(1))
	b.OnLinePrefixAfterBreak(true, record(2), "label:")
	b.OnMatch(b.Re(`[!?][xy]?`, 0), record(3))
	b.OnMatch(b.Re(`[:;][a-z][0-9]?`, 0), record(4))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	got, ref := newContentScratch(t, p), newContentScratch(t, q)
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, EnableSketch12: true}
	seen := [3][5]bool{}
	check := func(data []byte) {
		t.Helper()
		log = nil
		ctx, err := p.ScanStream(data, 0, opts, got)
		if err != nil {
			t.Fatal(err)
		}
		actual := log
		log = nil
		want, err := q.ScanStream(data, 0, opts, ref)
		if err != nil {
			t.Fatal(err)
		}
		if ctx != want || !slices.Equal(actual, log) || got.Stats != ref.Stats ||
			!bytes.Equal(got.B64Bytes(), ref.B64Bytes()) || !bytes.Equal(got.NormBytes(), ref.NormBytes()) {
			t.Fatalf("length %d: track or callback mismatch %v want %v", len(data), actual, log)
		}
		for _, e := range log {
			seen[e.track][e.kind] = true
		}
	}
	for _, n := range []int{0, 1, 15, 16, 31, 32, 127, 255, 256, 511, 1023, 1024, 1025, 1407, 1408, 2048, 4096} {
		pad := strings.Repeat("j", n)
		check([]byte("%20" + pad + "%72esume%0alabel: text ;a1 !y " + pad + "%3f"))
		check([]byte("%20" + pad + "!" + pad + "%72esume?"))
		if n < 256 {
			msg := []byte("blue " + pad + " resume\nlabel: text ;a1 !y ?")
			check([]byte(base64.StdEncoding.EncodeToString(msg)))
		}
	}
	for _, track := range []TrackKind{TrackDecoded, TrackBase64} {
		for kind := 1; kind <= 4; kind++ {
			if !seen[track][kind] {
				t.Fatalf("missing callback %d on track %d", kind, track)
			}
		}
	}
}

// A pause may split a block between a character and its predecessor.
// The next block also settles any spaces still pending at that point.
func TestMorphBlockLookbehind(t *testing.T) {
	p := contentProgram(t)
	q := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	for _, offset := range []int{0, 1, 2, 13, 14, 15, 16, 17, 29, 30, 31, 32, 239, 254, 255, 256} {
		for _, transit := range []string{"AaAbB", "abcabc/././.", "\x00\x00\x00", "\t\v\r \n", "\n                      ", "a[({\"b\"})]c", "甲.T", "pauseAa", "pause\t\n  "} {
			for _, lead := range []string{" ", "x", "aA"} {
				prefix := strings.Repeat(lead, offset)
				raw := []byte(prefix + transit + strings.Repeat("Bc!..abc", 12) + " \t\r\n")
				if _, err := p.ScanStream(raw, 0, opts, got); err != nil {
					t.Fatal(err)
				}
				if _, err := q.ScanStream(raw, 0, opts, want); err != nil {
					t.Fatal(err)
				}
				if got.Stats != want.Stats {
					t.Fatalf("prefix %d pattern %q boundary %q: stream stats differ", len(prefix), lead, transit)
				}
			}
		}
	}
}

// A leading byte can end a vector block. A malformed continuation must
// invalidate UTF-8 without stopping the independent ASCII run counter.
func TestMorphUTF8BlockBoundaries(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("word"), b.Lit("mark"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	got, ref := newContentScratch(t, p), newContentScratch(t, q)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	for _, n := range []int{0, 14, 15, 16, 29, 30, 31, 32, 253, 254, 255, 256} {
		for _, edge := range []string{"🦊", "é", "\xc2", "\xe2\x82", "\xf0\x9f\x90", "\xff\x80\x81"} {
			raw := []byte(strings.Repeat("x", n) + edge + strings.Repeat("a", 256) + "甲" + strings.Repeat("r", 317) + "乙")
			for _, windows := range []bool{false, true} {
				opts.EnableSyntaxWindow = windows
				if _, err := p.ScanStream(raw, 0, opts, got); err != nil {
					t.Fatal(err)
				}
				if _, err := q.ScanStream(raw, 0, opts, ref); err != nil {
					t.Fatal(err)
				}
				if got.Stats != ref.Stats || got.Stats.ValidUTF8 != utf8.Valid(raw) {
					t.Fatalf("prefix %d edge %x windows %v: stats differ", n, edge, windows)
				}
			}
		}
	}
}

// Anchors are relative to the entire track. Resuming after an action
// or a line break must not re-arm a begin-text expression.
func TestStarterAnchorScope(t *testing.T) {
	b := NewBuilder()
	start, line, mixed := b.Slot("start"), b.Slot("line"), b.Slot("mixed")
	b.RuleCount(start, 1, b.Re(`^[xy][a-z]+!`, 0))
	b.RuleCount(line, 1, b.Re(`(?m)^[xy][a-z]+!`, 0))
	b.RuleCount(mixed, 1, b.Re(`(?:^[xy][a-z]+!|[xy][0-9]+!)`, 0))
	b.OnMatch(b.Lit("pause"), func(c *ActionCtx) {})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.machines[0].soiStarters['x'] {
		t.Fatal("expected a start-only candidate")
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc := newContentScratch(t, engine)
		for _, tc := range []struct {
			raw                string
			track              TrackKind
			start, line, mixed int32
		}{
			{"xabc! pause xyz!\nyabc! x123! end of test", TrackRaw, 1, 2, 2},
			{"pausexabc! x123! yabc! and more", TrackRaw, 0, 0, 1},
			{"%78abc! pause xyz!%0ayabc! x123! end of test", TrackDecoded, 1, 2, 2},
		} {
			if _, err := engine.ScanStream([]byte(tc.raw), 0, contentOptions(), sc); err != nil {
				t.Fatal(err)
			}
			a, z, m := sc.TrackSlot(tc.track, start), sc.TrackSlot(tc.track, line), sc.TrackSlot(tc.track, mixed)
			if a != tc.start || z != tc.line || m != tc.mixed {
				t.Fatalf("%q: got %d/%d/%d, want %d/%d/%d", tc.raw, a, z, m, tc.start, tc.line, tc.mixed)
			}
		}
	}
}

// Every acceptance and every unresolved prefix must reach the normal
// dispatcher. Include a multiword expression and overlapping starts.
func TestDormantPrefixBoundaries(t *testing.T) {
	b := NewBuilder()
	key, long, count := b.Slot("key"), b.Slot("long"), b.Slot("overlap")
	b.RuleCount(key, 1, b.Re(`[?&][a-z]+=[0-9]`, 0))
	b.RuleCount(long, 1, b.Re(`[?&][a-z]{1,96}:[0-9]`, 0))
	b.OnMatch(b.Re(`[ab]+!`, 0), func(c *ActionCtx) { c.AddSlot(count, 1) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	sc, want := newContentScratch(t, p), newContentScratch(t, ref)
	opts := contentOptions()
	opts.MaxDecodeBytes = 1 << 16
	for _, n := range []int{1, 2, 12, 13, 14, 15, 16, 17, 18, 31, 63, 64, 95, 96, 97} {
		name := strings.Repeat("k", n)
		for _, pad := range []int{0, 1021, 2159, 4093} {
			raw := []byte("%20" + strings.Repeat("z", pad) + "&" + name + "=1&" + name + ":2&" + name + "=z&" + name + "%3D3&ababa!" + strings.Repeat("x", 32))
			for _, v := range []struct {
				p  *Program
				sc *Scratch
			}{{p, sc}, {ref, want}} {
				if _, err := v.p.ScanStream(raw, 0, opts, v.sc); err != nil {
					t.Fatal(err)
				}
			}
			if sc.Stats != want.Stats || !bytes.Equal(sc.NormBytes(), want.NormBytes()) {
				t.Fatalf("n=%d pad=%d stats or bytes changed", n, pad)
			}
			for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
				for _, id := range []SlotID{key, long, count} {
					got, w := sc.TrackSlot(tr, id), want.TrackSlot(tr, id)
					if got != w {
						t.Fatalf("n=%d pad=%d track=%d slot=%d got %d, want %d", n, pad, tr, id, got, w)
					}
				}
			}
			if sc.TrackSlot(TrackRaw, key) != 1 || sc.TrackSlot(TrackDecoded, key) != 2 || sc.TrackSlot(TrackRaw, count) != 5 || (sc.TrackSlot(TrackRaw, long) != 0) != (n <= 96) {
				t.Fatalf("missed match n=%d pad=%d", n, pad)
			}
		}
	}
}

// Fill the shared probe table with disjoint, bounded expressions. Even
// the last rule must run when the compiler has no rows left for it.
func TestDormantPrefixTableLimit(t *testing.T) {
	b := NewBuilder()
	hits := b.Slot("hits")
	var raw strings.Builder
	for c := 'a'; c <= 't'; c++ {
		b.RuleCount(hits, 1, b.Re(fmt.Sprintf(`[%c%c][0-9]{1,24}[?!]`, c, c-'a'+'A'), 0))
		fmt.Fprintf(&raw, "%c12345678901234567890! %c12345. ", c, c)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc := newContentScratch(t, engine)
		if _, err := engine.ScanStream([]byte(raw.String()), 0, contentOptions(), sc); err != nil {
			t.Fatal(err)
		}
		if n := sc.TrackSlot(TrackRaw, hits); n != 20 {
			t.Fatalf("got %d matches, want 20", n)
		}
	}
}

func TestLegacyMergeAcrossQuietTracks(t *testing.T) {
	b := NewBuilder()
	id := b.Chain("word", 0, Step(b.Cat(3, b.Lit("foo"))))
	seen := b.Flag("seen")
	b.RuleFlag(seen, b.Lit("plain"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sc := newContentScratch(t, p)
	for _, tc := range []struct {
		raw     string
		hits    uint16
		decoded bool
	}{
		{"%66oo %66oo", 2, true},
		{"%70lain", 0, true},
		{"foo foo", 2, false},
		{"%70lain", 0, true},
		{"foo %20", 2, true},
		{"unrelated", 0, false},
	} {
		if _, err := p.ScanStream([]byte(tc.raw), 0, contentOptions(), sc); err != nil {
			t.Fatal(err)
		}
		if sc.Stats.HasDecoded != tc.decoded || sc.ChainHits[id] != tc.hits || sc.CatHits[3] != tc.hits ||
			(tc.hits == 0 && (sc.Bigram[3][3] != 0 || sc.UnfencedSpanFrom[id] != -1)) ||
			(tc.raw == "%70lain" && !sc.TrackHasFlag(TrackDecoded, seen)) {
			t.Fatalf("%q: hits=%d cat=%d span=%d", tc.raw, sc.ChainHits[id], sc.CatHits[3], sc.UnfencedSpanFrom[id])
		}
	}
}

func TestMorphRoleTableBounds(t *testing.T) {
	// Include every position and every possible high bit. An invalid
	// byte near the end must not be hidden by a carry from its neighbor.
	var lut [256]byte
	opts := StreamOptions{CollectMorphology: true, RoleLUT: &lut}
	for i := range lut {
		for v := 0; v < 256; v++ {
			lut[i] = byte(v)
			if opts.validRoles() != (v < 6) {
				t.Fatalf("role[%d]=%d", i, v)
			}
		}
		lut[i] = 5
	}
	p := contentProgram(t)
	raw := []byte(strings.Repeat("a", 256))
	sc := newContentScratch(t, p)
	if _, err := p.ScanStream(raw, 0, opts, sc); err != nil {
		t.Fatal(err)
	}
	before := sc.Stats
	lut['a'] = 6
	if _, err := p.ScanStream(raw, 0, opts, sc); err != errInvalidRoleLUT {
		t.Fatalf("single: %v", err)
	}
	opts.CollectMorphology, opts.ContentMinBytes = false, 1
	if err := p.ScanStreamBatch([][]byte{raw}, 0, opts, []*Scratch{sc}); err != errInvalidRoleLUT {
		t.Fatalf("batch: %v", err)
	}
	if sc.Stats != before {
		t.Fatal("invalid table accepted into a scanner lane")
	}
}

func TestMorphRoleCountBoundaries(t *testing.T) {
	p := contentProgram(t)
	q := p.PureGoView()
	got, ref := newContentScratch(t, p), newContentScratch(t, q)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	for _, n := range []int{95, 96, 97, 127, 128, 191, 192, 1007, 1008, 1023, 1024, 1025, 2016, 2049, 65537} {
		raw := make([]byte, n)
		for _, constant := range []bool{true, false} {
			for i := range raw {
				raw[i] = 'A' // role 5, the highest packed column
				if !constant {
					raw[i] = byte(i * 197)
				}
			}
			for _, windows := range []bool{true, false} {
				opts.EnableSyntaxWindow = windows
				for _, data := range [][]byte{raw, append([]byte("a.pausetrim"), raw...)} {
					if _, err := p.ScanStream(data, 0, opts, got); err != nil {
						t.Fatal(err)
					}
					if _, err := q.ScanStream(data, 0, opts, ref); err != nil {
						t.Fatal(err)
					}
					if got.Stats != ref.Stats {
						t.Fatalf("n=%d prefix=%d constant=%v syntax=%v", n, len(data)-n, constant, windows)
					}
				}
			}
		}
	}
}

// EOF runs for a parked machine. Its callback can enter a later machine
// on this same track, without visiting an earlier registration twice.
func TestStandaloneEOFEntryOrder(t *testing.T) {
	b := NewBuilder()
	n := b.Slot("terminal visits")
	var last DFAID
	first := b.DefineParallelDFA("parked", false, func(d *ParallelDFABuilder) {
		parked := d.NewState("parked")
		d.OnByte(d.Start(), 'p', parked, EffectPark())
		d.EOFAction(parked, func(c *ActionCtx) { c.AddSlot(n, 1); c.EnterDFA(last) })
		d.EOFAddSlot(d.Start(), n, 100)
	})
	for i := 1; i < MaxParallelDFAs-1; i++ {
		b.DefineParallelDFA(fmt.Sprintf("empty-%d", i), false, nil)
	}
	last = b.DefineParallelDFA("last", false, func(d *ParallelDFABuilder) {
		d.OnEOFState(d.Start(), EffectAddSlot(n, 10), EffectRestartDFA(first))
	})
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) { c.EnterDFA(first) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc := newContentScratch(t, pr)
		for _, tc := range []struct {
			raw  string
			want int32
		}{
			{"!p" + strings.Repeat("z", 256), 11}, {"", 0}, {"!p", 11}, {"!", 100}, {"!x", 0}, {"x", 0},
		} {
			if _, err := pr.ScanStream([]byte(tc.raw), 0, StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			if v := sc.Slot(n); v != tc.want {
				t.Fatalf("%q: slot %d, want %d", tc.raw, v, tc.want)
			}
		}
	}
}

// Keep accepting short prefixes even when the remaining bytes cannot
// continue the trie. The other two tries must still see line breaks.
func TestAnchoredPrefixLookahead(t *testing.T) {
	type event struct {
		track                    TrackKind
		id, start, end, from, to int
	}
	var calls []event
	on := func(id int) ActionFunc {
		return func(c *ActionCtx) {
			calls = append(calls, event{c.Track(), id, c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd()})
		}
	}
	b := NewBuilder()
	exact := b.Flag("exact")
	b.ExactTrimFlag(true, exact, "go", "hint")
	b.OnPrefix(PrefixSOI, false, on(1), "A", "Abcd")
	b.OnPrefix(PrefixSOI, true, on(2), "xy", "xyzp", "cat")
	b.OnPrefix(PrefixTrimSOI, false, on(3), "fox", "foo", "m", "pb")
	b.OnPrefixTrack(PrefixSOI, TrackMaskDecoded, true, on(4), "dog")
	b.OnPrefixTrack(PrefixSOI, TrackMaskBase64, false, on(5), "blue")
	b.OnLinePrefixAfterBreak(false, on(6), "line")
	b.OnLinePrefix(true, false, on(7), "other")
	b.OnMatch(b.Lit("tail"), on(8))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	a, z := newContentScratch(t, p), newContentScratch(t, q)
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true}
	var seen [9]bool
	check := func(s string) {
		t.Helper()
		data := []byte(s)
		calls = nil
		state, err := p.ScanStream(data, 0, opts, a)
		if err != nil {
			t.Fatal(err)
		}
		got := calls
		calls = nil
		want, err := q.ScanStream(data, 0, opts, z)
		if err != nil {
			t.Fatal(err)
		}
		if state != want || a.Stats != z.Stats || !slices.Equal(got, calls) ||
			a.TrackHasFlag(TrackRaw, exact) != z.TrackHasFlag(TrackRaw, exact) {
			t.Fatalf("%q got %v want %v", s, got, calls)
		}
		for _, e := range calls {
			seen[e.id] = true
		}
	}
	for _, s := range []string{"GO ", "ghi", "Go!", "hint", "  hint\t", "A", "xy", "fo", "xyZp", "m??", "pb?", " cAt", "  \tfoo!", "other", "%44og tail", "abc\nline", "nope\r\n  other", base64.StdEncoding.EncodeToString([]byte("blue stream with line breaks\nline and a tail"))} {
		check(s)
	}
	for i := 0; i < 256; i++ {
		c := string([]byte{byte(i)})
		check("A" + c + "x tail")
		check("XY" + c + "p")
		check("c" + c + "t tail")
		check("fo" + c + "\nline")
	}
	for id := 1; id < len(seen); id++ {
		if !seen[id] {
			t.Fatalf("missing callback %d", id)
		}
	}
}

// A silent product span can still contain AC flag writes. Compare flags at
// callbacks as well as EOF: a later write must not hide an early publication.
func TestFlagPrefixAndDecodeOrder(t *testing.T) {
	b := NewBuilder()
	exact, guarded, suffix := b.Flag("exact"), b.Flag("guarded"), b.Flag("suffix")
	for i := 3; i < MaxFlags-1; i++ {
		b.Flag(fmt.Sprint(i))
	}
	mark := b.Flag("mark")
	hits, seen := b.Slot("hits"), b.Slot("seen")
	// A long prefix keeps the AC machine larger than the small pair
	// table, including when the last parallel automaton retires.
	deep := strings.Repeat("x", 104) + "y"
	b.RuleFlag(mark, b.LitI(deep))
	b.RuleFlag(mark, b.AnyLitI("%41", "word", "xword", "%2f", "%3c", "%3e"))
	b.RuleFlag(exact, b.Lit("Mark"))
	b.RuleFlag(guarded, b.GuardFlagClear(mark, b.LitI("next")))
	b.RuleFlag(suffix, b.LitI("word!"))
	b.GateToggle(CtxMarkdownFence, b.Lit("~~~"))
	b.OnMatch(b.Lit("check"), func(c *ActionCtx) {
		if c.HasFlag(mark) {
			c.AddSlot(seen, 1)
		}
		c.ClearFlag(mark)
	})
	// Co-prime lengths exceed a single product's capacity. Both paths
	// keep advancing through the literal matches and fire together at '!'.
	for _, period := range []int{23, 29} {
		b.DefineParallelDFA(fmt.Sprint("ring", period), true, func(d *ParallelDFABuilder) {
			cur := d.Start()
			for j := 1; j <= period; j++ {
				next := d.Start()
				if j < period {
					next = d.NewState("")
				}
				d.OnByte(cur, '!', next, EffectAddSlot(hits, int32(j)))
				d.OnByte(cur, '|', DeadDFAState)
				d.OnDefault(cur, next)
				cur = next
			}
		})
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if len(p.prodDFAs) != 2 {
		t.Fatalf("products=%d", len(p.prodDFAs))
	}
	other := p.PureGoView()
	got, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	want, err := other.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer want.Close()
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	opt := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableInlineDecode: true, EnableSyntaxWindow: true,
		EnableSketch12: true, EnableBase64Peek: true, EnableWindowEntropy: true}
	for _, lead := range []int{0, 1, 7, 16, 31, 127, 253, 254, 255, 256, 257, 1021, 1336} {
		for _, value := range []string{
			"next-check-%41next-check-MARK-Word!",
			"%41%41%2F%3cAB%3e+Before-check%41check-Mark",
			"%20~~~WORD-next-check~~~%41next-!xWORD!",
			"check~~~WORD!~~~next-mark-check",
			"%25%34%31%41%253cx%253E%20abc%2",
			"%20%20\\41bbXYZ0x43%3czzz%2F%3e+check",
			"checkxxxx",
			"|abcWORD-next-check-xWoRD!next-~~~Markword-check~~~",
			"|xyz%41check-w%6frd-next-check-%2577ord",
			"abc%7c" + deep + " checkWORD-next-check",
			"|" + deep[:103] + "Xy-NEXT-check%20more",
		} {
			raw := []byte("%20" + strings.Repeat("z", lead) + value + "1234567890123456789")
			for _, limit := range []int{lead + 5, len(raw)} {
				opt.MaxDecodeBytes = limit
				a, e := p.ScanStream(raw, 0, opt, got)
				if e != nil {
					t.Fatal(e)
				}
				refCtx, e := other.ScanStream(raw, 0, opt, want)
				if e != nil {
					t.Fatal(e)
				}
				if a != refCtx || got.Stats != want.Stats || !bytes.Equal(got.NormBytes(), want.NormBytes()) {
					t.Fatalf("scan at %d limit %d: %q", lead, limit, value)
				}
				for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
					if tr == TrackDecoded && !want.Stats.HasDecoded {
						continue
					}
					if got.TrackSlot(tr, hits) != want.TrackSlot(tr, hits) || got.TrackSlot(tr, seen) != want.TrackSlot(tr, seen) {
						t.Fatalf("track %d callback or product at %d limit %d: %q", tr, lead, limit, value)
					}
					for _, f := range []FlagID{mark, exact, guarded, suffix} {
						if got.TrackHasFlag(tr, f) != want.TrackHasFlag(tr, f) || got.TrackHasUnfencedFlag(tr, f) != want.TrackHasUnfencedFlag(tr, f) {
							t.Fatalf("track %d flag %d at %d limit %d: %q", tr, f, lead, limit, value)
						}
					}
				}
				for j := range got.NormBytes() {
					r, t1 := got.NormRawRange(j, j+1)
					u, v := want.NormRawRange(j, j+1)
					if r != u || t1 != v {
						t.Fatalf("map at %d limit %d index %d", lead, limit, j)
					}
				}
			}
		}
	}
}

// A lead with a matching second byte can still be disproved by its
// third byte. No action from the preceding lead may survive that veto.
func TestStarterEventIsolation(t *testing.T) {
	b := NewBuilder()
	one := b.Slot("one")
	var groups []SlotID
	b.RuleCount(one, 1, b.Re(`[?!]x?`, 0))
	for _, pattern := range []string{`[;|][aA][bc]`, `[;|][dD][ef]`, `[;|][gG][hi]`} {
		group := b.Slot(pattern)
		groups = append(groups, group)
		b.RuleCount(group, 1, b.Re(pattern, 0))
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cm := &p.machines[0]
	if len(cm.starters[';']) < 3 || !cm.mayStart(';', []byte(";az"), 0) {
		t.Fatal("fixture must have overlapping starters that accept the pair ;a")
	}
	for _, pr := range []*Program{p.PureGoView(), p} {
		sc := newContentScratch(t, pr)
		for _, tc := range []struct {
			text string
			want int32
		}{
			{"?k;az", 0},
			{"!k;de;az", 1},
			{"?k|gi;dz;ab", 2},
			{"?k;a", 0},
		} {
			raw := []byte("ordinary prefix " + tc.text)
			if _, err := pr.ScanStream(raw, 0, StreamOptions{CollectMorphology: true}, sc); err != nil {
				t.Fatal(err)
			}
			if a, g := sc.Slot(one), sc.Slot(groups[0])+sc.Slot(groups[1])+sc.Slot(groups[2]); a != 1 || g != tc.want {
				t.Fatalf("%q consumed %d singles and %d group events, want 1 and %d", tc.text, a, g, tc.want)
			}
		}
	}
}

// A 19-symbol alphabet gives 361 two-step offsets. They collapse
// modulo 23 but not modulo 383. Exercise both a compact product and
// the dense fallback, including effects and a final dead state.
func TestProductColumnParity(t *testing.T) {
	for _, period := range []int{23, 383} {
		b := NewBuilder()
		acc := b.Slot("sum")
		b.RuleFlag(b.Flag("found"), b.LitI("left"))
		id := b.DefineParallelDFA("columns", true, func(d *ParallelDFABuilder) {
			states := make([]DFAState, period)
			states[0] = d.Start()
			for i := 1; i < period; i++ {
				states[i] = d.NewState("")
			}
			for i, from := range states {
				for j := 0; j < 19; j++ {
					d.OnByte(from, 'a'+byte(j), states[(i*19+j+1)%period])
				}
				d.OnByte(from, '!', from, EffectAddSlot(acc, int32(i+1)))
				d.OnByte(from, '|', DeadDFAState)
				d.OnDefault(from, from)
			}
		})
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		if len(p.prodDFAs) != 1 || p.prodDFAs[0].alphaShift != 5 {
			t.Fatalf("period %d did not yield a five-bit product", period)
		}
		sc := newContentScratch(t, p)
		raw := []byte("left!zzzz")
		for i := range 19 {
			for j := range 19 {
				raw = append(raw, 'a'+byte(i), 'a'+byte(j), '!', 'z')
			}
		}
		state, sum := 0, 0
		for _, c := range raw {
			if c >= 'a' && c <= 's' {
				state = (state*19 + int(c-'a') + 1) % period
			} else if c == '!' {
				sum += state + 1
			}
		}
		for _, want := range []DFAState{DFAState(state), DeadDFAState} {
			if want == DeadDFAState {
				raw = append(raw, '|')
			}
			if _, err := p.ScanStream(raw, 0, contentOptions(), sc); err != nil {
				t.Fatal(err)
			}
			if got := sc.TrackDFAState(TrackRaw, id); got != want {
				t.Fatalf("period %d: state %d want %d", period, got, want)
			}
			if got := sc.TrackSlot(TrackRaw, acc); got != int32(sum) {
				t.Fatalf("period %d: sum %d want %d", period, got, sum)
			}
		}
	}
}

// The AC output and both product effects can share a byte. Guards see
// the incoming state, products write in bank order, and a callback must
// observe exactly one commit of the preceding span.
func TestProductLocalActionOrder(t *testing.T) {
	b := NewBuilder()
	flag, slot, reg := b.Flag("mark"), b.Slot("visits"), b.Reg("limit")
	b.RuleCount(slot, 1, b.Cat(1, b.LitI("gate")))
	b.RuleFlag(flag, b.Cat(2, b.LitI("bay")))
	b.RuleCount(slot, 3, b.Cat(3, b.LitI("lake")))
	b.RuleCount(slot, 5, b.GuardFlagClear(flag, b.LitI("ake")))
	b.RuleFlag(flag, b.Cat(4, b.Lit("Lake")))
	b.RuleCount(slot, 7, b.GuardOffsetBelowReg(reg, 17, b.LitI(",")))
	b.RuleCount(slot, 11, b.GuardTrack(TrackMaskDecoded, b.LitI("road")))
	b.Chain("route", 0, b.LitI("east"), b.LitI("west"))
	var ids [2]DFAID
	for q, period := range []int{23, 29} {
		ids[q] = b.DefineParallelDFA(fmt.Sprintf("lane%d", q), true, func(d *ParallelDFABuilder) {
			states := []DFAState{d.Start()}
			for len(states) < period {
				states = append(states, d.NewState(""))
			}
			for j, from := range states {
				next := states[(j+1)%period]
				d.OnByte(from, 'a', next)
				if q == 0 {
					d.OnByte(from, ',', next, EffectAddSlot(slot, int32(j+1)), EffectSetReg(reg, 32), EffectSetFlag(flag))
					d.OnByte(from, ':', from, EffectAddSlot(slot, 1<<30), EffectSetRegMax(reg, 65))
				} else {
					d.OnByte(from, ',', next, EffectSetSlotMax(slot, 39), EffectAddReg(reg, int32(j+1)), EffectClearFlag(flag))
				}
				d.OnByte(from, "|;"[q], DeadDFAState, EffectAddSlot(slot, 13))
				d.OnDefault(from, from)
			}
		})
	}
	type event struct {
		track         TrackKind
		start, end    int
		slot, reg     int32
		flag          bool
		first, second DFAState
	}
	var events []event
	b.OnMatch(b.LitI("day,"), func(c *ActionCtx) {
		events = append(events, event{c.Track(), c.MatchStart(), c.MatchEnd(), c.Slot(slot), c.Reg(reg), c.HasFlag(flag), c.DFAState(ids[0]), c.DFAState(ids[1])})
		c.AddSlot(slot, 19)
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.NumProductDFAs() != 2 {
		t.Fatal("expected two products")
	}
	q := p.PureGoView()
	q.plain = nil
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	opt := contentOptions()
	opt.ContentMinBytes = 0
	opt.CollectChainPositions = true
	compare := func(a, z *trackRuntime, where int) {
		t.Helper()
		if a == nil || z == nil {
			if a != z {
				t.Fatalf("track availability at %d", where)
			}
			return
		}
		if a.flags != z.flags || a.unfFlags != z.unfFlags || a.regs != z.regs || a.slots != z.slots ||
			a.catHits != z.catHits || a.bigram != z.bigram || a.hasPrevCat != z.hasPrevCat ||
			a.prevCat != z.prevCat || a.prevCatFrom != z.prevCatFrom || a.acState != z.acState ||
			a.activeProdMask != z.activeProdMask || !slices.Equal(a.prodStates, z.prodStates) ||
			a.positions != z.positions || !slices.Equal(a.chainArena, z.chainArena) {
			t.Fatalf("track %d outputs at %d", a.trackKind, where)
		}
	}
	for _, retire := range []string{"", "|", ";"} {
		data := []byte("Gate,Lake,Day,EastWest Bay:::lake,road%2Cday%2C" + retire + "lake,Gate:day,Bay,road,Gate,Lake,Day,")
		for _, ctx := range []ContextFlag{0, CtxMarkdownFence} {
			for _, budget := range []int{16, 40, 42, 43, len(data)} {
				opt.MaxDecodeBytes = budget
				events = nil
				if _, err := q.ScanStream(data, ctx, opt, want); err != nil {
					t.Fatal(err)
				}
				trace := events
				events = nil
				if err := p.ScanStreamBatch([][]byte{data}, ctx, opt, []*Scratch{got}); err != nil {
					t.Fatal(err)
				}
				if len(trace) == 0 || !slices.Equal(events, trace) {
					t.Fatalf("callback order for budget %d", budget)
				}
				checkNativeSpan(t, got, want, slot, len(data), budget)
				for tr := TrackRaw; tr <= TrackBase64; tr++ {
					compare(got.trackPtr(tr), want.trackPtr(tr), budget)
				}
			}
		}
		split := func(prog *Program, sc *Scratch, cut int) *trackRuntime {
			events = nil
			tr := &sc.rawTrack
			tr.reset(prog.numChains, prog.totalStepSlots, 0, prog, 0)
			tr.positions.reset(true)
			prog.stepTrackSlice(sc, tr, TrackRaw, data, data, 0, cut)
			prog.stepTrackSlice(sc, tr, TrackRaw, data, data, cut, len(data))
			return tr
		}
		ref := split(q, want, 0)
		trace := events
		for cut := 0; cut <= len(data); cut++ {
			compare(split(p, got, cut), ref, cut)
			if !slices.Equal(events, trace) {
				t.Fatalf("callback order at cut %d", cut)
			}
		}
	}
}

// Let one product die inside an ordinary prefix, then observe both
// states on a callback. Exercise either ordering and a later dual exit.
func TestProductRetirementAcrossCallbacks(t *testing.T) {
	b := NewBuilder()
	flag := b.Flag("marked")
	b.RuleFlag(flag, b.LitI("mark"))
	slot := b.Slot("edge")
	var ids [2]DFAID
	for q, period := range []int{23, 29} {
		ids[q] = b.DefineParallelDFA(fmt.Sprintf("cycle%d", q), true, func(d *ParallelDFABuilder) {
			states := []DFAState{d.Start()}
			for len(states) < period {
				states = append(states, d.NewState(""))
			}
			for j, from := range states {
				d.OnByte(from, 'a', states[(j+1)%period])
				d.OnByte(from, byte('x'+q), DeadDFAState)
				d.OnByte(from, '!', DeadDFAState, EffectAddSlot(slot, int32(q+1)))
				d.OnDefault(from, from)
			}
		})
	}
	var mask uint64
	seen := false
	b.OnMatch(b.Lit("check"), func(ctx *ActionCtx) {
		if ctx.Track() != TrackRaw {
			return
		}
		seen = true
		for j, id := range ids {
			if dead := ctx.DFAState(id) == DeadDFAState; dead != (mask&(1<<j) == 0) {
				t.Fatalf("product %d dead=%v, want live mask %d", j, dead, mask)
			}
		}
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if len(p.prodDFAs) != 2 {
		t.Fatalf("want two products, got %d", len(p.prodDFAs))
	}
	sc := newContentScratch(t, p)
	for _, kill := range []string{"x", "y", "xy", ""} {
		mask = 3
		for i := range kill {
			mask &^= 1 << (kill[i] - 'x')
		}
		for _, suffix := range []string{"", "!"} {
			for _, prefix := range []string{"", "%20"} {
				for n := 0; n < 18; n++ {
					seen = false
					raw := []byte(prefix + strings.Repeat("a", n) + kill + strings.Repeat("a", 32) + "mARkcheck" + strings.Repeat("a", 11) + suffix)
					if _, err := p.ScanStream(raw, 0, contentOptions(), sc); err != nil {
						t.Fatal(err)
					}
					wantLive, wantSlot := mask, int32(0)
					if suffix != "" {
						wantLive, wantSlot = 0, int32(mask)
					}
					if !seen || !sc.TrackHasFlag(TrackRaw, flag) || sc.rawTrack.activeProdMask != wantLive || sc.TrackSlot(TrackRaw, slot) != wantSlot {
						t.Fatalf("%q: seen=%v live=%d slot=%d want live=%d slot=%d", raw, seen, sc.rawTrack.activeProdMask, sc.TrackSlot(TrackRaw, slot), wantLive, wantSlot)
					}
				}
			}
		}
	}
}

// A lookahead that already saw the mismatch in "cataloz" must not retire
// either anchored trie when control returns to Go at the earlier "tal".
func TestAnchoredPrefixAtCallback(t *testing.T) {
	b := NewBuilder()
	mark := b.Flag("prefix")
	b.PrefixFlag(PrefixSOI, true, mark, "catalog/item")
	b.PrefixFlag(PrefixTrimSOI, true, mark, "catalog/")
	var visits [][2]bool
	b.OnMatch(b.LitI("tal"), func(c *ActionCtx) {
		visits = append(visits, [2]bool{
			c.tr.rawSOIState != uint16(DeadDFAState),
			c.tr.trimSOIState != uint16(DeadDFAState),
		})
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var roles [256]uint8
	opts := StreamOptions{CollectMorphology: true, RoleLUT: &roles,
		EnableInlineDecode: true, EnableBase64Peek: true, EnableSyntaxWindow: true}
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc := newContentScratch(t, prog)
		for _, input := range []string{"cataloz!0123", "catalog/item"} {
			visits = visits[:0]
			if _, err := prog.ScanStream([]byte(input), 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if len(visits) != 1 || visits[0] != [2]bool{true, true} ||
				sc.TrackHasFlag(TrackRaw, mark) != (input == "catalog/item") {
				t.Fatalf("input %q: active tries at callback %v, final flag %v", input, visits, sc.TrackHasFlag(TrackRaw, mark))
			}
		}
	}
}

// A three-chain arena puts the guard's counters between two other sets
// of uint16 counters and leaves one uint16 of padding before the depth bytes.
// Reuse it across a callback, fences, decoded matches and unmatched tracks.
func TestChainGuardUsesCurrentTrack(t *testing.T) {
	b := NewBuilder()
	b.GateToggle(CtxMarkdownFence, b.Lit("~~~"))
	b.Chain("one", 0, Step(b.Lit("left")))
	b.Chain("two", 0, Step(b.Lit("right")))
	id := b.Chain("pair", 0, Step(b.Cat(1, b.Lit("left"))), Gap(4), Step(b.Cat(2, b.Re("ri[gh]+t", 0))))
	seen, calls := b.Slot("seen"), b.Slot("calls")
	b.RuleCount(seen, 1, b.GuardChainUnfencedHit(id, b.Lit("also")))
	b.OnMatch(b.GuardChainUnfencedHit(id, b.Lit("done")), func(c *ActionCtx) { c.AddSlot(calls, 1) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	opts := StreamOptions{CollectChainPositions: true, EnableInlineDecode: true, SkipLegacyMaterialize: true}
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc := newContentScratch(t, prog)
		for _, tc := range []struct {
			raw                string
			rawHit, decodedHit bool
		}{
			{"left right also done", true, false},
			{"~~~left right~~~ also done", false, false},
			{"left %72ight also done", false, true},
			{"left ..... right also done", false, false},
			{"done left right also done", true, false},
			{"left also done", false, false},
		} {
			if _, err := prog.ScanStream([]byte(tc.raw), 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if tc.decodedHit && !sc.Stats.HasDecoded {
				t.Fatal("test requires a decoded match")
			}
			for _, track := range []TrackKind{TrackRaw, TrackDecoded} {
				hit := tc.rawHit
				if track == TrackDecoded {
					if !sc.Stats.HasDecoded {
						continue
					}
					hit = tc.decodedHit
				}
				want := int32(0)
				if hit {
					want = 1
				}
				if sc.TrackSlot(track, seen) != want || sc.TrackSlot(track, calls) != want || sc.TrackUnfencedHits(track, id) != uint16(want) {
					t.Fatalf("input %q track %d: count %d callbacks %d hits %d, want %d", tc.raw, track, sc.TrackSlot(track, seen), sc.TrackSlot(track, calls), sc.TrackUnfencedHits(track, id), want)
				}
				if hit {
					start, end := sc.TrackUnfencedSpan(track, id)
					if start < 0 || end-start != 10 || sc.TrackUnfencedDepth(track, id) != 1 {
						t.Fatalf("input %q track %d: span [%d,%d) depth %v", tc.raw, track, start, end, sc.TrackUnfencedDepth(track, id))
					}
				}
			}
		}
	}
}

// A failed lookahead must not change the prefix seen at a callback.
// Trim-only advances also have to yield to line starts and prefix hits.
func TestTrimPrefixCommitOrder(t *testing.T) {
	b := NewBuilder()
	first, last, line := b.Flag("first"), b.Flag("last"), b.Flag("line")
	b.PrefixFlag(PrefixSOI, true, first, "other")
	b.PrefixFlag(PrefixTrimSOI, true, first, "catalog")
	b.PrefixFlag(PrefixTrimSOI, true, last, "catalog/item")
	b.LinePrefixFlag(false, true, line, "item")
	type visit struct {
		track      TrackKind
		end, start int
		state      uint16
	}
	var visits []visit
	b.OnMatch(b.LitI("tal"), func(c *ActionCtx) {
		visits = append(visits, visit{c.Track(), c.MatchEnd(), c.tr.trimStartIdx, c.tr.trimSOIState})
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	fast, slow := newContentScratch(t, p), newContentScratch(t, ref)
	var roles [256]uint8
	opt := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableInlineDecode: true, EnableBase64Peek: true, EnableSyntaxWindow: true}
	for _, raw := range []string{
		"catalog/item", "cataloz/item", " CATalog/item", "\t CataL\nItem",
		"cata\ritem", " \tcatalog\r\nitem", "%20catalog/item", "ca%74alog/item",
		"%09catal%0aitem", "catalog/z", "catal", "other",
	} {
		input := []byte(raw + " after the prefix")
		visits = visits[:0]
		if _, err := ref.ScanStream(input, 0, opt, slow); err != nil {
			t.Fatal(err)
		}
		want := slices.Clone(visits)
		visits = visits[:0]
		if _, err := p.ScanStream(input, 0, opt, fast); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(visits, want) {
			t.Fatalf("visits for %q: %v want %v", raw, visits, want)
		}
		for _, flag := range []FlagID{first, last, line} {
			for _, track := range []TrackKind{TrackRaw, TrackDecoded} {
				if fast.TrackHasFlag(track, flag) != slow.TrackHasFlag(track, flag) {
					t.Fatalf("flag %d track %d for %q", flag, track, raw)
				}
			}
		}
	}
}

type rawEOFDecodeCounterSub struct {
	reg RegID
}

func (s *rawEOFDecodeCounterSub) Reset()                           {}
func (s *rawEOFDecodeCounterSub) EOFOnly() bool                    { return true }
func (s *rawEOFDecodeCounterSub) ReuseUnchangedRegionReset() bool  { return true }
func (s *rawEOFDecodeCounterSub) Step(*ActionCtx, byte) bool       { return false }
func (s *rawEOFDecodeCounterSub) OnEOF(c *ActionCtx) {
	if c.Track() == TrackRaw {
		st := c.Stats()
		v := int32(st.HexUniEsc<<16) | int32(st.URLEncBytes<<8) | int32(st.HTMLEntCount)
		c.SetReg(s.reg, v)
	}
}

// TestRawEOFDecodeCountersParity ensures TrackRaw EOF sub-machines observe the
// same decode counters (HexUniEsc, URLEncBytes, HTMLEntCount, etc.) on CGO=1
// and PureGoView (CGO=0) before TrackDecoded finishes.
func TestRawEOFDecodeCountersParity(t *testing.T) {
	b := NewBuilder()
	reg := b.Reg("raw_eof_dec_counters")
	b.RegisterTrackState("raw_eof_dec_sub", true, func() TrackState {
		return &rawEOFDecodeCounterSub{reg: reg}
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	fast, slow := newContentScratch(t, p), newContentScratch(t, ref)
	var roles [256]uint8
	opt := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableInlineDecode: true, EnableBase64Peek: true, EnableSyntaxWindow: true}
	for _, raw := range []string{
		"${${lower:j}ndi:ldap://example.test/a}",
		"alpha\\u003cscript\\u003ebeta",
		"hello%20world%2fetc%2fpasswd",
		"&#x3c;script&#x3e;alert(1)",
		"plain_ascii_token_1234567890",
	} {
		if _, err := ref.ScanStream([]byte(raw), 0, opt, slow); err != nil {
			t.Fatal(err)
		}
		if _, err := p.ScanStream([]byte(raw), 0, opt, fast); err != nil {
			t.Fatal(err)
		}
		got := fast.TrackReg(TrackRaw, reg)
		want := slow.TrackReg(TrackRaw, reg)
		if got != want {
			t.Fatalf("raw EOF decode counters mismatch for %q: fast=0x%x slow=0x%x", raw, got, want)
		}
	}
}
