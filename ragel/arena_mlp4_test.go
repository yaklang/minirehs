package ragel

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"
)

// buildLargeArenaProgram creates a domain-neutral program with >= 2M AC cells
// (activating the 512 KiB plain_pairs table and an L2-resident ~5 MB ac_trans16 table)
// plus two product DFAs (prod[0] strict prefix/purity that dies early on mixed text,
// prod[1] persistent structural DFA that stays alive) and starter NFAs.
func buildLargeArenaProgram(tb testing.TB) (*Program, FlagID, SlotID, RegID) {
	tb.Helper()
	b := NewBuilder()
	fHit := b.Flag("hit")
	fEOF := b.Flag("eof_ok")
	fLocal := b.Flag("local_kw")
	sCnt := b.Slot("cnt")
	rPos := b.Reg("pos")

	// Generate ~4000 distinct 9-byte literals across a ~80-byte alphabet so
	// ac_num_states (~30k) * ac_ascii_stride (~75) >= 2^21 (~4.5 MB L2-resident
	// ac_trans16 + 512 KiB plain_pairs != NULL).
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789_-.:/=?&@!#$^*()[]{}<>~+|;,%`\"'\\ \t\r\n"
	for i := 0; i < 4000; i++ {
		var buf [9]byte
		v := uint32(i+1)*2654435761 + 0x9e3779b9
		for j := 0; j < 9; j++ {
			v ^= v >> 13
			v *= 0x5bd1e995
			v ^= v >> 15
			buf[j] = alpha[v%uint32(len(alpha))]
		}
		if i%5 == 0 {
			b.RuleCount(sCnt, 1, b.LitI(string(buf[:])))
		} else {
			b.RuleFlag(fLocal, b.LitI(string(buf[:])))
		}
	}
	b.RuleFlag(fHit, b.LitI("needle_token"))
	b.RuleCount(sCnt, 1, b.Re(`[!?][a-z][0-9]?`, 0))

	// Strict DFAs with dead states (pack into prod[0], die early on mixed text)
	// and persistent DFAs (spill into prod[1], stay alive across full field).
	for k := 0; k < 6; k++ {
		ch := byte('0' + k)
		b.DefineParallelDFA(fmt.Sprintf("strict_p_%d", k), true, func(d *ParallelDFABuilder) {
			s0 := d.Start()
			s1 := d.NewState("s1")
			s2 := d.NewState("s2")
			s3 := d.NewState("s3")
			s4 := d.NewState("s4")
			d.OnRange(s0, ch, '9', s1)
			d.OnRange(s1, ch, '9', s2)
			d.OnRange(s2, ch, '9', s3)
			d.OnRange(s3, ch, '9', s4)
			d.OnRange(s4, ch, '9', s4)
			d.EOFSetFlag(s4, fEOF)
		})
	}
	for k := 0; k < 5; k++ {
		openCh := byte("{[(<:"[k])
		closeCh := byte("}])>;"[k])
		addEff := k == 0
		b.DefineParallelDFA(fmt.Sprintf("persist_p_%d", k), true, func(d *ParallelDFABuilder) {
			s0 := d.Start()
			s1 := d.NewState("d1")
			s2 := d.NewState("d2")
			s3 := d.NewState("d3")
			if addEff {
				d.OnByte(s0, openCh, s1, EffectAddSlot(sCnt, 1))
			} else {
				d.OnByte(s0, openCh, s1)
			}
			d.OnDefault(s0, s0)
			d.OnByte(s1, openCh, s2)
			d.OnByte(s1, closeCh, s0)
			d.OnDefault(s1, s1)
			d.OnByte(s2, openCh, s3)
			d.OnByte(s2, closeCh, s1)
			d.OnDefault(s2, s2)
			d.OnByte(s3, closeCh, s2)
			d.OnDefault(s3, s3)
		})
	}

	p, err := b.Compile()
	if err != nil {
		tb.Fatal(err)
	}
	return p, fHit, sCnt, rPos
}

func TestVerifyLargeProgShape(t *testing.T) {
	p, _, _, _ := buildLargeArenaProgram(t)
	defer p.Close()
	ac := &p.machines[0].ac
	t.Logf("ac.use32=%v trans16=%d stride=%d numStates=%d prods=%d",
		ac.use32, len(ac.trans16), ac.stride, len(ac.trans16)/ac.stride, len(p.prodDFAs))
	for i, pr := range p.prodDFAs {
		t.Logf("  prod[%d]: states=%d shift=%d dead=%d", i, pr.numStates, pr.alphaShift, pr.deadState)
	}
}

func makeBenchArenaBatch(nFields int) [][]byte {
	templates := []string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"application/json, text/plain, */*; q=0.8, text/html; charset=utf-8",
		"https://cdn.example.test/assets/v2/bundles/dashboard/main.chunk.847291.js?version=2026&theme=light",
		"session_token_v4=alpha_beta_gamma_delta_epsilon_zeta_eta_theta_iota_kappa_lambda_mu",
		"profile_display_name=Alex Mercer; department=Engineering Platform; region=us-west-2",
		"order_items=widget_a:2,widget_b:5,widget_c:1,gadget_d:3,service_e:1;currency=USD;tier=standard",
		"filter_query=status:active AND category:analytics AND updated_after:2026-01-01 AND limit:50",
		"accept_language=en-US,en;q=0.9,zh-CN;q=0.8,ja;q=0.7,de;q=0.6",
	}
	inputs := make([][]byte, nFields)
	for i := 0; i < nFields; i++ {
		base := templates[i%len(templates)]
		// Vary lengths between ~64 and ~256 bytes across fields
		rep := 1 + (i % 3)
		s := strings.Repeat(base+" ", rep)
		inputs[i] = []byte(fmt.Sprintf("f%02d=%s", i, s))
	}
	return inputs
}

// makeDiverseL2Batches constructs 64 distinct batches of nFields realistic fields
// whose prefixes walk deep into the 30k-state (~4.5 MB L2-resident) AC table.
func makeDiverseL2Batches(nBatches, nFields int) [][][]byte {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789_-.:=?@!#$^*()[]{}~+|;,"
	const litAlpha = "abcdefghijklmnopqrstuvwxyz0123456789_-.:/=?&@!#$^*()[]{}<>~+|;,%`\"'\\ \t\r\n"
	prefixes := make([][]byte, 4000)
	for i := 0; i < 4000; i++ {
		var buf [5]byte
		v := uint32(i+1)*2654435761 + 0x9e3779b9
		for j := 0; j < 5; j++ {
			v ^= v >> 13
			v *= 0x5bd1e995
			v ^= v >> 15
			c := litAlpha[v%uint32(len(litAlpha))]
			if c == '%' || c == '\\' || c == '&' || c == '/' || c == '<' || c == '$' ||
				c == '"' || c == '\'' || c == '\n' || c == '\r' || c == '0' || c == '!' || c == '?' {
				c = alpha[v%uint32(len(alpha))]
				if c == '!' || c == '?' || c == '0' {
					c = 'x'
				}
			}
			buf[j] = c
		}
		prefixes[i] = append([]byte(nil), buf[:]...)
	}
	batches := make([][][]byte, nBatches)
	rng := uint32(0x12345678)
	for b := 0; b < nBatches; b++ {
		inputs := make([][]byte, nFields)
		for f := 0; f < nFields; f++ {
			flen := 96 + (f%5)*48
			out := make([]byte, 0, flen+8)
			for len(out) < flen {
				rng ^= rng << 13
				rng ^= rng >> 17
				rng ^= rng << 5
				p := prefixes[rng%uint32(len(prefixes))]
				out = append(out, p[:3+int(rng&1)]...)
				out = append(out, '_')
			}
			inputs[f] = out[:flen]
		}
		batches[b] = inputs
	}
	return batches
}

func BenchmarkArenaMLP4(b *testing.B) {
	p, _, _, _ := buildLargeArenaProgram(b)
	defer p.Close()

	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	opts := StreamOptions{
		CollectMorphology:  true,
		EnableSyntaxWindow: true,
		EnableInlineDecode: true,
		EnableBase64Peek:   true,
		EnableSketch12:     true,
		RoleLUT:            &roles,
		MaxDecodeBytes:     4096,
	}

	triageOpts := StreamOptions{
		CollectMorphology:  true,
		EnableInlineDecode: true,
		MaxDecodeBytes:     4096,
	}

	for _, nFields := range []int{8, 16, 32} {
		inputs := makeBenchArenaBatch(nFields)
		sc := make([]*Scratch, nFields)
		var totalBytes int64
		for i := range sc {
			var err error
			sc[i], err = p.NewScratch()
			if err != nil {
				b.Fatal(err)
			}
			totalBytes += int64(len(inputs[i]))
		}
		b.Run(fmt.Sprintf("full/fields=%d", nFields), func(b *testing.B) {
			b.SetBytes(totalBytes)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := p.ScanStreamBatch(inputs, 0, opts, sc); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("triage/fields=%d", nFields), func(b *testing.B) {
			b.SetBytes(totalBytes)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := p.ScanStreamBatch(inputs, 0, triageOpts, sc); err != nil {
					b.Fatal(err)
				}
			}
		})
		for _, s := range sc {
			s.Close()
		}
	}

	for _, nFields := range []int{16, 32} {
		batches := makeDiverseL2Batches(64, nFields)
		sc := make([]*Scratch, nFields)
		var totalBytes int64
		for i := range sc {
			var err error
			sc[i], err = p.NewScratch()
			if err != nil {
				b.Fatal(err)
			}
			totalBytes += int64(len(batches[0][i]))
		}
		b.Run(fmt.Sprintf("l2_full/fields=%d", nFields), func(b *testing.B) {
			b.SetBytes(totalBytes)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := p.ScanStreamBatch(batches[i&63], 0, opts, sc); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("l2_triage/fields=%d", nFields), func(b *testing.B) {
			b.SetBytes(totalBytes)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := p.ScanStreamBatch(batches[i&63], 0, triageOpts, sc); err != nil {
					b.Fatal(err)
				}
			}
		})
		for _, s := range sc {
			s.Close()
		}
	}
}

func BenchmarkSketchPushSlice(b *testing.B) {
	for _, n := range []int{32, 96, 128, 256, 504, 1024, 4096} {
		raw := bytes.Repeat([]byte("AbCdEf0123456789/path?Key=Val&Item=FooBar_Baz-99 "), n/48+1)[:n]
		b.Run(fmt.Sprintf("pushSlice/%d", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			var dst [12]float32
			for i := 0; i < b.N; i++ {
				var a sketchAccum
				a.pushSlice(raw)
				a.finish(&dst)
			}
			if math.IsNaN(float64(dst[0])) {
				b.Fatal("nan")
			}
		})
		b.Run(fmt.Sprintf("deferredWrite/%d", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			var counts sketchAccum
			counts.pushSlice(raw)
			d := DeferredSketch12{rawCounts: &counts}
			var dst [12]float32
			for i := 0; i < b.N; i++ {
				d.Write(&dst, false)
			}
			if math.IsNaN(float64(dst[0])) {
				b.Fatal("nan")
			}
		})
	}
}

// ==================== Comprehensive Bit-Exact Parity Tests ====================

func TestSketchPushSliceParity(t *testing.T) {
	refPush := func(src []byte) [12]float32 {
		var a sketchAccum
		for _, b := range src {
			a.push(b)
		}
		var out [12]float32
		a.finish(&out)
		return out
	}
	assertBitsEqual := func(t *testing.T, label string, got, want [12]float32) {
		t.Helper()
		for i := range want {
			if math.Float32bits(got[i]) != math.Float32bits(want[i]) {
				t.Fatalf("%s lane %d: got 0x%08x (%g), want 0x%08x (%g)",
					label, i, math.Float32bits(got[i]), got[i], math.Float32bits(want[i]), want[i])
			}
		}
	}

	// 1. All 256 byte values and ASCII case-folding boundaries.
	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	edgeBytes := []byte("@AZ[`az{\x7f\x80\x81\xc0\xc1\xda\xdf\xe0\xffAbCdEfGhIjKlMnOpQrStUvWxYz0123456789")

	for _, base := range [][]byte{allBytes, edgeBytes} {
		for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 8, 11, 12, 13, 15, 16, 17, 23, 24, 31, 32, 33, 63, 64, 79, 80, 81, 95, 96, 97, 127, 128, 129, 255, 256, 503, 504, 505, 1024, 4096} {
			src := make([]byte, n)
			for i := 0; i < n; i++ {
				src[i] = base[(i*37+i/7)%len(base)]
			}
			want := refPush(src)

			var a sketchAccum
			a.pushSlice(src)
			var got [12]float32
			a.finish(&got)
			assertBitsEqual(t, fmt.Sprintf("pushSlice/n=%d", n), got, want)

			if n > 0 {
				var gotDef [12]float32
				d := DeferredSketch12{rawCounts: &a, normCounts: &a}
				if !d.Write(&gotDef, false) {
					t.Fatalf("DeferredSketch12.Write(raw) failed for n=%d", n)
				}
				assertBitsEqual(t, fmt.Sprintf("deferredRaw/n=%d", n), gotDef, want)

				var gotDec [12]float32
				if !d.Write(&gotDec, true) {
					t.Fatalf("DeferredSketch12.Write(norm) failed for n=%d", n)
				}
				assertBitsEqual(t, fmt.Sprintf("deferredNorm/n=%d", n), gotDec, want)

				if n <= 504 {
					var kept KeptSketch12
					if !d.KeepView(&kept, false) {
						t.Fatalf("KeepView failed for n=%d", n)
					}
					var gotKept [12]float32
					if !kept.Write(&gotKept) {
						t.Fatalf("KeptSketch12.Write failed for n=%d", n)
					}
					assertBitsEqual(t, fmt.Sprintf("kept/n=%d", n), gotKept, want)
				}
			}

			// Incremental chunked pushSlice across arbitrary splits.
			if n >= 16 {
				var inc sketchAccum
				for off := 0; off < n; {
					step := 1 + ((off*13 + 5) % 37)
					if off+step > n {
						step = n - off
					}
					inc.pushSlice(src[off : off+step])
					off += step
				}
				var gotInc [12]float32
				inc.finish(&gotInc)
				assertBitsEqual(t, fmt.Sprintf("incremental/n=%d", n), gotInc, want)
			}
		}
	}
}

func TestB64BlockExhaustiveParity(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("mark"), b.Lit("!!"))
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

	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	opts := StreamOptions{
		CollectMorphology:  true,
		EnableInlineDecode: true,
		EnableBase64Peek:   true,
		EnableSyntaxWindow: true,
		RoleLUT:            &roles,
		MaxDecodeBytes:     4096,
	}

	// Test diverse 16-bit interior masks across lead lengths <14, ==14, >14
	// and pre-existing best lengths <14, ==14, >14.
	masks := []uint16{
		0x0000, 0x0001, 0x0002, 0x0004, 0x4000, 0x8000,
		0x7ffe, 0x7fff, 0xfffe, 0xffff, 0x3ffc, 0x1ff8,
		0x5555, 0xaaaa, 0x3333, 0xcccc, 0x0f0f, 0xf0f0,
		0x00ff, 0xff00, 0x0ff0, 0xf00f, 0x1e3c, 0x3c78,
		0x0e0e, 0x7070, 0x070e, 0x0e07, 0x3c1e, 0x1e78,
		0x7777, 0xeeee, 0x6db6, 0x2492, 0x4924, 0x0180,
		0x03c0, 0x07e0, 0x0ff0, 0x1ff8, 0x3ffc, 0x7ffe,
	}
	// Also add pseudo-random masks covering all 14-bit interior run lengths 1..14.
	rng := uint32(0x9e3779b9)
	for i := 0; i < 128; i++ {
		rng ^= rng << 13
		rng ^= rng >> 17
		rng ^= rng << 5
		masks = append(masks, uint16(rng))
	}

	for _, prevBest := range []int{0, 2, 7, 13, 14, 18} {
		for _, before := range []int{0, 1, 7, 14, 15} {
			prefix := strings.Repeat("!", 2) + strings.Repeat("A", prevBest) + strings.Repeat(".", 16-before) + strings.Repeat("B", before)
			for _, bits := range masks {
				raw := make([]byte, len(prefix)+32)
				copy(raw, prefix)
				for j := 0; j < 16; j++ {
					if (bits>>j)&1 != 0 {
						raw[len(prefix)+j] = 'C'
					} else {
						raw[len(prefix)+j] = '.'
					}
				}
				copy(raw[len(prefix)+16:], "DDDD............")
				if _, err := p.ScanStream(raw, 0, opts, got); err != nil {
					t.Fatal(err)
				}
				if _, err := ref.ScanStream(raw, 0, opts, want); err != nil {
					t.Fatal(err)
				}
				a, z := &got.b64State, &want.b64State
				if *a != *z || got.Stats != want.Stats || !bytes.Equal(got.B64Bytes(), want.B64Bytes()) {
					t.Fatalf("prevBest=%d before=%d mask=0x%04x: got [%d,%d) fence=%v, want [%d,%d) fence=%v",
						prevBest, before, bits, a.bestFrom, a.bestTo, a.bestInFence, z.bestFrom, z.bestTo, z.bestInFence)
				}
			}
		}
	}
}

func compareArenaBatchParity(t *testing.T, label string, p *Program, inputs [][]byte, initCtx ContextFlag, opts StreamOptions, flags []FlagID, slots []SlotID, regs []RegID) {
	t.Helper()
	ref := p.PureGoView()
	n := len(inputs)
	gotSc := make([]*Scratch, n)
	wantSc := make([]*Scratch, n)
	for i := 0; i < n; i++ {
		var err error
		gotSc[i], err = p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer gotSc[i].Close()
		wantSc[i], err = ref.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer wantSc[i].Close()
	}

	// Run twice on reused scratch lanes to catch stale state across arena calls.
	for pass := 0; pass < 2; pass++ {
		if err := p.ScanStreamBatch(inputs, initCtx, opts, gotSc); err != nil {
			t.Fatalf("%s pass=%d C99 ScanStreamBatch: %v", label, pass, err)
		}
		if err := ref.ScanStreamBatch(inputs, initCtx, opts, wantSc); err != nil {
			t.Fatalf("%s pass=%d PureGo ScanStreamBatch: %v", label, pass, err)
		}
		for i := 0; i < n; i++ {
			g, w := gotSc[i], wantSc[i]
			if g.Stats != w.Stats {
				t.Fatalf("%s pass=%d job=%d len=%d Stats mismatch:\n got: %+v\nwant: %+v",
					label, pass, i, len(inputs[i]), g.Stats, w.Stats)
			}
			for j := range g.Stats.RawSketch12 {
				if math.Float32bits(g.Stats.RawSketch12[j]) != math.Float32bits(w.Stats.RawSketch12[j]) {
					t.Fatalf("%s pass=%d job=%d RawSketch12[%d] bits differ", label, pass, i, j)
				}
			}
			if !bytes.Equal(g.NormBytes(), w.NormBytes()) {
				t.Fatalf("%s pass=%d job=%d NormBytes differ: got %q, want %q", label, pass, i, g.NormBytes(), w.NormBytes())
			}
			if !bytes.Equal(g.B64Bytes(), w.B64Bytes()) {
				t.Fatalf("%s pass=%d job=%d B64Bytes differ: got %q, want %q", label, pass, i, g.B64Bytes(), w.B64Bytes())
			}
			for _, f := range flags {
				if g.HasFlag(f) != w.HasFlag(f) {
					t.Fatalf("%s pass=%d job=%d flag %d: got %v, want %v", label, pass, i, f, g.HasFlag(f), w.HasFlag(f))
				}
				if g.HasUnfencedFlag(f) != w.HasUnfencedFlag(f) {
					t.Fatalf("%s pass=%d job=%d unfenced flag %d: got %v, want %v", label, pass, i, f, g.HasUnfencedFlag(f), w.HasUnfencedFlag(f))
				}
			}
			for _, s := range slots {
				if g.Slot(s) != w.Slot(s) {
					t.Fatalf("%s pass=%d job=%d slot %d: got %d, want %d", label, pass, i, s, g.Slot(s), w.Slot(s))
				}
			}
			for _, r := range regs {
				if g.Reg(r) != w.Reg(r) {
					t.Fatalf("%s pass=%d job=%d reg %d: got %d, want %d", label, pass, i, r, g.Reg(r), w.Reg(r))
				}
			}
			if g.Stats.B64Len > 0 && (g.b64State.bestFrom != w.b64State.bestFrom || g.b64State.bestTo != w.b64State.bestTo || g.b64State.bestInFence != w.b64State.bestInFence) {
				t.Fatalf("%s pass=%d job=%d b64State: got %+v, want %+v", label, pass, i, g.b64State, w.b64State)
			}
			if g.rawTrack.ctx != w.rawTrack.ctx {
				t.Fatalf("%s pass=%d job=%d ctx: got %v, want %v", label, pass, i, g.rawTrack.ctx, w.rawTrack.ctx)
			}
		}
	}
}

func TestArenaMLP4Parity(t *testing.T) {
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}

	// Build a comprehensive corpus of 500+ edge-case payloads covering:
	// lengths 0..8192, decode triggers & ignored leads, UTF-8 / high-byte narrowing,
	// code fences, base64/eyJ tokens, boundary events at 0,1,2,n-2,n-1, fast scalars,
	// product state transitions & retirements, callbacks, and multi-byte AC matches.
	var corpus [][]byte
	// Mixed edge lengths
	for _, n := range []int{0, 1, 2, 3, 7, 8, 9, 10, 15, 16, 17, 23, 24, 25, 31, 32, 33, 47, 48, 49, 63, 64, 65, 127, 128, 255, 256, 511, 512, 513, 1024, 2048, 4096, 8192} {
		buf := make([]byte, n)
		for j := range buf {
			buf[j] = byte('a' + (j*7+n)%26)
		}
		corpus = append(corpus, buf)
	}
	// Edge strings exercising every boundary, fork, fence, base64, product, and AC path.
	edgeStrings := []string{
		"", "/", "true", "false", "null", "1234567890", "-42", "3.14159",
		"550e8400-e29b-41d4-a716-446655440000", "deadbeef0123456789abcdef",
		"2026-12-29T04:16:06Z", "plain_ident_value", "dotted.ident.value",
		"needle_token", "prefix_needle_token", "needle_token_suffix",
		"0123456789abcdef_mixed", "01234567890123456789", "0123456789!",
		"alpha{beta}gamma[delta]epsilon(zeta)eta<theta>iota:kappa;lambda",
		"alpha_prefix_with_boundary_event_at_end_needle_token",
		"boundary_starter_at_last_byte_xxxxxxxx!",
		"boundary_starter_pair_at_end_xxxxxxxx!a",
		"boundary_newline_at_end_xxxxxxxxxxxxx\n",
		"boundary_newline_mid_xxxx\nlead_sol_marker_tail",
		"decode_pct_20_hello%20world%20foo%3Dbar%26baz%3D1",
		"decode_double_pct_%2520%252520%252f%253c",
		"decode_angle_tag_<%41bc>and</%41bc>tail",
		"decode_hex_0x2e0x2e0x2f_and_literal_0x12_and_0z",
		"decode_comment_/*note*/_and_literal_/path/to/file",
		"decode_quotes_a''b_and_a\"\"b_and_lone_'_and_\"",
		"decode_el_${expr}_and_literal_$var",
		"decode_tag_a<x>b_and_literal_<abc>",
		"decode_entity_&amp;_and_literal_&notanentity;_and_&a#b",
		"plus_without_space_hello+world+foo+bar",
		"plus_with_space_hello + world + foo",
		"plus_and_pct_hello+world%20foo+bar",
		"fence_toggle_before_```needle_token```_after_needle_token",
		"b64_candidate_QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5",
		"b64_prefix_eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc",
		"utf8_narrowing_prefix_\xc3\xa9_\xe2\x80\x8b_\xef\xbc\x8f_\xe5\x98\x8a_tail",
		"high_bytes_raw_\x80\x90\xa0\xb0\xc4\x8a\xf0\x80\x80\xaf_end",
		"nul_byte_inside_hello\x00world_tail_padding_1234567890",
		"callback_trigger_cb_mark_followed_by_plain_text_1234567890",
		"runner_spawn_and_die_rx9_then_rxZ_then_plain_text_12345678",
		strings.Repeat("a", 509) + "''" + "tail",
		strings.Repeat("a", 510) + "''" + "tail",
		strings.Repeat("a", 511) + "''" + "tail",
		strings.Repeat("a", 512) + "''" + "tail",
		strings.Repeat("ab%20CD+ef/0x12&zz", 40),
		strings.Repeat("0123456789", 20) + "x" + strings.Repeat("abcdefghij", 20),
	}
	for _, s := range edgeStrings {
		corpus = append(corpus, []byte(s))
	}
	// Add 420 deterministic varied-length payloads with random mixtures of
	// ASCII, uppercase, punctuation, delimiters, escapes, and high bytes.
	rng := uint32(0x2468ace1)
	const mixAlpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:/=?&%\\+{}[]()<>'\" \t\n!~$`"
	for idx := 0; idx < 420; idx++ {
		rng ^= rng << 13
		rng ^= rng >> 17
		rng ^= rng << 5
		flen := 8 + int(rng%260)
		buf := make([]byte, flen)
		mode := idx % 7
		for j := 0; j < flen; j++ {
			rng ^= rng << 13
			rng ^= rng >> 17
			rng ^= rng << 5
			switch mode {
			case 0: // clean lowercase
				buf[j] = byte('a' + rng%26)
			case 1: // digits then alpha (triggers prod[0] death mid-field!)
				if j < 2+(idx%16) {
					buf[j] = byte('0' + rng%10)
				} else {
					buf[j] = byte('a' + rng%26)
				}
			case 2: // mixed ASCII no escapes
				c := mixAlpha[rng%66]
				buf[j] = c
			case 3: // full mix including escapes & delimiters
				buf[j] = mixAlpha[rng%uint32(len(mixAlpha))]
			case 4: // URL-encoded heavy
				if j+3 < flen && rng%7 == 0 {
					buf[j] = '%'
					buf[j+1] = "234567"[rng%6]
					buf[j+2] = "0123456789abcdef"[(rng>>4)%16]
					j += 2
				} else {
					buf[j] = mixAlpha[rng%62]
				}
			case 5: // base64-like uppercase + digits + delimiters
				if rng%19 == 0 {
					buf[j] = ' '
				} else {
					buf[j] = mixAlpha[rng%62]
				}
			default: // occasional high UTF-8 / binary bytes
				if rng%23 == 0 {
					buf[j] = byte(0x80 + rng%128)
				} else {
					buf[j] = mixAlpha[rng%uint32(len(mixAlpha))]
				}
			}
		}
		// Inject boundary events on selected cases
		if idx%11 == 0 && flen >= 16 {
			copy(buf[flen-12:], "needle_token")
		} else if idx%13 == 0 && flen >= 12 {
			copy(buf[flen-7:], "cb_mark")
		}
		corpus = append(corpus, buf)
	}
	if len(corpus) < 500 {
		t.Fatalf("expected >= 500 corpus cases, got %d", len(corpus))
	}

	// ---- Program 1: Large AC (plain_pairs != NULL, 30k states) + 2 prods ----
	pLarge, fHit1, sCnt1, rPos1 := buildLargeArenaProgram(t)
	defer pLarge.Close()

	fullOpts := StreamOptions{
		CollectMorphology:   true,
		EnableSyntaxWindow:  true,
		EnableInlineDecode:  true,
		EnableBase64Peek:    true,
		EnableSketch12:      true,
		EnableWindowEntropy: true,
		RoleLUT:             &roles,
		MaxDecodeBytes:      4096,
	}
	payloadOpts := fullOpts
	payloadOpts.EnableSyntaxWindow = false
	triageOpts := StreamOptions{
		CollectMorphology:  true,
		EnableInlineDecode: true,
		MaxDecodeBytes:     256,
	}
	cleanOpts := StreamOptions{
		CollectMorphology: true,
		EnableSketch12:    true,
		RoleLUT:           &roles,
	}

	// Test all 500+ corpus items in varied batch sizes (1, 2, 3, 4, 7, 8, 16, 32, 64).
	batchSizes := []int{64, 32, 16, 17, 9, 8, 7, 4, 3, 2, 1}
	off := 0
	bi := 0
	for off < len(corpus) {
		sz := batchSizes[bi%len(batchSizes)]
		if off+sz > len(corpus) {
			sz = len(corpus) - off
		}
		sub := corpus[off : off+sz]
		compareArenaBatchParity(t, fmt.Sprintf("large-full-b%d", bi), pLarge, sub, 0, fullOpts,
			[]FlagID{fHit1}, []SlotID{sCnt1}, []RegID{rPos1})
		if bi%3 == 0 {
			compareArenaBatchParity(t, fmt.Sprintf("large-triage-b%d", bi), pLarge, sub, 0, triageOpts,
				[]FlagID{fHit1}, []SlotID{sCnt1}, []RegID{rPos1})
		}
		if bi%4 == 0 {
			compareArenaBatchParity(t, fmt.Sprintf("large-clean-b%d", bi), pLarge, sub, 0, cleanOpts,
				[]FlagID{fHit1}, []SlotID{sCnt1}, []RegID{rPos1})
		}
		off += sz
		bi++
	}
	// Also test payload mode and initial CtxMarkdownFence.
	compareArenaBatchParity(t, "large-payload-fence", pLarge, corpus[:64], CtxMarkdownFence, payloadOpts,
		[]FlagID{fHit1}, []SlotID{sCnt1}, []RegID{rPos1})

	// Test RegionScanner with mixed FastScalarPolicy (fast-certified + non-certified in same arena).
	t.Run("region-fast-scalar-mixed", func(t *testing.T) {
		allPol := FastScalarEmpty | FastScalarBoolNull | FastScalarUnsignedInt | FastScalarSignedInt |
			FastScalarDecimal | FastScalarUUID | FastScalarSlash | FastScalarIdent |
			FastScalarHexDigest | FastScalarDateTime | FastScalarQuotedHex
		ref := pLarge.PureGoView()
		planC, err := pLarge.CompileRegionPlan(fullOpts)
		if err != nil {
			t.Fatal(err)
		}
		planG, err := ref.CompileRegionPlan(fullOpts)
		if err != nil {
			t.Fatal(err)
		}
		rc, err := pLarge.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		rg, err := ref.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rg.Close()

		sub := corpus[:64]
		gotStats := make([]StreamStats, len(sub))
		wantStats := make([]StreamStats, len(sub))
		gotFlags := make([]bool, len(sub))
		wantFlags := make([]bool, len(sub))
		if err := rc.BeginOutputs(0, planC, RegionLimits{}, func(o RegionOutput) {
			idx := o.Index()
			if st := o.BorrowStats(); st != nil {
				gotStats[idx] = *st
			}
			gotFlags[idx] = o.lane != nil && o.lane.HasFlag(fHit1)
		}); err != nil {
			t.Fatal(err)
		}
		if err := rg.BeginOutputs(0, planG, RegionLimits{}, func(o RegionOutput) {
			idx := o.Index()
			if st := o.BorrowStats(); st != nil {
				wantStats[idx] = *st
			}
			wantFlags[idx] = o.lane != nil && o.lane.HasFlag(fHit1)
		}); err != nil {
			t.Fatal(err)
		}
		for i, item := range sub {
			if err := rc.OutputNext(RegionIdentity{Role: 1}, true); err != nil {
				t.Fatal(err)
			}
			if err := rg.OutputNext(RegionIdentity{Role: 1}, true); err != nil {
				t.Fatal(err)
			}
			if i%2 == 0 {
				rc.SetNextFastScalar(allPol)
				rg.SetNextFastScalar(allPol)
			}
			if _, err := rc.Push(i, item); err != nil {
				t.Fatal(err)
			}
			if _, err := rg.Push(i, item); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := rc.Finish(); err != nil {
			t.Fatal(err)
		}
		if _, err := rg.Finish(); err != nil {
			t.Fatal(err)
		}
		for i := range sub {
			if gotStats[i] != wantStats[i] || gotFlags[i] != wantFlags[i] {
				t.Fatalf("region fast-scalar mixed job %d (len=%d) mismatch: flag %v/%v",
					i, len(sub[i]), gotFlags[i], wantFlags[i])
			}
		}
	})

	// ---- Program 2: Cascading prod[0] dead_state (3->2 & 1->0), callbacks, fences, SOL tries, AC_PREFIX_RANGE ----
	b2 := NewBuilder()
	fNeedle := b2.Flag("needle")
	fEOF0 := b2.Flag("eof0")
	fEOF1 := b2.Flag("eof1")
	fSol := b2.Flag("sol_hit")
	fRange := b2.Flag("range_hit")
	sCalls := b2.Slot("calls")
	sProd := b2.Slot("prod_hits")
	rMark := b2.Reg("mark")
	b2.RuleFlag(fNeedle, b2.LitI("needle_token"))
	b2.RuleFlag(fRange, b2.Re(`rx[0-9]`, 0)) // AC_PREFIX_RANGE spawn-and-die on 'rx' followed by non-digit
	b2.RuleFlag(fSol, b2.Re(`(?m)^lead_sol`, 0))
	b2.GateToggle(CtxMarkdownFence, b2.Lit("```"))
	b2.OnMatch(b2.Lit("cb_mark"), func(ctx *ActionCtx) { ctx.AddSlot(sCalls, 1) })
	// Strict DFA only (has a real dead state!) -> prod[0]
	b2.DefineParallelDFA("strict_num_only", true, func(d *ParallelDFABuilder) {
		s0 := d.Start()
		s1 := d.NewState("n1")
		d.OnRange(s0, '0', '9', s1)
		d.OnRange(s1, '0', '9', s1)
		d.EOFSetFlag(s1, fEOF0)
	})
	p1Prod, err := b2.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p1Prod.Close()
	// Exercise 1 -> 0 prod cascade on mixed digits & non-digits across all 64+ items.
	compareArenaBatchParity(t, "cascade-1to0-full", p1Prod, corpus[:64], 0, fullOpts,
		[]FlagID{fNeedle, fEOF0, fSol, fRange}, []SlotID{sCalls, sProd}, []RegID{rMark})
	compareArenaBatchParity(t, "cascade-1to0-tail", p1Prod, corpus[64:140], 0, fullOpts,
		[]FlagID{fNeedle, fEOF0, fSol, fRange}, []SlotID{sCalls, sProd}, []RegID{rMark})

	// Add a large persistent DFA to force a 2nd prod bucket (3 -> 2 cascade!).
	for k := 0; k < 6; k++ {
		ch := byte("{[(<:~"[k])
		b2.DefineParallelDFA(fmt.Sprintf("p2_%d", k), true, func(d *ParallelDFABuilder) {
			s0 := d.Start()
			s1 := d.NewState("a")
			s2 := d.NewState("b")
			s3 := d.NewState("c")
			d.OnByte(s0, ch, s1, EffectAddSlot(sProd, 1))
			d.OnDefault(s0, s0)
			d.OnByte(s1, ch, s2, EffectSetReg(rMark, int32(k+1)))
			d.OnDefault(s1, s0)
			d.OnByte(s2, ch, s3)
			d.OnDefault(s2, s1)
			d.OnDefault(s3, s0)
			d.EOFSetFlag(s2, fEOF1)
		})
	}
	p2Prod, err := b2.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p2Prod.Close()
	compareArenaBatchParity(t, "cascade-3to2-full", p2Prod, corpus[:64], 0, fullOpts,
		[]FlagID{fNeedle, fEOF0, fEOF1, fSol, fRange}, []SlotID{sCalls, sProd}, []RegID{rMark})
	compareArenaBatchParity(t, "cascade-3to2-triage", p2Prod, corpus[64:128], 0, triageOpts,
		[]FlagID{fNeedle, fEOF0, fEOF1, fSol, fRange}, []SlotID{sCalls, sProd}, []RegID{rMark})

	// ---- Program 3: AC-only (active_prod == 0, large >96 states so ac_hot2 == NULL) ----
	b3 := NewBuilder()
	fAC := b3.Flag("ac_only")
	for i := 0; i < 60; i++ {
		b3.RuleFlag(fAC, b3.LitI(fmt.Sprintf("kw_%03d_token", i)))
	}
	pACOnly, err := b3.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer pACOnly.Close()
	compareArenaBatchParity(t, "ac-only-full", pACOnly, corpus[:64], 0, fullOpts,
		[]FlagID{fAC}, nil, nil)
	// Also exercise STREAM_LAYOUT and STREAM_CONTENT alongside MLP4!
	layoutOpts := fullOpts
	layoutOpts.CollectRawLayout = true
	compareArenaBatchParity(t, "ac-only-layout", pACOnly, corpus[:32], 0, layoutOpts,
		[]FlagID{fAC}, nil, nil)
	contentOpts := fullOpts
	contentOpts.ContentMinBytes = 1
	compareArenaBatchParity(t, "ac-only-content", pACOnly, corpus[:32], 0, contentOpts,
		[]FlagID{fAC}, nil, nil)
}
