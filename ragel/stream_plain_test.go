package ragel

import (
	"bytes"
	"slices"
	"testing"

	"github.com/yaklang/minirehs"
)

type productPrefixTest struct {
	stream, scalar *Program
	fast, slow     *Scratch
	count, events  SlotID
	last           RegID
	line, run      FlagID
	chain          ChainID
	modes          [4]StreamOptions
}

// Coprime periods force two products. A leading x or y retires only
// one of them. Effects can occur immediately after a full commit block.
func newProductPrefixTest(t testing.TB) *productPrefixTest {
	t.Helper()
	return productPrefixMachine(t, false)
}

func productPrefixMachine(t testing.TB, large bool) *productPrefixTest {
	t.Helper()
	return configuredProductPrefixMachine(t, large, nil)
}

func configuredProductPrefixMachine(t testing.TB, large bool, configure func(*Builder, SlotID, FlagID, ChainID)) *productPrefixTest {
	t.Helper()
	b := NewBuilder()
	count, events := b.Slot("count"), b.Slot("events")
	last := b.Reg("last")
	for _, spec := range []struct {
		name   string
		period int
		stop   byte
		value  int32
	}{{"left", 23, 'x', 1}, {"right", 29, 'y', 100}} {
		b.DefineParallelDFA(spec.name, true, func(d *ParallelDFABuilder) {
			st := d.Start()
			for i := 1; i <= spec.period; i++ {
				next := d.Start()
				if i < spec.period {
					next = d.NewState("tick")
					d.OnByte(st, 'a', next)
				} else {
					d.OnByte(st, 'a', next, EffectAddSlot(count, spec.value), EffectSetReg(last, spec.value))
				}
				d.OnByte(st, spec.stop, DeadDFAState)
				d.OnByte(st, '!', DeadDFAState, EffectAddSlot(count, 2*spec.value))
				d.OnDefault(st, st)
				d.EOFAddSlot(st, count, int32(i)*spec.value)
				st = next
			}
		})
	}
	line, run := b.Flag("line"), b.Flag("run")
	b.LinePrefixFlag(true, false, line, "title")
	b.RuleFlag(run, b.Re("[pqr][A-Z]{2,7}end", 0))
	// The long prefix "marc" and its failure suffix "rc" coincide
	// on v, including a flag. The next byte may also fire an action.
	b.RuleFlag(run, b.Lit("rcv"))
	b.OnMatch(b.Lit("cvz"), func(c *ActionCtx) { c.AddSlot(events, 13) })
	b.OnMatch(b.Lit("AS"), func(c *ActionCtx) { c.AddSlot(events, 1) })
	b.OnMatch(b.Lit(string(bytes.Repeat([]byte("k"), 130))), func(c *ActionCtx) { c.AddSlot(events, 3) })
	b.OnMatch(b.Lit("march"), func(c *ActionCtx) { c.AddSlot(events, 5) })
	b.OnMatch(b.Lit("archer"), func(c *ActionCtx) { c.AddSlot(events, 7) })
	b.OnMatch(b.Lit("orchard"), func(c *ActionCtx) { c.AddSlot(events, 11) })
	chain := b.Chain("sequence", 0, b.Lit("begin"), b.Lit("end"))
	if configure != nil {
		configure(b, events, run, chain)
	}
	if large {
		b.RuleCount(events, 3, b.Re("fk[0369]+nt", minirehs.FlagCaseless))
		b.RuleCount(events, 1, b.GuardOffsetBelowReg(last, 31, b.LitI("memo")))
		b.RuleCount(events, 7, b.Lit("NEWS"))
		b.RuleFlag(run, b.LitI("ews"))
		b.RuleCount(events, 2, b.LitI("ews"))
		// Use distinct paths for all 256 input bytes to fill a large matrix.
		for j := 0; j <= 255; j++ {
			b.RuleFlag(run, b.Lit(string(bytes.Repeat([]byte{byte(j)}, 52))))
		}
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = p.Close() })
	if p.NumProductDFAs() != 2 || p.plain == nil {
		t.Fatal("missing prefix tables")
	}
	ref := p.PureGoView()
	ref.plain = nil
	newScratch := func(prog *Program) *Scratch {
		s, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	full := StreamOptions{
		CollectMorphology: true, RoleLUT: &roles, EnableWindowEntropy: true,
		EnableSketch12: true, EnableInlineDecode: true, EnableBase64Peek: true,
	}
	syntax, clean, triage := full, full, full
	syntax.EnableSyntaxWindow = true
	clean.EnableInlineDecode, clean.EnableBase64Peek = false, false
	triage.RoleLUT, triage.EnableSketch12 = nil, false

	return &productPrefixTest{
		stream: p, scalar: ref, fast: newScratch(p), slow: newScratch(ref),
		count: count, events: events, last: last, line: line, run: run, chain: chain,
		modes: [4]StreamOptions{full, syntax, clean, triage},
	}
}

func (x *productPrefixTest) check(t *testing.T, data []byte, ctx ContextFlag, opt StreamOptions) {
	t.Helper()
	a, c := x.fast, x.slow
	ga, err := x.stream.ScanStream(data, ctx, opt, a)
	if err != nil {
		t.Fatal(err)
	}
	gc, err := x.scalar.ScanStream(data, ctx, opt, c)
	if err != nil {
		t.Fatal(err)
	}
	if ga != gc || a.Stats != c.Stats || !bytes.Equal(a.NormBytes(), c.NormBytes()) || !bytes.Equal(a.B64Bytes(), c.B64Bytes()) {
		t.Fatalf("n=%d cap=%d fast %+v scalar %+v", len(data), opt.MaxDecodeBytes, a.Stats, c.Stats)
	}
	for tr := TrackRaw; tr <= TrackBase64; tr++ {
		if a.TrackSlot(tr, x.count) != c.TrackSlot(tr, x.count) || a.TrackSlot(tr, x.events) != c.TrackSlot(tr, x.events) ||
			a.TrackReg(tr, x.last) != c.TrackReg(tr, x.last) || a.TrackHasFlag(tr, x.line) != c.TrackHasFlag(tr, x.line) ||
			a.TrackHasFlag(tr, x.run) != c.TrackHasFlag(tr, x.run) ||
			a.TrackHasUnfencedFlag(tr, x.run) != c.TrackHasUnfencedFlag(tr, x.run) ||
			a.TrackChainHits(tr, x.chain) != c.TrackChainHits(tr, x.chain) ||
			a.TrackUnfencedHits(tr, x.chain) != c.TrackUnfencedHits(tr, x.chain) {
			t.Fatalf("n=%d cap=%d track=%d", len(data), opt.MaxDecodeBytes, tr)
		}
	}
}

// A suffix may share a final state with an exact literal, a guard, or
// a callback. The next byte can also finish a separate output. Neither
// a failed pair nor a native handoff may lose or repeat the first write.
func TestProductPairLocalOutputs(t *testing.T) {
	for _, large := range []bool{false, true} {
		x := configuredProductPrefixMachine(t, large, func(b *Builder, events SlotID, run FlagID, chain ChainID) {
			b.RuleCount(events, 1, b.LitI("lake"))
			b.RuleCount(events, 1, b.LitI("lakes"))
			b.RuleFlag(run, b.Lit("North"))
			b.RuleCount(events, -3, b.GuardNotInFence(b.LitI("orth")))
			b.RuleCount(events, 5, b.GuardFlagClear(run, b.LitI("norths")))
			b.RuleCount(events, 7, b.GuardTrack(TrackMaskDecoded, b.LitI("bay")))
			b.RuleCount(events, 11, b.GuardChainUnfencedHit(chain, b.LitI("park")))
			b.RuleCount(events, 13, b.LitI("days"))
			b.OnMatch(b.Lit("laked"), func(c *ActionCtx) {
				c.SetSlot(events, 3*c.Slot(events)+int32(c.MatchEnd()))
			})
		})
		opt := x.modes[1]
		opt.CollectChainPositions = true
		for pad := 48; pad < 52; pad++ {
			data := append(bytes.Repeat([]byte("b"), pad), "lakes laked Norths norths beginend park %62ay days "...)
			data = append(data, bytes.Repeat([]byte("lakes Norths "), 6)...)
			for _, ctx := range []ContextFlag{0, CtxMarkdownFence} {
				for _, budget := range []int{0, pad - 1, pad + 4, pad + 5, pad + 41, len(data)} {
					opt.MaxDecodeBytes = budget
					x.check(t, data, ctx, opt)
					checkNativeSpan(t, x.fast, x.slow, x.events, len(data), opt.MaxDecodeBytes)
					for tr := TrackRaw; tr <= TrackBase64; tr++ {
						a, ok := x.fast.TrackChainPositions(tr)
						b, want := x.slow.TrackChainPositions(tr)
						if a != b || ok != want {
							t.Fatalf("chain positions at %d, track %d", pad, tr)
						}
					}
				}
			}
			// Stop the C track at each possible cut, including between
			// consecutive outputs, and compare to an unsplit scalar run.
			step := func(p *Program, sc *Scratch, cut int) *trackRuntime {
				tr := &sc.rawTrack
				tr.reset(p.numChains, p.totalStepSlots, 0, p, 0)
				tr.positions.reset(true)
				p.stepTrackSlice(sc, tr, TrackRaw, data, data, 0, cut)
				p.stepTrackSlice(sc, tr, TrackRaw, data, data, cut, len(data))
				return tr
			}
			want := step(x.scalar, x.slow, 0)
			for cut := 0; cut <= len(data); cut++ {
				got := step(x.stream, x.fast, cut)
				if got.flags != want.flags || got.unfFlags != want.unfFlags || got.slots != want.slots ||
					got.regs != want.regs || got.positions != want.positions || got.acState != want.acState ||
					got.activeProdMask != want.activeProdMask || !slices.Equal(got.prodStates, want.prodStates) ||
					!slices.Equal(got.chainArena, want.chainArena) {
					t.Fatalf("local output mismatch at pad=%d cut=%d large=%t", pad, cut, large)
				}
			}
		}
	}
}

func TestProductPrefixHandoffs(t *testing.T) {
	x := newProductPrefixTest(t)
	text := bytes.Repeat([]byte("a"), 768)
	for _, opt := range x.modes {
		for i := 0; i <= 256; i++ {
			for k, mid := range []string{"ASbegin pQZASend", "\r\n  title!AS", " eyJABCDEFghi01234567==. AS", "%41S + %2565nd", "\t\\u0041S\x00\xff", "begin !end\n"} {
				data := append([]byte{'x' + byte(i%3)}, text[:i]...)
				data = append(data, mid...)
				data = append(data, text[:129+i%67]...)
				if k%2 == 0 {
					data = append(data, text[:512]...)
				}
				opt.MaxDecodeBytes = []int{0, i + 1, i + 2, i + 3, i + 7, len(data) - 1}[i%6]
				ctx := ContextFlag(0)
				if i%5 == 0 {
					ctx = CtxCodeFenceMask
				}
				x.check(t, data, ctx, opt)
			}
		}
	}
}

// The match can end on either byte of a pair, beyond the shallow states
// of the AC machine. A decoder can start at either alignment too.
func TestProductPairLookahead(t *testing.T) {
	x := newProductPrefixTest(t)
	fill := bytes.Repeat([]byte("m"), 520)
	for _, first := range []byte{'x', 'y', 'z'} {
		for _, at := range []int{17, 18} {
			for _, event := range []string{
				"0x2e0x2e", "0X2E0X2E", "0a0x", "/abc", "/*begin*/", "''", "\"\"", "'\"",
				"${AS}", "$AS", "<x>", "<q>", "&amp;", "&no", "%41S+", "+%20AS", "\\x41S",
				"\r\ntitle", "pAZend", "\xc0\xaf", "\x00", "!", "AS", string(bytes.Repeat([]byte("k"), 130)) + "!",
			} {
				data := append([]byte{first}, fill[:at-1]...)
				data = append(data, event...)
				data = append(data, fill[:520-len(data)]...)
				opts := x.modes[1]
				for _, n := range []int{at + 1, at + 2, at + 8, 511, 512, len(data)} {
					opts.MaxDecodeBytes = n
					x.check(t, data[:len(data):len(data)], 0, opts)
					for i := range x.fast.NormBytes() {
						a, b := x.fast.NormRawRange(i, i+1)
						c, d := x.slow.NormRawRange(i, i+1)
						if a != c || b != d {
							t.Fatalf("event %q offset %d cap %d byte %d: [%d,%d) want [%d,%d)", event, at, n, i, a, b, c, d)
						}
					}
				}
			}
		}
	}
}

// A two-byte suffix alone cannot distinguish the long prefixes. Check
// output on either byte, a failed continuation, and a second match
// reached through a failure edge, including after a decoder fork.
func TestProductPairLongPrefix(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, pad := range []int{8, 9, 30, 31, 95, 96} {
		for _, lead := range []string{"", "x", "y", "+", " +", "+%20", "%61%61"} {
			for _, word := range []string{"marcher", "marchAS", "marc!", "orchard", "orcharAS", "orcharcher", "ma%72cher", "beginmarcherend", "k" + string(bytes.Repeat([]byte{'k'}, 130))} {
				data := append([]byte(lead), bytes.Repeat([]byte{'m'}, pad)...)
				data = append(data, word...)
				data = append(data, "+%41S%20beginend++++++++++++"...)
				for _, opt := range x.modes[:2] {
					x.check(t, data, 0, opt)
				}
			}
		}
	}
}

func TestProductPairConvergingPrefix(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, lead := range []string{"", "x", "y", "xy", "%41"} {
		for _, pad := range []int{30, 31} {
			for _, word := range []string{"marcv", "marcvz", "marc%76z", "march", "marc!", "marcw"} {
				data := append([]byte(lead), bytes.Repeat([]byte{'m'}, pad)...)
				data = append(data, word...)
				data = append(data, "-ordinary-tail-0123456789"...)
				for _, ctx := range []ContextFlag{0, CtxCodeFenceMask} {
					x.check(t, data, ctx, x.modes[1])
				}
			}
		}
	}
}

func FuzzProductPrefixEvents(f *testing.F) {
	x := newProductPrefixTest(f)
	f.Add([]byte("AS begin pABend"), uint8(0), uint16(127))
	f.Add([]byte("eyJ01Zabc3456== %41S+"), uint8(9), uint16(91))
	f.Add([]byte("!\\u0041S\t"), uint8(6), uint16(45))
	f.Fuzz(func(t *testing.T, middle []byte, mode uint8, limit uint16) {
		if len(middle) > 8192 {
			t.Skip()
		}
		data := append([]byte{"xyz"[mode%3]}, bytes.Repeat([]byte("a"), int(mode))...)
		data = append(data, middle...)
		data = append(data, bytes.Repeat([]byte("aAb. "), 28)...)
		opt := x.modes[mode%4]
		opt.MaxDecodeBytes = int(limit) % (len(data) + 1)
		opt.EnableWindowEntropy = mode&4 == 0
		var ctx ContextFlag
		if mode&8 != 0 {
			ctx = CtxCodeFenceMask
		}
		x.check(t, data, ctx, opt)
	})
}

// Include arbitrary high bytes in the three-byte history. The prefix
// itself has already passed the ASCII and quote/bracket filters.
func TestPackedPlainHistory(t *testing.T) {
	var input [3 + 128]byte
	for prior := 0; prior < 256; prior++ {
		input[0], input[1], input[2] = byte(prior), byte(prior^255), byte(prior)
		prev := uint64(input[0]) | uint64(input[1])<<8 | uint64(input[2])<<16
		for j := 3; j < len(input); j++ {
			b := byte((j*31 + prior) % 128)
			if j%11 < 5 || morphByteLUT[b] > 2 {
				const token = "Aa..//./zZ "
				b = token[(j+prior)%len(token)]
			}
			input[j] = b
		}
		for n := 0; n <= 128; n++ {
			got := scanLoopVars{prevCase: uint8((prior + n) % 3)}
			want := got
			got.plainAdjacent(prev, input[3:3+n:3+n])
			for i := 3; i < n+3; i++ {
				want.observeAdjacent(input[:], i, input[i])
				want.observeCase(morphByteLUT[input[i]])
			}
			if got.prevCase != want.prevCase || got.alphaAdj != want.alphaAdj || got.caseFlips != want.caseFlips ||
				got.repeatAdj != want.repeatAdj || got.periodicAdj != want.periodicAdj {
				t.Fatalf("plain counters differ for history %06x, n=%d", prev, n)
			}
		}
	}
}

// An escape can consume a suffix that still needs raw transitions. The
// following literal run must neither enqueue it again nor defer a drain.
func TestProductPrefixQueueBoundaries(t *testing.T) {
	x := newProductPrefixTest(t)
	x.stream = x.stream.PureGoView()
	fill := bytes.Repeat([]byte("zA.a"), 560)
	for _, lead := range []string{"x", "y", "xy", "z"} {
		for _, size := range []int{11, 12, 13, 63, 64, 65, 127, 128, 129, 1078, 1079, 1080, 1081, 1084, 2163} {
			data := append([]byte(lead+"%41"), fill[:size]...)
			data = append(data, "+\t*%2561%20\r\n title\x00!"...)
			for k, opt := range x.modes {
				opt.EnableWindowEntropy = k%2 == 0
				x.check(t, data[:size:size], 0, opt)
				for _, n := range []int{size - 1, size + 2, len(data)} {
					opt.MaxDecodeBytes = n
					x.check(t, data[:len(data):len(data)], 0, opt)
					for j := range x.fast.NormBytes() {
						a, b := x.fast.NormRawRange(j, j+1)
						c, d := x.slow.NormRawRange(j, j+1)
						if a != c || b != d {
							t.Fatalf("prefix=%q n=%d cap=%d norm[%d] range [%d,%d), want [%d,%d)", lead, size, n, j, a, b, c, d)
						}
					}
				}
			}
		}
	}
}

// One window can exhaust its repeated symbols long before the other.
// Cover overlapping and disjoint windows, including an odd final window.
func TestProductWindowUnequalRepeatMasks(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, n := range []int{48, 60, 511, 512, 513, 767, 768, 1024, 1567} {
		step := 12
		if n > 512 {
			step = n / 32
		}
		data := make([]byte, n)
		for _, period := range []int{1, 2, 3, 4, 5, 7, 12, 19, 24} {
			for _, side := range []int{0, 1} {
				for i := range data {
					data[i] = byte('a' + i%24)
					if (i/step)&1 == side {
						data[i] = byte('a' + i%period)
					}
				}
				x.check(t, data, 0, x.modes[1])
			}
		}
	}
}

// A decoder step may consume beyond the last committed AC transition.
// Compare plain bytes and multi-byte emissions as the queues fill, drain
// and wake the decoded track. Reuse both scratch buffers across cases.
func TestProductPrefixEmissionLimit(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, boundary := range []int{256, decodeLookahead, decodeLookahead + 256, decodeStageBufCap - 4, decodeStageBufCap, 2*decodeLookahead + 1024 + decLookaheadLag} {
		for shift := -3; shift <= 3; shift++ {
			for j, tail := range []string{"A0", "0x2e0X2E", "0x2e0x2e0x2f", "%25%34%31", "%2541S"} {
				data := append([]byte("%41"), bytes.Repeat([]byte("b"), boundary-1+shift)...)
				data = append(data, tail...)
				data = append(data, "AS begin title! %2565nd 0123456789"...)
				opt := x.modes[j%2]
				if shift == -3 {
					opt.MaxDecodeBytes = boundary + len(tail) - 2
				}
				x.check(t, data, 0, opt)
				for k := range x.fast.NormBytes() {
					a, b := x.fast.NormRawRange(k, k+1)
					c, d := x.slow.NormRawRange(k, k+1)
					if a != c || b != d {
						t.Fatalf("boundary=%d shift=%d tail=%q norm[%d] got [%d,%d) want [%d,%d)", boundary, shift, tail, k, a, b, c, d)
					}
				}
			}
		}
	}
}

// A replacement extends an existing tag by its emitted length. Only a
// literal byte opens or closes a tag in the current decoder stage.
func TestProductPrefixEscapedTagAge(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, tc := range []struct {
		prefix, want string
		layers       int
	}{
		{"%41zzzz%3C", "azzzz<name", 2},
		{"%41q<label%3E", "aq<label>name", 1},
		{"%41q<label%20", "aq<label name", 1},
		{"%41q<label>", "aq<label>\\name", 1},
		{"%41q<label ", "aq<label \\name", 1},
	} {
		const suffix = " summary 0123456789"
		raw := []byte(tc.prefix + "\\name" + suffix)
		x.check(t, raw, 0, x.modes[1])
		if got := x.fast.NormBytes(); string(got) != tc.want+suffix || int(x.fast.Stats.NestedLayers) != tc.layers {
			t.Fatalf("%q: normalized=%q layers=%d", tc.prefix, got, x.fast.Stats.NestedLayers)
		}
	}
	for _, start := range []string{"%41q<", "x%41q<", "xy%41q<"} {
		for _, age := range []int{22, 23, 24, 25} {
			for _, encoded := range []string{"%41", "%3c", "%3e", "%20"} {
				raw := append([]byte(start), bytes.Repeat([]byte{'z'}, age)...)
				raw = append(raw, encoded+"\\name summary 0123456789"...)
				x.check(t, raw, 0, x.modes[0])
				for k := range x.fast.NormBytes() {
					a, b := x.fast.NormRawRange(k, k+1)
					c, d := x.slow.NormRawRange(k, k+1)
					if a != c || b != d {
						t.Fatalf("age=%d encoded=%s: mapping %d at [%d,%d), want [%d,%d)", age, encoded, k, a, b, c, d)
					}
				}
			}
		}
	}
}

// Secondary-byte filters may over-dispatch, but a valid decoder lead
// must reach the ordered step in either position of a paired transition.
func TestProductPrefixHighLookahead(t *testing.T) {
	x := newProductPrefixTest(t)
	forms := []string{
		"\xc0\x80", "\xc1\x81", "\xc4\x8a", "\xc4\x8d", "\xe0\x80\x81", "\xe2\x80\x8b", "\xe2\x80\xae",
		"\xe5\x98\x8a", "\xe5\x98\x8d", "\xef\xbb\xbf", "\xef\xbf\xbd", "\xef\xbc\x8e", "\xef\xbc\x8f",
		"\xef\xbc\x9c", "\xef\xbc\x9e", "\xf0\x80\x80\x81", "資料", "%41", "\xe5x", "\xe0*", "\xef{",
	}
	for _, s := range forms {
		for _, prefix := range []string{"zzzzzzzzzzzz", "zzzzzzzzzzzzz", "xyzzzzzzzzzz", "yzzzzzzzzzzzz", "%41zzzzzzzzzz"} {
			raw := []byte(prefix + s + "AS begin end 0123456789")
			opt := x.modes[1]
			for n := 0; n <= len(s)+1; n++ {
				opt.MaxDecodeBytes = len(prefix) + n
				if n > len(s) {
					opt.MaxDecodeBytes = len(raw)
				}
				x.check(t, raw, 0, opt)
			}
		}
	}
}

// A valid %HH may be the first byte of a multi-triplet form. Vary
// the next byte and the decode budget independently of the raw suffix.
func TestPercentByteBoundaries(t *testing.T) {
	x := newProductPrefixTest(t)
	const hex = "0123456789aBcDeF"
	for v := 0; v < 256; v++ {
		for _, suffix := range []string{"%80%80%81", "%20", "%2e", "%BF", "%q5", "Z"} {
			raw := []byte("%41eyebook%")
			raw = append(raw, hex[v>>4], hex[v&15])
			end := len(raw)
			raw = append(raw, suffix...)
			raw = append(raw, " data AS 0123456789"...)
			for _, limit := range []int{end - 1, end, len(raw)} {
				opt := x.modes[v&1]
				opt.MaxDecodeBytes = limit
				x.check(t, raw, 0, opt)
				for k := range x.fast.NormBytes() {
					a, b := x.fast.NormRawRange(k, k+1)
					c, d := x.slow.NormRawRange(k, k+1)
					if a != c || b != d {
						t.Fatalf("byte=%02x tail=%s limit=%d at %d mapped to [%d,%d), want [%d,%d)", v, suffix, limit, k, a, b, c, d)
					}
				}
			}
		}
	}
}

// The first queue can end with a literal lead or contain one before
// a real substitution. Keep the prefix in the next queue in the latter
// case, since replacing the suffix can complete an earlier escape.
func TestStableQueueIncompleteLead(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, pad := range []int{0, 8, 12, 13, 14, 30, 63, 1005, 1078, 1334, 2157} {
		for _, suffix := range []string{
			"%", "%0", "%Z", "%u", "%Aq", "%20%25", "%%34%31", "%25%2534%2531",
			"%25u00%2534%2531", "%25%25u0025%2520", "%25bG%25QF", "%25%25%2531",
			"%e5%ad%97", "%C4%8A", "%C4%258D", "%ef%bc%8E", "%e2%80%8e",
			"%e2%80%258e", "%25%2543%2534%2580", "%25%2525%25", "%3C%25q%255C",
			"0x4142", "0x2e0x2E", "%30x2e0x2e",
			// A later substitution can complete an otherwise literal
			// entity, compound hex sequence, tag or JSON join.
			"%26q=a%26v=b", "%26amp;", "%26%2561mp;", "%26%2523x41;",
			"%30x2e0%25782e", "%3Cx%253E", "%5C%2F", "%5C%22part",
			"a%5C%22,%5C%22b%5C%22,%5C%22c", "%255C%252F%255C%2522",
		} {
			start := "%41" + string(bytes.Repeat([]byte("t"), pad))
			raw := []byte(start + suffix + " tail")
			for _, n := range []int{len(start) + len(suffix) - 1, len(start) + len(suffix), len(raw)} {
				opts := x.modes[pad&1]
				opts.MaxDecodeBytes = n
				x.check(t, raw, 0, opts)
				for j := range x.fast.NormBytes() {
					f, t0 := x.fast.NormRawRange(j, j+1)
					g, t1 := x.slow.NormRawRange(j, j+1)
					if f != g || t0 != t1 {
						t.Fatalf("%q pad=%d limit=%d left a different map at %d", suffix, pad, n, j)
					}
				}
			}
		}
	}
}

// Every stage must fold the bytes it produces, including replacements
// whose literal output crosses a drain boundary on the next stage.
func TestQueuedLiteralCaseFolding(t *testing.T) {
	x := newProductPrefixTest(t)
	const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const hex = "0123456789ABCDEF"
	var encoded []byte
	for i := range upper {
		hi, lo := hex[upper[i]>>4], hex[upper[i]&15]
		for _, lead := range []string{"%", "%25", "%2525", "%u00", `\u00`, `\x`, "&#x"} {
			encoded = append(encoded, lead...)
			encoded = append(encoded, hi, lo, ';')
		}
	}
	for _, pad := range []int{0, 15, 16, 31, 255, 1079, 1080, 1336, 2175, 4097} {
		raw := append(bytes.Repeat([]byte(upper), 1+pad/len(upper))[:pad], "%41<AS>"...)
		raw = append(raw, encoded...)
		raw = append(raw, bytes.Repeat([]byte(upper+"%2541."), 45)...)
		for _, limit := range []int{pad + 16, pad + len(encoded), len(raw)} {
			opts := x.modes[pad&1]
			opts.MaxDecodeBytes = limit
			opts.CompactLargeOffsets = pad&1 == 0
			x.check(t, raw, 0, opts)
			norm := x.fast.NormBytes()
			if len(norm) == 0 || bytes.ContainsAny(norm, upper) {
				t.Fatalf("pad=%d limit=%d: missing or unfolded normalized bytes", pad, limit)
			}
			for j := range norm {
				a, b := x.fast.NormRawRange(j, j+1)
				c, d := x.slow.NormRawRange(j, j+1)
				if a != c || b != d {
					t.Fatalf("pad=%d limit=%d: different source interval at %d", pad, limit, j)
				}
			}
		}
	}
}

// A literal run can restart after a substitution or a partial rune. Spaces
// at the ends of groups remain pending until the next non-space arrives.
func TestQueuedLiteralResume(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, lead := range []string{"中文", "\xff", "\xe4\xb8", "<term>", "\t"} {
		for _, n := range []int{0, 3, 4, 15, 16, 1077, 2158} {
			data := append([]byte("%25%32%30"), bytes.Repeat([]byte("r"), n)...)
			data = append(data, lead...)
			data = append(data, "a bcdefghijklm nabc xyz  %25%34%31\t  "...)
			opt := x.modes[n&1]
			opt.CompactLargeOffsets = n&2 == 0
			x.check(t, data, 0, opt)
			norm := x.fast.NormBytes()
			trim := x.fast.Stats.NormTrim
			if trim.TrimSpaces != 5 || trim.TrailWS != 3 || !bytes.HasSuffix(norm, []byte("xyz  a\t  ")) {
				t.Fatalf("n=%d lead=%q trim=%+v", n, lead, trim)
			}
			for j := range norm {
				a, b := x.fast.NormRawRange(j, j+1)
				c, d := x.slow.NormRawRange(j, j+1)
				if a != c || b != d {
					t.Fatalf("n=%d lead=%q source interval at %d", n, lead, j)
				}
			}
		}
	}
}

// A literal run cannot open a tag, but a closing byte inside the run
// must stop the age counter. The next escape is sensitive to both that
// counter and the layer on which it first becomes a backslash.
func TestQueuedLiteralTagAge(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, slash := range []string{"%5C", "%255C"} {
		for _, width := range []int{4, 15, 16, 17, 24, 25, 33} {
			for _, mark := range []byte{'r', '>', ' ', '\n', '\t'} {
				word := bytes.Repeat([]byte{'r'}, width)
				word[min(7, width-1)] = mark
				const tail = "name example with trailing text"
				b := []byte("%3C" + string(word) + slash + tail)
				x.check(t, b, 0, x.modes[1])
				norm := x.fast.NormBytes()
				want := tail
				if width > 24 || mark == '>' || mark == ' ' || mark == '\n' {
					want = "\\" + tail
				}
				if len(norm) != 1+width+len(want) || !bytes.HasSuffix(norm, []byte(want)) {
					t.Fatalf("width=%d byte=%q slash=%s got %q", width, mark, slash, norm)
				}
				for j := range norm {
					a, b := x.fast.NormRawRange(j, j+1)
					c, d := x.slow.NormRawRange(j, j+1)
					if a != c || b != d {
						t.Fatalf("width=%d byte=%q slash=%s source interval at %d", width, mark, slash, j)
					}
				}
			}
		}
	}
}

// A stable queue has already finished substitutions. Folding its UTF-8
// suffix must still preserve a partial rune, whitespace, and the histogram.
func TestStableQueueUTF8Suffix(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, text := range []string{
		"éΩЖ中 \t ß  ", "   世a\n\t一 𝄞 Z",
		"\xc2\x80\xdf\xbf\xe1\x80\x80\xef\xbf\xbf", "\xffäÖ文",
		"\x80中", "\xe2中", "\xc2字", "\xff\xe4\xb8\x80",
		"\xc3\xc3\xa9", "\xe4\xc2\x80", "\xed\xa0\x80Ω", "\xe0\x80\x80",
	} {
		for _, prefix := range []string{"%41follow-through", "%2541abc"} {
			raw := []byte(prefix + text)
			for _, n := range []int{len(raw), len(raw) - 1, len(raw) - 2} {
				for _, min := range []int{0, 1} {
					opt := x.modes[0]
					opt.ContentMinBytes = min
					x.check(t, raw[:n], 0, opt)
					a, b := x.fast.ContentHistogram(TrackDecoded), x.slow.ContentHistogram(TrackDecoded)
					if (a == nil) != (b == nil) || (a != nil && *a != *b) {
						t.Fatalf("decoded byte counts differ for %q", raw[:n])
					}
				}
			}
		}
	}
}

// The second decoded queue may only combine complete literal pairs.
// Exercise both edges of the lookahead, including a lead that becomes
// special only after the previous layer has emitted its continuation.
func TestQueuedUTF8Pairs(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, text := range []string{
		"\xc2\x80éΩЖאش\xdf\xbf", "\xc0\x80\xc1\x9f", "\xffàΩ中",
		"\xc3%a9", "\xc4%258a\xc4%258d", "\xc4\x8b", "\xe4\xc3\xa9",
		"\xc3 \xc2", "\xc3\xc3\xa9\x80", " > \tä\n  ",
	} {
		for _, pad := range []int{0, 15, 1078, 1080, 2160, 2175} {
			raw := append([]byte("%25%32%30<"), bytes.Repeat([]byte{'z'}, pad)...)
			at := len(raw)
			raw = append(raw, text...)
			raw = append(raw, "%255Cname space after queue and extra text  "...)
			for _, limit := range []int{at + 1, at + 2, len(raw)} {
				opt := x.modes[pad&1]
				opt.MaxDecodeBytes = limit
				opt.CompactLargeOffsets = pad&1 == 0
				x.check(t, raw, 0, opt)
				for j := range x.fast.NormBytes() {
					a, b := x.fast.NormRawRange(j, j+1)
					c, d := x.slow.NormRawRange(j, j+1)
					if a != c || b != d {
						t.Fatalf("pad=%d limit=%d: source interval at %d", pad, limit, j)
					}
				}
			}
		}
	}
}

func TestQueuedUTF8Carry(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, text := range []string{
		"中あ한界", "\xe1\x80\x80\xee\xbf\xbf", "\xe0\x80\x80", "\xed\xa0\x80",
		"\xe4\xb8%AD", "\xe4%25B8%25AD", "\xe4\xb8A", "\xff中", "\xf0\x90\x80\x80",
	} {
		for _, pad := range []int{0, 15, 16, 254, 1078, 1080, 1335, 2175} {
			raw := append([]byte("%25%32%30<"), bytes.Repeat([]byte("p"), pad)...)
			n := len(raw)
			raw = append(raw, text...)
			raw = append(raw, "> %25%34%31  \n"...)
			raw = append(raw, bytes.Repeat([]byte("文 あ"), 24)...)
			for _, limit := range []int{n + 1, n + 2, n + 3, len(raw)} {
				opts := x.modes[pad&1]
				opts.MaxDecodeBytes = limit
				opts.CompactLargeOffsets = pad&1 == 0
				x.check(t, raw, 0, opts)
				for j := range x.fast.NormBytes() {
					a, b := x.fast.NormRawRange(j, j+1)
					c, d := x.slow.NormRawRange(j, j+1)
					if a != c || b != d {
						t.Fatalf("pad=%d limit=%d: different source interval at %d", pad, limit, j)
					}
				}
			}
		}
	}
}

// Check the literal decision at every position of a vector, including the
// lookahead from its final byte into the following block. Several inputs
// only become special after normalization joins the two pieces.
func TestQueuedUTF8Lookahead(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, part := range []string{
		"学习数据", "日本語한국어", "！．／＜＞", "\u2026\u200b\u200e\u202a",
		"\ufffd\ufeff\ufffd", "\xe5\x98\x8a", "\xe5\x98\x8d", "\xe5\x98\x80",
		"\xe5%98%8a", "%25e5%2598%258d", "\xe5\x98", "\xe2\x80", "\xef\xbc",
		"\xc1\x9f\xc4\x8a", "\xe0\x80\x83", "\xf0\x80\x80\x87",
	} {
		for k := 0; k < 16; k++ {
			for _, pos := range []int{0, 1070} {
				raw := append([]byte("%41"), bytes.Repeat([]byte{'t'}, pos+k)...)
				at := len(raw)
				raw = append(raw, part...)
				raw = append(raw, "文 <tag%3e\\name %2541 %2520end"...)
				opt := x.modes[k&1]
				opt.CompactLargeOffsets = k&2 == 0
				for _, cut := range []int{at + 1 + k%len(part), len(raw)} {
					opt.MaxDecodeBytes = cut
					x.check(t, raw, 0, opt)
					for j := range x.fast.NormBytes() {
						a, b := x.fast.NormRawRange(j, j+1)
						c, d := x.slow.NormRawRange(j, j+1)
						if a != c || b != d {
							t.Fatalf("part=%q pad=%d cut=%d: mismatched interval at %d", part, pos+k, cut, j)
						}
					}
				}
			}
		}
	}
}

// Exercise a compiled pair plan with two, one and zero live products.
// Use a one-byte offset to put events on both sides of a pair. Check
// the next pair's first byte even at the final admissible boundary.
func TestProductPairLargeAlphabet(t *testing.T) {
	x := productPrefixMachine(t, true)
	ac := &x.stream.machines[0].ac
	if ac.use32 || len(ac.trans16) < 1<<21 {
		t.Fatalf("expected a large 16-bit machine, got %d by %d", ac.numStates, ac.stride)
	}
	for _, pre := range []string{"zz", "zx", "zy", "xy"} {
		for _, padding := range []int{20, 21, 568, 569} {
			head := append([]byte(pre), bytes.Repeat([]byte("a"), padding)...)
			for _, v := range []string{
				"marcher", "marcvz", "AS%41S", "a\r\ntitle", "pABend",
				"fk%30nt", "FK%2539nt", "fK", "fK3ntAS", "fkfk6nt",
				"\x00\xf0\x80\x80\x80", "\xe5\x98\x8a", " +0x2e", "'\"\"''", "%2541+S",
				"/*begin*/xyzend", "mEmoNEWSAS", "m%65moNews begin end", "memoNEWS\r\ntitle", string(bytes.Repeat([]byte{0xd8}, 53)),
			} {
				data := append(head, v...)
				data = append(data, " begin AS end !text"...)
				for _, opt := range x.modes {
					x.check(t, data, 0, opt)
				}
			}
		}
	}
	// A bounded count, an exact leaf with a folded suffix, then a Go
	// action. The first product sets the limit to 1 and the second to
	// 100. Without those transitions the start must be below 31.
	for _, tc := range []struct {
		padding int
		fill    byte
		want    int32
	}{{22, 'a', 11}, {23, 'a', 10}, {28, 'a', 10}, {29, 'a', 11}, {30, 'z', 11}, {31, 'z', 10}} {
		data := append(bytes.Repeat([]byte{tc.fill}, tc.padding), "memoNEWS-AS"...)
		data = append(data, bytes.Repeat([]byte("z"), 32)...)
		for _, opt := range x.modes {
			x.check(t, data, 0, opt)
			if got := x.fast.TrackSlot(TrackRaw, x.events); got != tc.want {
				t.Fatalf("%c x %d: count %d, want %d", tc.fill, tc.padding, got, tc.want)
			}
			data[tc.padding+4] = 'n'
			x.check(t, data, CtxMarkdownFence, opt)
			if got := x.fast.TrackSlot(TrackRaw, x.events); got != tc.want-7 {
				t.Fatalf("case mismatch: count %d, want %d", got, tc.want-7)
			}
			data[tc.padding+4] = 'N'
		}
	}
	// An unconditional runner may die on the byte after its prefix.
	// Cover both alignments, the inclusive bounds and the gaps between.
	for _, n := range []int{20, 21} {
		data := append(bytes.Repeat([]byte("z"), n), "Fk0nt"...)
		data = append(data, bytes.Repeat([]byte("z"), 32)...)
		for b := 0; b < 256; b++ {
			data[n+2] = byte(b)
			x.check(t, data, 0, x.modes[0])
			var want int32
			if b == '0' || b == '3' || b == '6' || b == '9' {
				want = 3
			}
			if got := x.fast.TrackSlot(TrackRaw, x.events); got != want {
				t.Fatalf("n=%d first byte %#x: count %d, want %d", n, b, got, want)
			}
		}
	}
}

// The left neighbor is the preceding emitted byte, even across an
// erased code point. The right neighbor is from this layer's input.
func TestProductPrefixTripleNeighbors(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, test := range []struct {
		in, out    string
		hits, bidi int
	}{
		{"%41\u200e\u200f ", "a ", 2, 2},
		{"%20\u200e\u200f ", "  ", 0, 0},
		{"%20\ufeff\u200eZ", " z", 1, 1},
		{"%20\ufffd%41", " a", 1, 0},
		{"%41\uff0e\uff0f\uff1c\uff1e ", "a./<> ", 4, 0},
		{"%20\xe5\x98\x8a\xe5\x98\x8d ", " \n\r ", 2, 0},
		{"%41\xe5\x98\x89\xef\xbc\x9d", "a\xe5\x98\x89\xef\xbc\x9d", 0, 0},
	} {
		const tail = "AS begin end 0123456789"
		x.check(t, []byte(test.in+tail), 0, x.modes[1])
		a := x.fast
		if string(a.NormBytes()) != test.out+"as begin end 0123456789" ||
			a.Stats.EvasionUnicodeHits != test.hits || a.Stats.BidiMarkHits != test.bidi {
			t.Fatalf("input %q: got %q, hits=%d bidi=%d", test.in, a.NormBytes(), a.Stats.EvasionUnicodeHits, a.Stats.BidiMarkHits)
		}
	}
	for _, n := range []int{0, 15, 23, 1076, 1081, 1340, 2701} {
		for _, mark := range []string{"\u200e", "\u202d", "\ufffd", "\ufeff", "\uff1e", "\xe5\x98\x8d", "\xe5%2598%258d"} {
			prefix := append([]byte("%41<"), bytes.Repeat([]byte{'z'}, n)...)
			raw := append(prefix, mark+"\\name AS begin end 1234567890"...)
			for _, cap := range []int{len(prefix) + 1, len(prefix) + 2, len(raw)} {
				opt := x.modes[1]
				opt.MaxDecodeBytes = cap
				x.check(t, raw, 0, opt)
				for i := range x.fast.NormBytes() {
					a, b := x.fast.NormRawRange(i, i+1)
					c, d := x.slow.NormRawRange(i, i+1)
					if a != c || b != d {
						t.Fatalf("n=%d mark=%q limit=%d at %d: [%d,%d), want [%d,%d)", n, mark, cap, i, a, b, c, d)
					}
				}
			}
		}
	}
}

// A product can retire at a plain byte, while the other still has
// pending effects. A stop before that byte must preserve both machines.
func TestProductPrefixRetirement(t *testing.T) {
	x := newProductPrefixTest(t)
	for _, pos := range []int{0, 3, 4, 5, 10, 22, 28, 58, 111, 1023, 1091} {
		for _, edge := range []string{"x", "y", "xy", "!", "x!", "%78", "x%41S", "%41x", "x\ntitle", "xAS", "AxS", "xrcvz"} {
			for _, prefix := range []string{"", "%41"} {
				raw := append([]byte(prefix), bytes.Repeat([]byte{'a'}, pos)...)
				raw = append(raw, edge+"aaaASbegin end aaaaaaaaaaaaa"...)
				o := x.modes[1]
				o.MaxDecodeBytes = len(raw)
				x.check(t, raw, 0, o)
				for tr := TrackRaw; tr <= TrackBase64; tr++ {
					a, b := x.fast.trackPtr(tr), x.slow.trackPtr(tr)
					if a == nil || b == nil {
						continue
					}
					if a.activeProdMask != b.activeProdMask {
						t.Fatalf("track %d pos %d at %q: active %b want %b", tr, pos, edge, a.activeProdMask, b.activeProdMask)
					}
					for _, pr := range x.stream.prodDFAs {
						for _, id := range pr.compIDs {
							got, want := x.fast.TrackDFAState(tr, id), x.slow.TrackDFAState(tr, id)
							if got != want {
								t.Fatalf("track %d pos %d at %q: dfa %d state %d want %d", tr, pos, edge, id, got, want)
							}
						}
					}
				}
			}
		}
	}
}

// An effect ends an otherwise silent prefix. Windows strictly before it
// must be visible to the dispatcher, including more than one per prefix.
func TestPlainPrefixWindowCommit(t *testing.T) {
	x := newProductPrefixTest(t)
	p, sc, opts := x.stream.PureGoView(), x.fast, x.modes[2]
	for _, stop := range []int{23, 24, 35, 36, 47, 48, 59, 60, 119, 120, 130} {
		raw := bytes.Repeat([]byte("Nuz"), 50)
		copy(raw[24:], bytes.Repeat([]byte("m"), 24))
		raw[stop] = '!' // Both products have an effect on this byte.
		var lv scanLoopVars
		p.prepareScanStream(raw, 0, &opts, sc, &lv, false, regionAuto)
		var dst [128]byte
		end := p.plainPrefix(raw, 3, dst[:], sc, &lv, opts.RoleLUT, false, false)
		if end != stop {
			t.Fatalf("prefix ended at %d, want %d", end, stop)
		}
		next, lo, hi := 23, 8.0, 0.0
		for next < stop {
			h := computeWin24Entropy(raw[next-23 : next+1])
			lo, hi = min(lo, h), max(hi, h)
			next += 12
		}
		if lv.nextWinEnd != next || sc.Stats.HasWinEntropy != (next > 23) ||
			sc.Stats.MinWinEntropy != lo || sc.Stats.MaxWinEntropy != hi {
			t.Fatalf("incorrect committed windows before effect at %d, next %d, want %d", stop, lv.nextWinEnd, next)
		}
	}
}

// A three-window group needs 48 committed bytes, a fourth window needs
// 60. Compare all stats against the byte loop without a prefix plan.
func TestWindowEntropyOverlap(t *testing.T) {
	x := newProductPrefixTest(t)
	check := func(raw []byte) {
		t.Helper()
		x.check(t, raw, 0, x.modes[1])
	}
	// An AS callback can split a group even in a much longer field.
	for _, n := range []int{47, 48, 49, 59, 60, 61, 72, 95, 96, 107, 108, 109, 512, 513} {
		for _, split := range []int{-1, 0, 22, 23, 34, 35, 46, 47, 48, 58, 59, 60, 94, 95, 106, 107} {
			if split+2 > n {
				continue
			}
			raw := make([]byte, n)
			for i := range raw {
				raw[i] = 'a' + byte((i*i+3*i+i/12)%(2+i/12%17))
			}
			if split >= 0 {
				copy(raw[split:], "AS")
			}
			check(raw)
		}
	}
	// Only one window contains both endpoints. Losing the very last
	// successor of its first byte would make all four entropies equal.
	for start := 0; start <= 36; start += 12 {
		raw := make([]byte, 60)
		for i := range raw {
			raw[i] = byte(i + 64)
		}
		raw[start+23] = raw[start]
		check(raw)
	}
	// Give each window a unique extremum, including the tail group
	// after four complete windows. Reuse the scratch across both cases.
	for start := 0; start <= 72; start += 12 {
		flat, distinct := make([]byte, 96), make([]byte, 96)
		for i := range flat {
			if i < start || i >= start+24 {
				flat[i] = byte(i + 64)
			} else {
				distinct[i] = byte(i + 64)
			}
		}
		check(flat)
		check(distinct)
	}
}

func TestWindowEntropyHalfHistory(t *testing.T) {
	x := newProductPrefixTest(t)
	// The same value occurs again just outside each window. Make a
	// single pair repeat across the boundary of two adjacent halves.
	// A stale tag or a dropped lane changes that window's minimum.
	text := bytes.Repeat([]byte("BCDEFGHIJKLMnopqrstuvwxy"), 22)
	for half := 0; half < 41; half++ {
		for lane := 0; lane < 12; lane++ {
			at := 12*half + lane
			raw := bytes.Clone(text[:504])
			raw[at+12] = raw[at]
			x.check(t, raw, 0, x.modes[1])
		}
	}
	// Exercise the single-group boundary, the longest run and the
	// change of stride. A callback ends the current committed span.
	for _, n := range []int{71, 72, 73, 503, 504, 505, 512, 513} {
		for _, split := range []int{0, 69, 70, 71, 72, 83, 287, 407} {
			raw := bytes.Repeat([]byte("MMMMMMNNNOPPQQRRRTTTTUUV"), 22)[:n:n]
			if split+2 <= n {
				copy(raw[split:], "AS")
			}
			x.check(t, raw, 0, x.modes[1])
		}
	}
}
