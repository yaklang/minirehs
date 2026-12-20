package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

// Compare the raw shortcut, including native/Go handoffs, against the
// full byte dispatcher with the same options. The callback observes the
// intermediate context at each match, not just the final quote depth.
func TestRawPrefixBoundaries(t *testing.T) {
	b := NewBuilder()
	hit := b.Slot("hit")
	label := b.Flag("label")
	order := b.Reg("order")
	b.RuleFlag(label, b.GuardNextInSet(BuildByteSetMask(" :"), b.LitI("note")))
	for _, v := range []string{"alpine", "brochure", "catalog", "dahlia", "evening", "flowers", "garden"} {
		b.RuleFlag(label, b.LitI(v))
	}
	b.RuleCount(hit, 1, b.Re("item[0-9]+end", 0))
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		c.SetReg(order, c.Reg(order)*31+int32(c.MatchEnd()+17*c.BracketDepth()+4096*int(c.QuoteState())))
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.rawACMachine(StreamOptions{}) || p.rawPairs == nil {
		t.Fatal("expected direct raw scan")
	}
	a := &p.machines[0].ac
	for x, v := range p.rawPairs.root {
		for y, alpha := range a.alphaMap {
			if p.rawPairs.mask[x]&p.rawPairs.bit[y] != 0 {
				continue
			}
			if trimWSLUT[y] || morphByteLUT[y] >= 3 || a.trans16[int(v)*a.stride+int(alpha)] != p.rawPairs.root[y] {
				t.Fatalf("lost event for %02x,%02x", x, y)
			}
		}
	}
	ref := p.PureGoView()
	warm := func(p *Program) *Scratch {
		s, e := p.NewScratch()
		if e != nil {
			t.Fatal(e)
		}

		return s
	}
	native, goOnly, slow := warm(p), warm(ref), warm(ref)
	defer native.Close()
	defer goOnly.Close()
	defer slow.Close()
	compare := func(raw []byte) {
		t.Helper()
		o := StreamOptions{SkipLegacyMaterialize: len(raw)%2 == 0}
		var lv scanLoopVars
		ref.prepareScanStream(raw, 0, &o, slow, &lv, false, regionAuto)
		ref.finishAndTailScanStream(raw, 0, 0, &o, slow, &lv)
		for idx, s := range []*Scratch{native, goOnly} {
			engine := p
			if idx == 1 {
				engine = ref
			}
			if _, err := engine.ScanStream(raw, 0, o, s); err != nil {
				t.Fatal(err)
			}
			if s.Stats != slow.Stats || s.Reg(order) != slow.Reg(order) || s.Slot(hit) != slow.Slot(hit) || s.HasFlag(label) != slow.HasFlag(label) || s.rawTrack.acState != slow.rawTrack.acState || s.rawTrack.ctx != slow.rawTrack.ctx || s.curQuoteByte != slow.curQuoteByte || s.curBracketDepth != slow.curBracketDepth {
				t.Fatalf("path=%d size=%d trim=%v want %v order=%d want %d", idx, len(raw), s.Stats.RawTrim, slow.Stats.RawTrim, s.Reg(order), slow.Reg(order))
			}
		}
	}
	samples := []string{"\v\f\r\n\t ", "[[('([\"]a{xx} )z  ", "[abc]  [ 010 ] ", "niTnnotn not 001", "\x80\xff\t\x00\n中文aa ", "note0\n\r ", "item1234", "\n\r\n  \v\fa", "aaaaaaaa"}
	for _, sample := range samples {
		buf := bytes.Repeat([]byte(sample), 600/len(sample)+1)
		for n := 1; n <= 512; n++ {
			compare(buf[:n:n])
			copyBuf := append([]byte(nil), buf[:n]...)
			compare(append(copyBuf, "!\tNe! note: item127end ( ! { \n\t"...))
		}
	}
	rng := rand.New(rand.NewSource(421))
	var buf [4096]byte
	for i := 0; i < 1500; i++ {
		n := 128 + rng.Intn(len(buf)-127)
		rng.Read(buf[:n])
		compare(buf[:n:n])
	}
}

func TestRawPairClassAliases(t *testing.T) {
	// Full byte alphabet. Adjacent output on one column must survive
	// folding with an otherwise plain, non-ASCII successor.
	a := acDFA{stride: 256, numStates: 2, trans16: make([]uint16, 2*256)}
	for i := range a.alphaMap {
		a.alphaMap[i] = uint8(i)
	}
	a.trans16['Z'] = 1
	a.trans16[256+'Z'] = 1
	a.trans16[256+'a'] = 0x8000
	a.trans16['b'] = 0x8000
	p := newRawPairs(&a)
	prog := &Program{machines: []compiledMachine{{ac: a}}, rawPairs: p}
	stop := prog.compileRawFlags()
	for x, q := range p.root {
		for y, c := range a.alphaMap {
			if stop[x]&(uint64(1)<<(c&63)) == 0 && a.trans16[int(q)*a.stride+int(c)] != p.root[y] {
				t.Fatalf("flag dispatch lost at %02x,%02x", x, y)
			}
		}
	}
	for _, c := range []byte{'a', 'b', '\t', '\n', '(', ')', '"', 'a' + 63} {
		if p.mask['Z']&p.bit[c] == 0 {
			t.Fatalf("lost dispatch at %x", c)
		}
	}
	// 'i' and ')' share low six bits, but only one affects bracket depth.
	if p.mask['Z']&p.bit['i'] != 0 {
		t.Fatal("plain column blocked by unrelated punctuation")
	}
}

// An ASCII root can still lead to a match on a high byte. Exercise both
// possible starts across native block boundaries and the final Go tail.
func TestRawPrefixNonASCIIStarts(t *testing.T) {
	for _, high := range []bool{false, true} {
		b := NewBuilder()
		hits := b.Slot("hits")
		b.RuleCount(hits, 1, b.Lit("q文"))
		if high {
			b.RuleCount(hits, 2, b.Lit("文q"))
		}
		// Include enough distinct roots to exercise the pair filter.
		for _, head := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} {
			b.RuleCount(hits, 4, b.Lit(head+"zz"))
		}
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if !p.rawACMachine(StreamOptions{}) {
			t.Fatal("expected direct raw scan")
		}
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for align := 0; align < 32; align++ {
			prefix := bytes.Repeat([]byte("明"), 120)
			prefix = append(prefix, bytes.Repeat([]byte{0xff}, align)...)
			for _, part := range []string{"q文", "文q"} {
				for n := 0; n <= len(part); n++ {
					for _, pad := range []int{0, 48} {
						raw := append(prefix, part[:n]...)
						raw = append(raw, bytes.Repeat([]byte{0x80}, pad)...)
						if _, err := p.ScanStream(raw, 0, StreamOptions{}, sc); err != nil {
							t.Fatal(err)
						}
						want := bytes.Count(raw, []byte("q文"))
						if high {
							want += 2 * bytes.Count(raw, []byte("文q"))
						}
						if int(sc.Slot(hits)) != want {
							t.Fatalf("high=%v align=%d part=%q n=%d pad=%d hits=%d want=%d", high, align, part, n, pad, sc.Slot(hits), want)
						}
					}
				}
			}
		}
	}
}

// A flag-only scan must still wake longer matches, check exact case and
// honor both lookaround and neighboring lanes' boundaries.
func TestRawFlagsBatch(t *testing.T) {
	t.Run("single", func(t *testing.T) { compareRawFlagsBatch(t, false) })
	t.Run("pairs", func(t *testing.T) { compareRawFlagsBatch(t, true) })
}

func compareRawFlagsBatch(t *testing.T, pairs bool) {
	b := NewBuilder()
	exact, suffix, guarded, runner := b.Flag("exact"), b.Flag("suffix"), b.Flag("guarded"), b.Flag("runner")
	b.RuleFlag(exact, b.Lit("Case"))
	b.RuleFlagIf(suffix, b.LitI("case"), func(data []byte, from, end int) bool {
		return end == len(data) && (from == 0 || data[from-1] == '/')
	})
	b.RuleFlag(guarded, b.GuardNextInSet(BuildByteSetMask(":"), b.LitI("note")))
	b.RuleFlag(runner, b.Re("item[0-9]+end", 0))
	if pairs {
		// Extend the alphabet and prefix depth to reach the compiled
		// pair path. Retain the same live runner and guarded matches.
		for i := 'a'; i <= 'z'; i++ {
			b.RuleFlag(exact, b.Lit(string(i)+"-section-0123456789"))
		}
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if len(p.machines[0].glushkovs) == 0 || p.rawPairs == nil || p.rawPairs.flagStop == nil {
		t.Fatal("expected a runner and the raw flag plan")
	}
	if (p.rawPairs.flags != nil) != pairs {
		t.Fatalf("unexpected pair plan for %d states, stride %d", p.machines[0].ac.numStates, p.machines[0].ac.stride)
	}
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var out [8][FlagWords]uint64
	compare := func(inputs [][]byte) {
		t.Helper()
		stats, ok := s.ScanRawFlags(inputs, out[:len(inputs)])
		if !ok {
			t.Fatal("flag scan declined")
		}
		var want RegionStats
		for i, raw := range inputs {
			var flags [FlagWords]uint64
			if raw != nil {
				want.Batches = 1
				want.Seen++
				want.Scanned++
				want.Bytes += len(raw)
				if _, err := p.ScanStream(raw, 0, StreamOptions{}, sc); err != nil {
					t.Fatal(err)
				}
				flags = sc.rawTrack.flags
			}
			if out[i] != flags {
				t.Fatalf("lane %d size %d flags %x want %x", i, len(raw), out[i], flags)
			}
		}
		if stats != want {
			t.Fatalf("stats %+v want %+v", stats, want)
		}
		if a := &s.lanes[0].actx; a.raw != nil || a.trackBuf != nil {
			t.Fatal("retained input")
		}
	}
	compare([][]byte{[]byte("note:Case"), []byte("/CASE"), []byte("note"), []byte(":Case!"), []byte("item001end"), []byte("item9"), []byte("end"), []byte("xCase")})
	if out[0][0] != 1<<exact|1<<guarded || out[1][0] != 1<<suffix || out[2][0] != 0 || out[4][0] != 1<<runner || out[5][0]|out[6][0] != 0 {
		t.Fatal("missing or crossed match")
	}
	compare([][]byte{nil, {}, nil, []byte("plain"), nil})
	compare([][]byte{[]byte("a-section-0123456789"), []byte("z-section-0123456789item3end"), []byte("note:item4end")})
	compare([][]byte{nil, nil})
	rng := rand.New(rand.NewSource(467))
	for i := 0; i < 240; i++ {
		raw := make([]byte, i*3)
		rng.Read(raw)
		compare([][]byte{append(raw, "note:item9end/CASE"...), []byte("Case"), []byte("ITEM99end"), []byte("item123"), nil})
	}
	// No effects before rejecting a batch. The caller can safely fall back.
	sentinel := out
	if _, ok := s.ScanRawFlags([][]byte{[]byte("plain")}, out[:]); ok || out != sentinel {
		t.Fatal("accepted mismatched lengths")
	}
	if err := s.Begin(0, StreamOptions{}, RegionLimits{}, func(int, []byte, *Scratch) {}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.ScanRawFlags([][]byte{[]byte("plain")}, out[:1]); ok || out != sentinel {
		t.Fatal("interleaved with a live scan")
	}
	if _, err := s.Finish(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSyntax(SyntaxOptions{Languages: SyntaxSQL}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.ScanRawFlags([][]byte{[]byte("plain")}, out[:1]); ok || out != sentinel {
		t.Fatal("bypassed observer")
	}
}
func TestRawFlagsRequireIndependentActions(t *testing.T) {
	for _, kind := range []string{"callback", "decorated", "eof", "slot"} {
		t.Run(kind, func(t *testing.T) {
			b := NewBuilder()
			f := b.Flag("test")
			lit := b.Lit("raw")
			ran := false
			action := func(c *ActionCtx) { ran = true; c.SetFlag(f) }
			switch kind {
			case "callback":
				b.OnMatch(lit, action)
			case "decorated":
				lit = b.Action(action, lit)
			case "eof":
				b.InMachine(MachineMain, func(m *MachineBuilder) { m.OnEOF(action) })
			case "slot":
				b.RuleCount(b.Slot("count"), 1, lit)
			}
			b.RuleFlagIf(f, lit, func([]byte, int, int) bool { ran = true; return true })
			p, err := b.Compile()
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			s, err := p.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			out := [1][FlagWords]uint64{{42}}
			if _, ok := s.ScanRawFlags([][]byte{[]byte("raw")}, out[:]); ok || ran || out[0][0] != 42 {
				t.Fatal("unsafe flag specialization")
			}
		})
	}
}

// The default destination depends on both bytes. Even a pair that has
// no outputs from the root may finish a longer match from another row.
func TestRawFlagPairTransitions(t *testing.T) {
	const n, stride = 137, 64
	a := acDFA{numStates: n, stride: stride, trans16: make([]uint16, n*stride)}
	for i := 0; i < n; i++ {
		for j := 0; j < stride; j++ {
			a.trans16[i*stride+j] = uint16(j)
		}
	}
	// Test outputs on either step, silent divergence, convergence after
	// the first transition, and aliases among the rejection bits.
	for i := 1; i < n; i++ {
		at := i*stride + i%stride
		a.trans16[at] = uint16((i + 1) % n)
		if i%4 == 1 {
			a.trans16[at] |= 0x8000
		}
	}
	q := newRawFlagPairs(&a)
	if q == nil {
		t.Fatal("no pair plan")
	}
	silent, converged := 0, 0
	for from := 0; from < n; from++ {
		for x := 0; x < stride; x++ {
			mid := a.trans16[from*stride+x]
			for y := 0; y < stride; y++ {
				e := q.entry[x<<6|y]
				if q.stop[from]&(1<<((e>>16)&63)) != 0 {
					continue
				}
				end := a.trans16[int(mid&0x7fff)*stride+y]
				if mid >= 0x8000 || end >= 0x8000 || end != uint16(e) {
					t.Fatalf("row %d pair %d,%d actual %04x %04x compiled %04x", from, x, y, mid, end, uint16(e))
				}
				silent++
				if mid != a.trans16[x] {
					converged++
				}
			}
		}
	}
	if silent == 0 || converged == 0 {
		t.Fatalf("no usable shortcuts (%d, %d)", silent, converged)
	}
}
