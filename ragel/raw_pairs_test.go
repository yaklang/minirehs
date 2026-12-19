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
		ref.prepareScanStream(raw, 0, o, slow, &lv, false, regionAuto)
		ref.finishAndTailScanStream(raw, 0, 0, o, slow, &lv)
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
