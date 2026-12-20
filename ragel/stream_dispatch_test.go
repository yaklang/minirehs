package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestLinePrefixAfterBreak(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		b := NewBuilder()
		first, rest := b.Slot("all"), b.Slot("later")
		mark := b.Flag("mark")
		if mixed {
			b.OnLinePrefix(false, true, func(c *ActionCtx) { c.AddSlot(first, 1) }, "label:")
		}
		b.OnLinePrefixAfterBreak(true, func(c *ActionCtx) {
			if c.MatchStart() == 0 || c.MatchEnd()-c.MatchStart() != 6 {
				t.Fatalf("match includes the delimiter or starts at SOI: %d..%d", c.MatchStart(), c.MatchEnd())
			}
			c.SetFlag(mark)
			c.AddSlot(rest, 1)
		}, "label:")
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if p.machines[0].solStrictTrie.afterBreakOnly == mixed {
			t.Fatal("incorrect initial line eligibility")
		}
		for _, prog := range []*Program{p, p.PureGoView()} {
			sc, err := prog.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			defer sc.Close()
			for _, tt := range []struct {
				raw      string
				all, hit int32
			}{
				{"label: first", 1, 0},
				{"label:\rlabel:\nLabel:\r\nLABEL:x\n label:", 4, 3},
				{"\nlabel:", 1, 1},
				{"label:" + strings.Repeat("x", 1024) + "\r\nLabel:", 2, 1},
				{"label:", 1, 0},
			} {
				if err := prog.ScanStreamBatch([][]byte{[]byte(tt.raw)}, 0, StreamOptions{}, []*Scratch{sc}); err != nil {
					t.Fatal(err)
				}
				if sc.Slot(rest) != tt.hit || sc.HasFlag(mark) != (tt.hit > 0) || mixed && sc.Slot(first) != tt.all {
					t.Fatalf("mixed %v: got %d/%d for %d bytes", mixed, sc.Slot(rest), sc.Slot(first), len(tt.raw))
				}
			}
			for _, prefix := range []string{"", strings.Repeat("y", 4096)} {
				raw := []byte(prefix + "label:%0D%0alabel: ok")
				if _, err := prog.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true}, sc); err != nil {
					t.Fatal(err)
				}
				if sc.TrackHasFlag(TrackRaw, mark) || !sc.TrackHasFlag(TrackDecoded, mark) {
					t.Fatal("line prefix escaped its track")
				}
			}
		}
	}
}

// Use the general loop directly so both cgo and pure builds have a
// reference independent of the dispatcher.
func TestRawACMachineParity(t *testing.T) {
	b := NewBuilder()
	hits, order := b.Slot("hits"), b.Reg("order")
	flag := b.Flag("literal")
	b.RuleFlag(flag, b.GuardNextInSet(BuildByteSetMask(" :"), b.LitI("note")))
	b.RuleCount(hits, 1, b.Re("event[0-9]+end", 0))
	b.OnMatch(b.LitI("tag"), func(c *ActionCtx) {
		c.SetReg(order, int32(c.MatchEnd()+c.BracketDepth()*17+int(c.QuoteState())*4096))
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.rawACMachine(StreamOptions{}) || len(p.machines[0].glushkovs) == 0 {
		t.Fatal("test requires independent AC triggers")
	}
	for _, o := range []StreamOptions{{CollectMorphology: true}, {EnableInlineDecode: true}, {EnableWindowEntropy: true}, {EnableBase64Peek: true}, {EnableSketch12: true}, {EnableSyntaxWindow: true}} {
		if p.rawACMachine(o) {
			t.Fatal("enabled telemetry bypassed")
		}
	}
	ref := p.PureGoView()
	a, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	bsc, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer bsc.Close()
	rng := rand.New(rand.NewSource(710))
	words := []string{"note:", "note0", "EVENT12end", "event", "event5", "tag", "[", "]", "\"", "'", "\n \t", "\xff", "界", "99end"}
	var buf []byte
	for k := 0; k < 2000; k++ {
		buf = buf[:0]
		for j := rng.Intn(64); j > 0; j-- {
			buf = append(buf, words[rng.Intn(len(words))]...)
		}
		if len(buf) == 0 {
			buf = append(buf, ' ')
		}
		o := StreamOptions{SkipLegacyMaterialize: k%2 == 0}
		ctx := ContextFlag(k % 4)
		if _, err := p.ScanStream(buf, ctx, o, a); err != nil {
			t.Fatal(err)
		}
		var lv scanLoopVars
		ref.prepareScanStream(buf, ctx, &o, bsc, &lv, false, regionAuto)
		ref.finishAndTailScanStream(buf, 0, ctx, &o, bsc, &lv)
		if a.Stats != bsc.Stats || a.Reg(order) != bsc.Reg(order) || a.Slot(hits) != bsc.Slot(hits) || a.HasFlag(flag) != bsc.HasFlag(flag) ||
			a.rawTrack.acState != bsc.rawTrack.acState || a.rawTrack.ctx != bsc.rawTrack.ctx || a.curQuoteByte != bsc.curQuoteByte || a.curBracketDepth != bsc.curBracketDepth {
			t.Fatalf("stream mismatch at iteration %d", k)
		}
	}
}
