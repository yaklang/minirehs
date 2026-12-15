//go:build cgo

package ragel

import (
	"bytes"
	"math"
	"testing"
)

// A callback on "AS" yields before the final byte. Exercise both sides
// of vector and commit boundaries, including UTF-8 split over a boundary.
func TestMorphologyAcrossHandoffs(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	if !p.HasC99Kernel() {
		t.Fatal("missing native stream kernel")
	}
	ref := p.PureGoView()
	a, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var lut [256]uint8
	for i := range lut {
		lut[i] = uint8(i % 6)
	}
	cases := [][]byte{
		[]byte(" \v\f\t\r\n"),
		[]byte("ABBABaa.A/./a[]{}\"''(\x00)"),
		[]byte("文π\xfe\xf0\x9f\x98\x80Aa%25%32%30"),
		[]byte("\x00\xff\x00aAaAa\x00\x00\x00\x80../////"),
	}
	full := StreamOptions{
		CollectMorphology: true, RoleLUT: &lut, EnableWindowEntropy: true,
		EnableSketch12: true, EnableInlineDecode: true,
		EnableBase64Peek: true, SkipLegacyMaterialize: true,
	}
	syntax, clean, triage := full, full, full
	syntax.EnableSyntaxWindow = true
	clean.EnableInlineDecode, clean.EnableBase64Peek = false, false
	triage.RoleLUT, triage.EnableSketch12 = nil, false
	for mode, opt := range []StreamOptions{full, syntax, clean, triage} {
		for k, patt := range cases {
			line := bytes.Repeat(patt, 256/len(patt)+1)
			for i := 0; i <= 200; i++ {
				data := append([]byte(nil), line[:i]...)
				data = append(data, "ASselect"...)
				data = append(data, line[i%7:201-i/2]...)
				data = append(data, "AS\n\t"...)
				data = append(data, line[:i]...)
				got, err := p.ScanStream(data, 0, opt, a)
				if err != nil {
					t.Fatal(err)
				}
				want, err := ref.ScanStream(data, 0, opt, b)
				if err != nil {
					t.Fatal(err)
				}
				if got != want || a.Stats != b.Stats || a.Slot(0) != b.Slot(0) ||
					a.HasFlag(0) != b.HasFlag(0) || !bytes.Equal(a.NormBytes(), b.NormBytes()) ||
					!bytes.Equal(a.B64Bytes(), b.B64Bytes()) ||
					math.Float64bits(a.Stats.MinWinEntropy) != math.Float64bits(b.Stats.MinWinEntropy) ||
					math.Float64bits(a.Stats.MaxWinEntropy) != math.Float64bits(b.Stats.MaxWinEntropy) {
					t.Fatalf("mode=%d pattern=%d handoff=%d\nnative %+v\nscalar %+v", mode, k, i, a.Stats, b.Stats)
				}
			}
		}
	}
}

// Coprime periods force two products. A leading x or y retires only
// one of them. A byte that produces an event must still execute once,
// even when it falls just after a full block of ordinary transitions.
func TestProductPrefixHandoffs(t *testing.T) {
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
	b.OnMatch(b.Lit("AS"), func(c *ActionCtx) { c.AddSlot(events, 1) })
	chain := b.Chain("sequence", 0, b.Lit("begin"), b.Lit("end"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.HasC99Kernel() || p.NumProductDFAs() != 2 {
		t.Fatal("need two native products")
	}
	ref := p.PureGoView()
	a, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	c, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	full := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableWindowEntropy: true, EnableSketch12: true, EnableInlineDecode: true, EnableBase64Peek: true}
	syntax, clean, triage := full, full, full
	syntax.EnableSyntaxWindow = true
	clean.EnableInlineDecode, clean.EnableBase64Peek = false, false
	triage.RoleLUT, triage.EnableSketch12 = nil, false
	text := bytes.Repeat([]byte("a"), 768)
	for mode, opt := range []StreamOptions{full, syntax, clean, triage} {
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
				ga, err := p.ScanStream(data, ctx, opt, a)
				if err != nil {
					t.Fatal(err)
				}
				gc, err := ref.ScanStream(data, ctx, opt, c)
				if err != nil {
					t.Fatal(err)
				}
				if ga != gc || a.Stats != c.Stats || !bytes.Equal(a.NormBytes(), c.NormBytes()) || !bytes.Equal(a.B64Bytes(), c.B64Bytes()) {
					t.Fatalf("mode=%d n=%d pattern=%d native %+v scalar %+v", mode, i, k, a.Stats, c.Stats)
				}
				for tr := TrackRaw; tr <= TrackBase64; tr++ {
					if a.TrackSlot(tr, count) != c.TrackSlot(tr, count) || a.TrackSlot(tr, events) != c.TrackSlot(tr, events) ||
						a.TrackReg(tr, last) != c.TrackReg(tr, last) || a.TrackHasFlag(tr, line) != c.TrackHasFlag(tr, line) ||
						a.TrackHasFlag(tr, run) != c.TrackHasFlag(tr, run) || a.TrackChainHits(tr, chain) != c.TrackChainHits(tr, chain) ||
						a.TrackUnfencedHits(tr, chain) != c.TrackUnfencedHits(tr, chain) {
						t.Fatalf("mode=%d n=%d pattern=%d track=%d", mode, i, k, tr)
					}
				}
			}
		}
	}
}
