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
	for _, syntax := range []bool{false, true} {
		opt := StreamOptions{
			CollectMorphology: true, RoleLUT: &lut, EnableWindowEntropy: true,
			EnableSyntaxWindow: syntax, EnableSketch12: true, EnableInlineDecode: true,
			EnableBase64Peek: true, SkipLegacyMaterialize: true,
		}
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
					t.Fatalf("syntax=%t pattern=%d handoff=%d\nnative %+v\nscalar %+v", syntax, k, i, a.Stats, b.Stats)
				}
			}
		}
	}
}
