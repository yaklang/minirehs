package morpheme

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"github.com/yaklang/minirehs/ragel"
	"slices"
	"testing"
)

func TestTerminalTokenFields(t *testing.T) {
	var tok TerminalToken
	var ref Workspace
	text := []byte(base64.StdEncoding.EncodeToString([]byte("monthly summary")))
	for _, m := range []InputMode{ModeForm, ModeJSON, ModeQuery, ModeHTTPField} {
		valid := 0
		for _, x := range [][]byte{text, []byte(hex.EncodeToString(text)), []byte("inventory"), nil, []byte("a%2Cb"), []byte("badge+01"), bytes.Repeat([]byte("J2Ix"), 86), bytes.Repeat([]byte("XYua"), 87)} {
			raw := bytes.Clone(x)
			ref.ReduceField(x, m, FieldRequest{Transfer: true})
			ok := ref.ReduceTextTransfer(uint32(len(x)))
			tok.BeginRegion(len(raw), uint64(m))
			for i, c := range raw {
				if !tok.ConsumeSymbol(ragel.RegionSymbol{Byte: c, Offset: i}) || tok.Facts().Size != 0 {
					t.Fatal("partial delivery")
				}
			}
			tok.EndRegion()
			clear(raw)
			got := tok.Facts()
			if got.Size != len(x) || len(x) > 0 && got.First != x[0] || ok != (got.Alternative != nil) {
				t.Fatalf("width=%d mode=%d valid=%t", len(x), m, ok)
			}
			if ok {
				valid++
				if w := got.Alternative; w.Status != ref.Status || !slices.Equal(w.EffectiveAtomsForCheck(), ref.EffectiveAtomsForCheck()) || !slices.Equal(w.EffectiveIslands(), ref.EffectiveIslands()) {
					t.Fatal("independent view mismatch")
				}
			}
		}
		if valid == 0 {
			t.Fatal("no transfer positive control")
		}
	}
	tok.BeginRegion(8, uint64(ModeForm))
	tok.ConsumeSymbol(ragel.RegionSymbol{Byte: 'x', Offset: 1})
	tok.EndRegion()
	if tok.Facts() != (TerminalTokenFacts{}) {
		t.Fatal("noncontiguous token")
	}
}
