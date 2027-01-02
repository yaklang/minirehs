package morpheme

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func sameQuotedReduction(a, b *Workspace) bool {
	if !sameFieldProjection(a, b) ||
		!slices.Equal(a.EffectiveStatementCalls(), b.EffectiveStatementCalls()) ||
		!slices.Equal(a.EffectiveLiteralBindings(), b.EffectiveLiteralBindings()) {
		return false
	}
	for i := range a.lanes {
		x, y := &a.lanes[i], &b.lanes[i]
		if x.active != y.active {
			return false
		}
		if !x.active {
			continue
		}
		if x.strings.count != y.strings.count {
			return false
		}
		n := min(int(x.strings.count), len(x.strings.words))
		if !slices.Equal(x.strings.words[:n], y.strings.words[:n]) {
			return false
		}
	}
	return true
}

func TestProjectedQuoteActivation(t *testing.T) {
	p, err := CompileIdentifierPlan([]string{"(?i:blue|green)"})
	if err != nil {
		t.Fatal(err)
	}
	spec := ragel.ActivationSpec{Word: 1, Space: 2, Number: 3, WordClasses: []uint8{4}, DepthLimit: 16}
	for i := range spec.ByteClass {
		c := byte(i)
		switch {
		case c == ' ' || c == '\t':
			spec.ByteClass[i] = spec.Space
		case c-'0' <= 9:
			spec.ByteClass[i] = spec.Number
		case p.Lexemes().Accepts(c):
			spec.ByteClass[i] = spec.Word
		}
	}
	spec.Next[0][4], spec.Emit[1] = 1, 1
	activation, err := p.CompileActivation(spec)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"color":"Blue  Green","item":"Book24","size":"12"}`)
	var buf ragel.LexemeBuffer
	var work ragel.LexemeWork
	f := p.BeginField(data, 0, ragel.RunIndex{}, &buf, &work)
	if mask, ok := f.Activate(activation, nil, nil); !ok || mask != 1 {
		t.Fatal(mask, ok)
	}
	ref, got := NewWorkspace(), NewWorkspace()
	ref.ReduceField(data, ModeJSON, FieldRequest{SingleView: true})
	got.ReduceField(data, ModeJSON, FieldRequest{SingleView: true, Words: &f})
	if !sameQuotedReduction(ref, got) || work.Words != 6 || work.UsedWords != 6 || work.UsedSpaces != 1 || work.UsedDecimals != 1 {
		t.Fatalf("projection work %+v", work)
	}
	// Equal bytes at a different address do not own these projection spans.
	fresh := append([]byte(nil), data...)
	got.ReduceField(fresh, ModeJSON, FieldRequest{SingleView: true, Words: &f})
	if !sameQuotedReduction(ref, got) || work.Rejected != 1 || work.UsedWords != 6 {
		t.Fatal(work)
	}
	_ = p.BeginField(data, 0, ragel.RunIndex{}, &buf, nil)
	got.ReduceField(data, ModeJSON, FieldRequest{SingleView: true, Words: &f})
	if !sameQuotedReduction(ref, got) || work.UsedWords != 6 {
		t.Fatal("stale spans")
	}
}

func TestProjectedQuoteCuts(t *testing.T) {
	p, err := CompileIdentifierPlan(nil)
	if err != nil {
		t.Fatal(err)
	}
	ref, got := NewWorkspace(), NewWorkspace()
	var buf ragel.LexemeBuffer
	texts := []string{
		`label="Blue-Tea  12" note`, `label="Caf\u00E9 and Books"`,
		`label="a\"bc\\def"`, `label="A12.70"`, `label="41424344"`,
		`shelf("Blue_24")`, `item="Blue+Tea%20WinterCup%22`,
		`label%3D%22Green+Tea%22`, `item="蓝色📙Book_12"`,
		`item="Blue Green`, `item='closed' other="pending`,
	}
	for _, n := range []int{31, 32, 33, 47, 48, 49, 50, 96} {
		body := strings.Repeat("v", n)
		texts = append(texts, `title="`+body+`"`, `"`+body+`"`, `label="`+body)
	}
	for _, s := range texts {
		raw := []byte(s)
		f := projectLabels(p, raw, 0, &buf, nil)
		for _, mode := range []InputMode{ModeHTTPField, ModeForm, ModeJSON} {
			for cut := 0; cut <= len(raw); cut++ {
				cfg := DefaultConfig()
				cfg.Mode, cfg.DeclaredOnly, cfg.StopOnOverflow = mode, true, true
				cfg.EnableDerivedView = mode != ModeHTTPField
				if cut%3 == 2 {
					cfg.Budget.MaxInputBytes = uint32(cut + 1)
				}
				if cut%5 == 4 {
					cfg.Budget.MaxDecodeBytes = uint32(cut)
				}
				ref.Reset(cfg)
				got.Reset(cfg)
				for _, part := range [][]byte{raw[:cut], raw[cut:]} {
					ref.FeedChunk(part)
					got.FeedProjected(part, &f)
				}
				ref.InsertTransportBoundary()
				got.InsertTransportBoundary()
				ref.Finish()
				got.Finish()
				if !sameQuotedReduction(ref, got) {
					t.Fatalf("mode=%v cut=%d input=%q", mode, cut, s)
				}
			}
		}
	}
}

func TestProjectedQuoteEffectiveLane(t *testing.T) {
	p, err := CompileIdentifierPlan(nil)
	if err != nil {
		t.Fatal(err)
	}
	ref, got := NewWorkspace(), NewWorkspace()
	var buf ragel.LexemeBuffer
	for _, s := range []string{`label%3D%22Blue+Green%22`, `label="Green+Tea%20Book%22`, `a=+"Green` + strings.Repeat("Book", 30) + `"`, `a=+"Blue%20Tea`} {
		raw := []byte(s)
		var work ragel.LexemeWork
		f := projectLabels(p, raw, 0, &buf, &work)
		st := ragel.StreamStats{BytesTotal: len(raw), ValidUTF8: true, HasDecoded: true}
		req := FieldRequest{EffectiveTrack: &st}
		ref.ReduceField(raw, ModeForm, req)
		req.Words = &f
		got.ReduceField(raw, ModeForm, req)
		if !sameQuotedReduction(ref, got) || got.lanes[0].active || work.UsedWords < 2 {
			t.Fatalf("effective lane %q", s)
		}
	}
}
