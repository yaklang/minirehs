package morpheme

import (
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestCommittedFormMatchesIndependentReduction(t *testing.T) {
	p := ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, AllowMalformed: true})
	ref, got := NewWorkspace(), NewWorkspace()
	words, err := CompileIdentifierPlan([]string{"Green|Tea"})
	if err != nil {
		t.Fatal(err)
	}
	var storage ragel.LexemeBuffer
	r := rand.New(rand.NewSource(8509))
	parts := []string{"%2b", "+", "%41", "LIME", "%28", "%29", "%20", "%21", "%3d", "%25", "%30", "%2F", "%5c", "%26", "%27", "%5B", "%5D", "%22", "&", "%2A", "Green", "%7E", "5.6", "tea", " ", "=", "_T"}
	for n := 0; n < 3500; n++ {
		var raw []byte
		for k := r.Intn(62) + 1; k > 0; k-- {
			raw = append(raw, parts[r.Intn(len(parts))]...)
		}
		dst := make([]byte, len(raw))
		bound := p.ProjectField(dst[:0], raw, nil)
		form := bound.FormSpelling(raw)
		if !form.Valid() {
			t.Fatal("printable form missing")
		}
		req := FieldRequest{PreForkDerived: n%3 == 0, Layout: n%9 == 2, Hypothesis: n%11 == 1}
		mode := []InputMode{ModeQuery, ModeForm, ModeQuery, ModeJSON, ModePayload}[n%5]
		if n%2 == 0 {
			v := projectLabels(words, raw, 0, &storage, nil)
			req.Words = &v
		}
		ref.ReduceField(raw, mode, req)
		req.Form = form
		got.ReduceField(raw, mode, req)
		if !sameFieldProjection(ref, got) {
			t.Fatalf("field %d mode %v", n, mode)
		}
		a := ref.DeclaredFieldOverflowsProjected(raw, mode, false, req.Words)
		b := got.DeclaredFieldOverflowsWithForm(raw, mode, false, req.Words, form)
		if a != b || !sameFieldProjection(ref, got) {
			t.Fatalf("limit field %d mode %v", n, mode)
		}
	}
}

func TestCommittedFormLocalStorage(t *testing.T) {
	p := ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true})
	raw := []byte("%20Blue.Test%2BGreen%20T")
	bound := p.ProjectField(make([]byte, 0, len(raw)), raw, nil)
	form := bound.FormSpelling(raw)
	if !form.Valid() {
		t.Fatal("missing form")
	}
	words, err := CompileIdentifierPlan([]string{"Blue|Test"})
	if err != nil {
		t.Fatal(err)
	}
	var storage ragel.LexemeBuffer
	ws := NewWorkspace()
	if n := testing.AllocsPerRun(200, func() {
		projection := projectLabels(words, raw, 0, &storage, nil)
		ws.ReduceField(raw, ModeQuery, FieldRequest{Form: form, Words: &projection})
	}); n != 0 {
		t.Fatalf("committed reduction allocs: %g", n)
	}
}
