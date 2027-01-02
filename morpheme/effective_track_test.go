package morpheme

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// The application result and its raw spans remain exact. Raw atom
// histories, cross-view deltas and raw-only fragment statistics are
// deliberately not requested by this consumer.
func sameApplication(a, b *Workspace) bool {
	const status = ^(StatusPartial | StatusAmbiguous)
	return a.Status&status == b.Status&status && a.Ledger.BytesScanned == b.Ledger.BytesScanned &&
		a.Ledger.DerivedBytesDecoded == b.Ledger.DerivedBytesDecoded &&
		a.DerivedChanged() == b.DerivedChanged() && a.DeclaredTransportOnly() == b.DeclaredTransportOnly() &&
		a.EffectiveTotalAtoms() == b.EffectiveTotalAtoms() && slices.Equal(a.EffectiveAtomsForCheck(), b.EffectiveAtomsForCheck()) &&
		slices.Equal(a.EffectiveComposites(), b.EffectiveComposites()) && slices.Equal(a.EffectiveRelations(), b.EffectiveRelations()) &&
		slices.Equal(a.EffectiveIslands(), b.EffectiveIslands()) && a.EffectiveLanguages() == b.EffectiveLanguages() &&
		slices.Equal(a.EffectiveProjections(), b.EffectiveProjections()) &&
		slices.Equal(a.EffectiveSequences(), b.EffectiveSequences())
}

func TestEffectiveFieldTrack(t *testing.T) {
	w, ref := NewWorkspace(), NewWorkspace()
	p := ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, AllowMalformed: true})
	r := rand.New(rand.NewSource(9143))
	pieces := []string{"A", "b", "label", " ", ":", "1.0", "[", "]", "x+y", "_", "%41", "%2b", "%20", "%00", "%27", "%25", "%", "%z", "%ff", "%E7%BE%8E", "(", ")", "'", "&", "?", "\\r", "\\t", "\\u0041", "\\\\", "\\uD83D\\uDE00", "\\'", "\\", "\\uFFFD", "==", "++", "<", ">", "\\n", "/", "*", "{}", "-", "="}
	shorter := 0
	for n := 0; n < 12000; n++ {
		var raw []byte
		for k := r.Intn(80) + 1; k > 0; k-- {
			raw = append(raw, pieces[r.Intn(len(pieces))]...)
		}
		if n < 48 {
			raw = []byte(strings.Repeat("(", n) + "line%20" + "a+b" + strings.Repeat(")", n))
		}
		mode := []InputMode{ModeQuery, ModeForm, ModeJSON}[n%3]
		req := FieldRequest{StopAfterRetained: n%7 == 0}
		if n%2 == 0 {
			f := p.ProjectField(make([]byte, 0, len(raw)), raw, nil)
			req.Form = f.FormSpelling(raw)
		}
		ref.ReduceField(raw, mode, req)
		st := ragel.StreamStats{BytesTotal: len(raw), ValidUTF8: true, HasDecoded: true}
		req.EffectiveTrack = &st
		w.ReduceField(raw, mode, req)
		if !sameApplication(ref, w) {
			t.Fatalf("case %d mode=%v input=%q status=%x/%x atoms=%d/%d", n, mode, raw, ref.Status, w.Status, ref.EffectiveTotalAtoms(), w.EffectiveTotalAtoms())
		}
		if w.Ledger.AtomsEmitted < ref.Ledger.AtomsEmitted {
			shorter++
		}
	}
	if shorter == 0 {
		t.Fatal("never retired the wire grammar")
	}
}

func TestEffectiveFieldNeedsCompleteStatistics(t *testing.T) {
	w, ref := NewWorkspace(), NewWorkspace()
	raw := []byte("letters%20and+more.txt")
	full := ragel.StreamStats{BytesTotal: len(raw), ValidUTF8: true, HasDecoded: true}
	for _, req := range []FieldRequest{
		{Transfer: true}, {Hypothesis: true}, {Operand: true}, {Compact: true}, {Columns: true}, {Layout: true}, {Pair: true},
		{EffectiveTrack: &ragel.StreamStats{BytesTotal: len(raw) - 1, ValidUTF8: true, HasDecoded: true}},
		{EffectiveTrack: &ragel.StreamStats{BytesTotal: len(raw), ValidUTF8: true, HasDecoded: true, HighBytes: 1}},
		{EffectiveTrack: &ragel.StreamStats{BytesTotal: len(raw), HasDecoded: true}},
		{EffectiveTrack: &ragel.StreamStats{BytesTotal: len(raw), ValidUTF8: true}},
	} {
		if req.EffectiveTrack == nil {
			req.EffectiveTrack = &full
		}
		w.ReduceField(raw, ModeForm, req)
		req.EffectiveTrack = nil
		ref.ReduceField(raw, ModeForm, req)
		if !sameFieldProjection(w, ref) {
			t.Fatalf("unrequested field change: %+v", req)
		}
	}
	w.ReduceField(raw, ModeForm, FieldRequest{EffectiveTrack: &full})
	if w.lanes[0].active || !w.DerivedChanged() {
		t.Fatal("wire lexer stayed active")
	}
	w.ReduceField(raw, ModeForm, FieldRequest{})
	ref.ReduceField(raw, ModeForm, FieldRequest{})
	if !sameFieldProjection(w, ref) {
		t.Fatal("effective-only request survived reset")
	}
	if n := testing.AllocsPerRun(100, func() {
		var st = full
		w.ReduceField(raw, ModeForm, FieldRequest{EffectiveTrack: &st})
	}); n != 0 {
		t.Fatalf("borrowed field allocated %g", n)
	}
}
