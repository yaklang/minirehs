package ragel

import (
	"bytes"
	"reflect"
	"testing"
)

func TestSyntaxStorageLifetime(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		opts := alternateTestOptions()
		opts.MaxFieldEdits = 256
		opts.Field = FieldPercent
		opts.FieldGrams = true
		if err := sc.SetSyntax(opts); err != nil {
			t.Fatal(err)
		}
		b := percentRuns(110)
		o := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 4096}
		if _, err := prog.ScanStream(b, 0, o, sc); err != nil {
			t.Fatal(err)
		}
		var original SyntaxFacts
		var views Interpretations
		if !sc.ReadSyntax(&original) {
			t.Fatal("unobserved grammar")
		}
		sc.ReadInterpretations(&views, false)
		var store SyntaxStorage
		var alternatives InterpretationSetStorage
		saved := store.Capture(&original)
		held := alternatives.Capture(&views)
		type bounds struct {
			a, b int
			ok   bool
		}
		want := make([]bounds, sc.Stats.NormLen)
		for i := range want {
			w := &want[i]
			w.a, w.b, w.ok = original.TrackRawRange(TrackDecoded, i, i+1)
		}
		var table [256]uint16
		var masks [4]uint64
		width := original.Histogram(&table, &masks)
		if width != len(b) || len(want) == 0 || !saved.Profile.Present() {
			t.Fatal("incomplete setup")
		}
		if n := testing.AllocsPerRun(10, func() { saved = store.Capture(&original); held = alternatives.Capture(&views) }); n != 0 {
			t.Fatalf("warm snapshots allocate %v", n)
		}
		clear(b)
		for _, other := range [][]byte{bytes.Repeat([]byte("%34%35_ab%32__"), 124), []byte("short")} {
			if _, err := prog.ScanStream(other, 0, o, sc); err != nil {
				t.Fatal(err)
			}
		}
		sc.Close()
		var pm FieldSyntax
		var summary SyntaxSummary
		checkPercentRuns(t, saved.Mapping(&pm, &summary), 110, 256)
		var user InterpretationStorage
		v, ok := held.Read(FieldPercent, &user)
		if !ok || v.Mapping == nil {
			t.Fatal("lost committed view")
		}
		checkPercentRuns(t, v.Mapping, 110, 256)
		var got [256]uint16
		var byteset [4]uint64
		if saved.Histogram(&got, &byteset) != width || got != table || byteset != masks {
			t.Fatal("borrowed histogram")
		}
		for i, w := range want {
			a, b, ok := saved.TrackRawRange(TrackDecoded, i, i+1)
			if (bounds{a, b, ok}) != w {
				t.Fatalf("changed endpoint at %d", i)
			}
		}
		if !reflect.DeepEqual(saved.Field.Summary.Copy(), v.Summary) {
			t.Fatal("mismatched interpretation")
		}
		if reset := store.Capture(nil); reset.Raw.Summary.Present() {
			t.Fatal("stale grammar")
		}
		if reset := alternatives.Capture(nil); reset.Present(FieldPercent) {
			t.Fatal("stale interpretation")
		}
	}
}

func TestColumnSyntaxRequiresCommit(t *testing.T) {
	a := FlowActions{}
	var syntax SyntaxFacts
	syntax.Raw.Summary.item = new(SyntaxSummary)
	views := Interpretations{present: 1}
	a.ReadInterpretations(&views, false)
	if views.Present(FieldIdentity) || a.ReadSyntax(&syntax) || syntax.Raw.Summary.Present() {
		t.Fatal("invented a committed observation")
	}
}
