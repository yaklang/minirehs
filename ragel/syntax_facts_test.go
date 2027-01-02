package ragel

import (
	"reflect"
	"testing"
)

func TestSyntaxFactsIndependent(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		fields := [][]byte{[]byte("alpha%20beta"), []byte("blue%2"), []byte("theatre"), []byte(""), []byte("off")}
		if err = s.SetTokenPlan(func(i int) (SyntaxOptions, TokenReducer) {
			if i == len(fields)-1 {
				return SyntaxOptions{}, nil
			}
			o := alternateTestOptions()
			o.Field = FieldPercent
			o.FieldProfile = true
			o.FieldAlternatives &^= 1 << FieldPercent
			return o, nil
		}); err != nil {
			t.Fatal(err)
		}
		var f SyntaxFacts
		var a Interpretations
		count := 0
		if err = s.Begin(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(i int, b []byte, sc *Scratch) {
			if raw := sc.TrackSyntax(TrackRaw); raw != nil {
				if !reflect.DeepEqual(raw, f.Raw.Summary.Copy()) {
					t.Fatal("changed raw summary", i)
				}
				for _, tr := range []TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
					for j := 0; j <= len(b); j++ {
						x, y, ok := sc.TrackRawRange(tr, j, j+1)
						u, v, hit := f.TrackRawRange(tr, j, j+1)
						if x != u || y != v || ok != hit {
							t.Fatal("mapping", i, j)
						}
					}
				}
				old, ok := sc.FieldAlignment()
				now, ready := f.FieldAlignment()
				if old != now || ready != ok {
					t.Fatal("alignment", i)
				}
			} else if f.Raw.Summary.Present() {
				t.Fatal("stale summary")
			}
			count++
		}); err != nil {
			t.Fatal(err)
		}
		if err = s.ResolveFields(func(o RegionOutput) RegionDemand {
			i := o.Index()
			facts := o.Facts()
			active := facts.ReadSyntax(&f)
			facts.ReadInterpretations(&a, false)
			if !active {
				if f.Raw.Summary.Present() || f.Decoded.Summary.Present() || f.Field.Summary.Present() || f.Shared {
					t.Fatal("old binding")
				}
				return RegionPending
			}
			before := f.Raw.Summary.Copy()
			twin := f.Raw.Summary.Copy()
			twin.Bytes++
			if *before != *f.Raw.Summary.Copy() {
				t.Fatal("summary aliases decoder")
			}
			if f.Shared != (f.field != nil && f.field.Summary == f.Raw.Summary.item) {
				t.Fatal("source identity")
			}
			var v, w InterpretationStorage
			for mode := FieldIdentity; mode <= FieldHTMLReferences; mode++ {
				x, ok := a.Read(mode, &v)
				if !ok {
					continue
				}
				y, _ := a.Read(mode, &w)
				if x.Summary == nil || x.Summary == y.Summary || x.Mapping != nil && x.Mapping.Summary != x.Summary || !reflect.DeepEqual(x, y) {
					t.Fatal("bad observation", i, mode)
				}
				x.Summary.Bytes++
				if x.Profile != nil {
					x.Profile.Bytes++
				}
				z, _ := a.Read(mode, &v)
				if !reflect.DeepEqual(z, y) {
					t.Fatal("alternative aliases producer")
				}
			}
			return RegionPending
		}); err != nil {
			t.Fatal(err)
		}
		for i, v := range fields {
			if ok, err := s.Push(i, v); !ok || err != nil {
				t.Fatal(i, err)
			}
		}
		if _, err := s.Finish(); err != nil || count != len(fields) {
			t.Fatal(err, count)
		}
		s.Close()
	}
}
