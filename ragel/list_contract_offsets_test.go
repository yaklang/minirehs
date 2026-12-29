package ragel

import (
	"strings"
	"testing"
)

func TestListContractInteriorOffsets(t *testing.T) {
	p := contractList(t, contractListSchema())
	g, err := CompileSchema(Schema{Words: []Word{{ID: 1, Text: "leaf", Match: WordSuffix}}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := g.WithView(PercentView)
	if err != nil {
		t.Fatal(err)
	}
	parts := ListComponents{Key: FieldProgram{Plan: g, Role: 1}, Value: FieldProgram{Plan: v, Role: 2}}
	const origin = 113
	for _, tc := range []struct {
		pad      string
		overflow bool
	}{
		{"\t  ", false}, {strings.Repeat(" ", 1025), false},
		{strings.Repeat(" \t", 16), false}, {strings.Repeat(" \t", 16) + " ", true},
	} {
		key := "tag" + tc.pad + "leaf"
		value := "new" + tc.pad + "le%61f"
		first := key + "@" + value
		raw := []byte(first + "|x@leaf")
		var dst ListProjection
		check := func(split int) {
			r := p.Reader(nil)
			if err := r.Project(parts, origin, &dst, nil); err != nil {
				t.Fatal(err)
			}
			i := 0
			var e ListEvent
			for j, b := range [][]byte{raw[:split], raw[split:]} {
				for {
					n, ok := r.Next(b, j == 1, true, &e)
					if !ok {
						if n != len(b) {
							t.Fatal("unconsumed input", split)
						}
						break
					}
					b = b[n:]
					k, x := dst.Fields()
					if i == 0 {
						if e.End != len(first) || k.RawStart != origin || k.RawEnd != origin+len(key) || !k.Raw.Has(1) ||
							x.RawStart != k.RawEnd+1 || x.RawEnd != origin+len(first) || x.Raw.Bytes != len(value) ||
							x.Derived.Bytes != len(value)-2 || x.Raw.Has(1) || !x.Derived.Has(1) ||
							(k.Status&Overflow != 0) != tc.overflow || (x.Status&Overflow != 0) != tc.overflow {
							t.Fatalf("padding %d cut %d key [%d,%d) value [%d,%d) statuses %d/%d", len(tc.pad), split, k.RawStart, k.RawEnd, x.RawStart, x.RawEnd, k.Status, x.Status)
						}
					} else if i != 1 || k.RawStart != origin+len(first)+1 || k.RawEnd != k.RawStart+1 || x.RawStart != k.RawEnd+1 || x.RawEnd != origin+len(raw) ||
						k.Raw.Has(1) || !x.Raw.Has(1) || !x.Derived.Has(1) || (k.Status|x.Status)&Overflow != 0 {
						t.Fatalf("following entry inherited state at split %d", split)
					}
					i++
				}
			}
			if a := dst.Stats(); i != 2 || a.Fields != 4 || a.RawBytes != len(raw)-3 || a.DerivedBytes != len(value)+2 {
				t.Fatalf("cut %d: %d entries, %+v", split, i, a)
			}
		}
		for _, cut := range []int{0, 4, len(key), len(key) + 1, len(first) - 3, len(first), len(raw)} {
			check(cut)
		}
		if n := testing.AllocsPerRun(20, func() { check(len(first) - 3) }); n != 0 {
			t.Fatal("projection allocations", n)
		}
	}
}
