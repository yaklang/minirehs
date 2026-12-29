package ragel

import "testing"

func TestRowIndependentColumns(t *testing.T) {
	keys := []string{"STORE", "FETCH"}
	types, err := CompileASCIIClassifier([]string{"v[0-9]+"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	spec := RowSpec{Separator: '|', Alternate: ';', Padding: '~', End: '!', Labels: keys, LabelBytes: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", Suffix: types, Marker: "v", MaxSuffix: 4}
	p, err := CompileRow(spec)
	if err != nil {
		t.Fatal(err)
	}
	keys[0] = "edited"
	input := []byte("store|one;two|v1~!rest")
	for i := 0; i < 18; i++ {
		var x RowReader
		var f RowFacts
		if err = x.Reset(p, 50); err != nil {
			t.Fatal(err)
		}
		if n, done, err := x.Next(input[:i], false, nil, &f); err != nil || done || n != i {
			t.Fatal(i, n, done, err)
		}
		n, done, err := x.Next(input[i:], true, nil, &f)
		if err != nil || !done || n+i != 18 || f.Start != 50 || f.End != 66 || f.Next != 68 || f.Status != 0 || f.Label != "STORE" || f.PrimarySuffix != 1 || f.SuffixMask != 0 || !f.AlternateUsed || f.MiddleEnd != 13 {
			t.Fatal(i, n, f, err)
		}
	}
	spec.Padding = spec.End
	if _, err = CompileRow(spec); err == nil {
		t.Fatal("ambiguous framing accepted")
	}
}
