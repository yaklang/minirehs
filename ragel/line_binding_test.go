package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func exampleBindings(t testing.TB, max int) *LineBindingPlan {
	k, e := CompileAtomPlan(AtomSpec{Terms: []AtomTerm{{"code", 1, false}}})
	if e != nil {
		t.Fatal(e)
	}
	v, e := CompileAtomPlan(AtomSpec{DecimalBytes: 20, Terms: []AtomTerm{{"Alpha", 1, false}, {"beta", 2, false}}})
	if e != nil {
		t.Fatal(e)
	}
	p, e := CompileLineBinding(LineBindingSpec{
		Marker: "label:", Open: "key=[", Close: ']', Required: ";", Forbidden: "skip=", Trim: " \t\r",
		MaxNames: 3, MaxKeyBytes: max, Keys: k, Values: v, Marks: []LiteralBit{{Bit: 1, Text: "Label: group;"}},
	})
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func TestLineBindingAcrossSplits(t *testing.T) {
	p := exampleBindings(t, 120)
	s := "Before Label: group; key=[Code]\r\n \r\n  AlPhA \t\r\nLabel:key=[code];\n\nalpha\n" +
		"Label: ; key=[Code]\nMore\n\nskip\nLabel: ; key=[Code] Skip=yes\n\nskip\n" +
		"Label: ; key=[Code]\nLabel: ; key=[Code]\n\n beta "
	var r LineBindingReader
	for i := 0; i <= len(s); i++ {
		var seen []LineBinding
		capture := func(e LineBinding) { seen = append(seen, e) }
		if err := r.Reset(p, 17); err != nil {
			t.Fatal(err)
		}
		a, b := []byte(s[:i]), []byte(s[i:])
		if err := r.Feed(a, false, capture); err != nil || r.Facts().Status&Partial == 0 {
			t.Fatalf("partial %d", i)
		}
		clear(a)
		if err := r.Feed(b, true, capture); err != nil {
			t.Fatal(err)
		}
		clear(b)
		f := r.Facts()
		if f.Next != len(s)+17 || f.Names != 2 || f.Rows != 3 || f.Marks != 2 || len(seen) != 3 || f.Status != 0 {
			t.Fatalf("cut=%d facts=%+v events=%d", i, f, len(seen))
		}
		x := seen[2]
		if seen[0].Repeated || seen[1].Repeated || !x.Repeated || x.First != seen[0].Value || x.Key.Class != 1 || x.First.Class != 1 || x.Value.Class != 2 ||
			x.KeySpan.RawStart != 17+strings.LastIndex(s, "Code") || x.ValueSpan.Start != strings.Index(s, "beta") || x.ValueSpan.End != len(s)-1 || x.FirstSpan != seen[0].ValueSpan {
			t.Fatalf("cut=%d result=%+v", i, x)
		}
		if r.Feed(nil, true, nil) == nil {
			t.Error("repeated EOF")
		}
	}
}

func TestLineBindingBudgetsAndReuse(t *testing.T) {
	p := exampleBindings(t, 65)
	long := strings.Repeat("a", 64)
	row := func(k, v string) string { return "label:; key=[" + k + "]\n\n" + v + "\n" }
	var r LineBindingReader
	parse := func(s string) (LineBindingFacts, []LineBinding) {
		if err := r.Reset(p, 0); err != nil {
			t.Fatal(err)
		}
		var ev []LineBinding
		if err := r.Feed([]byte(s), true, func(e LineBinding) { ev = append(ev, e) }); err != nil {
			t.Fatal(err)
		}
		return r.Facts(), ev
	}
	f, out := parse(row(long, "3") + row(long, "4") + row(long+"x", "5") + row("code", "") + row("more", "ok") + row("code", "alpha"))
	if f.Names != 3 || f.Status&Truncated == 0 || len(out) != 5 || !out[1].Repeated || !out[4].Repeated || out[4].First.Width != 0 || out[1].Value.Number != 4 {
		t.Fatalf("bound: %+v %d", f, len(out))
	}
	f, out = parse(row(long+"xy", "6") + row("code", "1") + row("code", "2"))
	if f.Status&Overflow == 0 || len(out) != 2 || !out[1].Repeated {
		t.Fatalf("overflow: %+v %d", f, len(out))
	}
	f, out = parse(row("code", "a b"))
	if f.Names != 1 || f.Status != 0 || out[0].Repeated || out[0].Value.ID != 0 || out[0].Value.Width != 3 {
		t.Fatalf("reuse: %+v", f)
	}
	for _, s := range []string{"label:; key=[]\n\nv", "label:; key=[x", "label:; key=[x]\nBAD\nv"} {
		_, out = parse(s)
		if len(out) != 0 {
			t.Fatal("accepted unclosed record")
		}
	}
}

func TestMultipartSharedLineBindings(t *testing.T) {
	l := exampleBindings(t, 256)
	p, err := CompileMultipartPlan(MultipartSpec{Bindings: l})
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := CompileMultipartPlan(MultipartSpec{})
	data := []byte("--sep\r\nNote: value\r\n\r\nLabel: group; key=[code]\n\nAlpha\n--sep--\r\nLabel: group; key=[code]\n\nbeta")
	var ref MultipartReader
	if err := ref.Reset(plain, 3, []byte("sep"), []byte("other")); err != nil {
		t.Fatal(err)
	}
	if err := ref.Feed(data, true, MultipartSink{}); err != nil {
		t.Fatal(err)
	}
	var r MultipartReader
	for cut := 0; cut <= len(data); cut++ {
		if err := r.Reset(p, 3, []byte("sep"), []byte("other")); err != nil {
			t.Fatal(err)
		}
		var seen []LineBinding
		sink := MultipartSink{Binding: func(b LineBinding) { seen = append(seen, b) }}
		if err := r.Feed(data[:cut], false, sink); err != nil {
			t.Fatal(err)
		}
		if err := r.Feed(data[cut:], true, sink); err != nil {
			t.Fatal(err)
		}
		got, ok := r.Bindings()
		if !ok || got.Rows != 2 || got.Next != 3+len(data) || len(seen) != 2 || !seen[1].Repeated || !reflect.DeepEqual(ref.Facts(), r.Facts()) {
			t.Fatalf("cut=%d %+v", cut, got)
		}
	}
	if err := r.Reset(plain, 0, []byte("sep"), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Bindings(); ok {
		t.Fatal("stale subscription")
	}
}
