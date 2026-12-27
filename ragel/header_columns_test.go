package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func TestHeaderColumnsAtEverySplit(t *testing.T) {
	p := sampleHTTP(t)
	ref := testReferences(t)
	pre, err := CompileASCIIClassifier([]string{"http://", "https://"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	form, err := CompileASCIIClassifier([]string{"alpha", "[a-z]+", "a[ ]+b"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	a := HeaderSelection{Role: 5, Reference: ref, Prefix: pre, Form: form}
	plan, err := p.CompileHeaderColumns(a, HeaderSelection{Role: 4, Form: form})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]HeaderSelection{{a, a}, {{Role: 6, Reference: ref}}, {{Role: 1}}, {{Role: 5, Prefix: &ASCIIClassifier{}}}, {{Role: 1, Reference: &ReferencePlan{}}}} {
		if _, err := p.CompileHeaderColumns(bad...); err == nil {
			t.Fatal("bad selection accepted")
		}
	}
	const head = "GET / HTTP/1.1\r\n"
	for _, value := range []string{"", "   \t", " alpha  \t", "a    b ", " http://docs.example/item \t", "https://docs.example/v1.?q=blue&marker\t", " https://d.example/a b?q=1", "test\x00test", "https://" + strings.Repeat("x", 409) + ".example/a", "alpha\tX"} {
		line := []byte("OtHer:\t" + value + "\r\n")
		original := append([]byte(nil), line...)
		wire := append([]byte(head), line...)
		var h HTTPHead
		var start StartLine
		_, b := h.SplitStart(p, wire, &start)
		var l HeaderLine
		var ctrl HTTPControl
		var c HeaderColumns
		c.Reset(plan)
		if err := h.UseColumns(&c); err != nil {
			t.Fatal(err)
		}
		data, rest, _ := h.OpenHeader(b, nil, false, &l, &ctrl, nil)
		if len(rest) != 0 {
			t.Fatal("suffix")
		}
		expected := l.Value(data)
		proof := ref.Read(expected)
		check := func(c *HeaderColumns) {
			x, ok := c.Result()
			var facts ReferenceFacts
			prefix, _ := pre.LongestPrefix(expected)
			if !ok || x.Role != 5 || x.Start != len(head)+l.ValueStart || x.End != len(head)+l.ValueEnd || x.Reference.Read(&facts) == nil ||
				facts != proof || x.Forms != form.Classify(expected) || x.Prefix != prefix {
				t.Fatalf("missing or different structural result for length %d, role %d, range %d..%d", len(value), x.Role, x.Start, x.End)
			}
			if n := len(expected); n > 0 && x.Last != expected[n-1] {
				t.Fatal("trailing padding")
			}
			if at := bytes.IndexByte(expected, '?'); at > 0 && x.BeforeQuery != expected[at-1] {
				t.Fatal("query edge")
			}
			if (x.Status&Invalid != 0) != bytes.Contains(expected, []byte{0}) || x.Status&Partial != 0 {
				t.Fatal("status", x.Status)
			}
		}
		check(&c)
		for cut := 0; cut < len(line); cut++ {
			var r HTTPHeaderReader
			if r.Reset(p, len(head), 999) != nil || r.UseColumns(&c) != nil {
				t.Fatal("bind")
			}
			var e HeaderEvent
			first := append([]byte(nil), line[:cut]...)
			used, ok, err := r.Next(first, false, &e, &ctrl)
			clear(first)
			if used != cut || ok || err != nil {
				t.Fatal("first part", cut)
			}
			if _, ok := c.Result(); ok {
				t.Fatal("premature output")
			}
			used, ok, err = r.Next(line[cut:], false, &e, &ctrl)
			if used != len(line)-cut || !ok || err != nil {
				t.Fatal("second part", cut)
			}
			check(&c)
			if _, ok, err := r.Next([]byte("Another: alpha\n"), false, &e, &ctrl); !ok || err != nil {
				t.Fatal(err)
			}
			if _, ok := c.Result(); ok {
				t.Fatal("crossed header boundary")
			}
			if _, ok, err := r.Next([]byte("Notes: alpha  "), true, &e, &ctrl); !ok || err != nil {
				t.Fatal(err)
			}
			last, ok := c.Result()
			if !ok || last.Status&Partial == 0 || last.Forms != 3 || last.Reference.Present() {
				t.Fatalf("bad final observation %+v", last)
			}
		}
		if !bytes.Equal(original, line) {
			t.Fatal("input changed")
		}
	}
}

func TestHeaderColumnsPlanIsolation(t *testing.T) {
	p := sampleHTTP(t)
	plan, err := p.CompileHeaderColumns(HeaderSelection{Role: 5, Reference: testReferences(t)})
	if err != nil {
		t.Fatal(err)
	}
	var c HeaderColumns
	c.Reset(plan)
	var r HTTPHeaderReader
	if r.Reset(sampleHTTP(t), 0, 128) != nil || r.UseColumns(&c) == nil {
		t.Fatal("cross plan bind")
	}
	if r.Reset(p, 0, 128) != nil || r.UseColumns(&c) != nil {
		t.Fatal("selection")
	}
	var event HeaderEvent
	var ctl HTTPControl
	wire := []byte("other: http://local.example/blue \t\r\n")
	n := testing.AllocsPerRun(200, func() {
		r.Reset(p, 0, 128)
		r.UseColumns(&c)
		r.Next(wire, false, &event, &ctl)
		var out ReferenceFacts
		x, ok := c.Result()
		if !ok || x.Reference.Read(&out) == nil || out.Scheme != 1 {
			panic("missing")
		}
	})
	if n != 0 {
		t.Fatal("allocations", n)
	}
}
