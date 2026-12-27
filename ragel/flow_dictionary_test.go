package ragel

import "testing"

type dictionaryProbe struct {
	values [8]uint16
	active [8]bool
	count  int
}

func (p *dictionaryProbe) CommitField(o FlowOutput) {
	if o.Identity().Part != FlowHeaderValue {
		return
	}
	p.values[p.count], p.active[p.count] = o.Exact(RawView)
	p.count++
}

func TestFlowDictionaryByHeader(t *testing.T) {
	ref := messageFlow(t)
	d := ref.request
	ids := []uint16{96, 12, 13}
	words, err := CompileExactIDs([]string{"one two", "third", "third"}, ids)
	if err != nil {
		t.Fatal(err)
	}
	ids[0] = 1
	keys := map[string]*ExactWords{"CONTENT-TYPE": words}
	d.Values, err = d.Plan.headers.CompileValues(keys)
	if err != nil {
		t.Fatal(err)
	}
	delete(keys, "CONTENT-TYPE")
	p, err := CompileFlow(FlowSchema{Request: d, Response: ref.response})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("GET / HTTP/1.1\r\nContent-Type: one two \t\r\nOther: third\r\nContent-Type: Third\r\ncontent-TYPE: third\r\n\r\n")
	var c FlowCursor
	var got dictionaryProbe
	for split := 0; split <= len(data); split++ {
		got = dictionaryProbe{}
		if err := c.Reset(p, FlowRequest, 71, &got); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Feed(data[:split], split == len(data)); err != nil {
			t.Fatal(err)
		}
		if split < len(data) {
			if _, err := c.Feed(data[split:], true); err != nil {
				t.Fatal(err)
			}
		}
		want := dictionaryProbe{values: [8]uint16{96, 0, 0, 12}, active: [8]bool{true, false, true, true}, count: 4}
		if got != want {
			t.Fatalf("split %d: %+v", split, got)
		}
	}
	got = dictionaryProbe{}
	if err := c.Reset(p, FlowResponse, 0, &got); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Feed([]byte("HTTP/1.1 204 OK\r\nContent-Type: third\r\n\r\n"), true); err != nil {
		t.Fatal(err)
	}
	if got.count != 1 || got.active[0] {
		t.Fatal("request state used for response")
	}
	if a := testing.AllocsPerRun(20, func() {
		got = dictionaryProbe{}
		_ = c.Reset(p, FlowRequest, 0, &got)
		_, _ = c.Feed(data, true)
	}); a != 0 {
		t.Fatalf("dictionary allocated %g", a)
	}
}

func TestFlowDictionaryValidation(t *testing.T) {
	x := messageFlow(t)
	d := x.request
	for _, ids := range [][]uint16{{0}, nil, {1, 2}} {
		if _, err := CompileExactIDs([]string{"test"}, ids); err == nil {
			t.Fatal("invalid dictionary ID")
		}
	}
	words, _ := CompileExactWords([]string{"test"})
	for _, keys := range []map[string]*ExactWords{
		{"Content-Type": words, "CONTENT-TYPE": words}, {"Other": words}, {"Content-Length": nil},
	} {
		if _, err := d.Plan.headers.CompileValues(keys); err == nil {
			t.Fatal("invalid dictionary binding")
		}
	}
	d.Values, _ = d.Plan.headers.CompileValues(map[string]*ExactWords{"Content-Type": words})
	if _, err := CompileFlow(FlowSchema{Request: d, Bindings: []FlowBinding{{Part: FlowHeaderValue, Exact: words}}}); err == nil {
		t.Fatal("ambiguous binding")
	}
	d.Plan = messageFlow(t).request.Plan
	if _, err := CompileFlow(FlowSchema{Request: d}); err == nil {
		t.Fatal("unrelated header plan")
	}
}
