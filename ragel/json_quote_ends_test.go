package ragel

import "testing"

func TestJSONQuoteEndsEveryCut(t *testing.T) {
	quotes, err := CompileQuotedPlan(QuotedSpec{
		Quote: '"', Escape: '\\', Open: "{[", Close: "}]", Space: " \t\r\n", Outside: ":,",
		Literals: []string{`"Blue"`, `"Door"`, `"a1"`},
	})
	if err != nil {
		t.Fatal(err)
	}
	ends := quotes.JSONEnds(3)
	if ends == nil || ends.Possible([]byte("ur")) || ends.Possible([]byte("e")) {
		t.Fatal("mixed literal positions or missing plan")
	}
	for _, selection := range []uint16{0, 4, 5, 8} {
		if !quotes.JSONEnds(selection).Possible(nil) {
			t.Fatalf("unsafe exclusion for selection %d", selection)
		}
	}
	p, err := CompileJSONContainer(JSONContainerSpec{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text string
		hit  bool
	}{
		{`{"book":"春季"}`, false},
		{`{"BLUE":"day"}`, true},
		{`{"city":["Door","山"]}`, true},
		{`{"city":"North\"bLuE"}`, true},
		{`{"book":"Blu\u0065"}`, false},
	} {
		b := []byte(tc.text)
		c := quotes.Quotes(b)
		var counts QuoteCounts
		for {
			if _, ok := c.Next(&counts); !ok {
				break
			}
		}
		if (counts.Count[0]+counts.Count[1] > 0) != tc.hit {
			t.Fatal("unexpected reference count")
		}
		for split := 0; split <= len(b); split++ {
			var r JSONContainerReader
			if err := r.Reset(p, 0); err != nil {
				t.Fatal(err)
			}
			var possible bool
			for part, chunk := range [][]byte{b[:split], b[split:]} {
				for {
					var e JSONEvent
					n, ok, err := r.Next(chunk, part == 1, &e)
					if err != nil {
						t.Fatal(err)
					}
					chunk = chunk[n:]
					if !ok {
						break
					}
					if e.Kind == JSONKey || e.Kind == JSONStringValue {
						possible = possible || ends.Possible(b[e.Start+1:e.End-1])
					}
				}
			}
			if !r.Summary().Complete || possible != tc.hit {
				t.Fatalf("split %d got %v want %v", split, possible, tc.hit)
			}
		}
	}
}
