package ragel

import (
	"strings"
	"testing"
)

func TestListRecordValueEnd(t *testing.T) {
	s := contractListSchema()
	s.Fields.Syntax.Trim = " ~\t"
	s.Fields.Forms = contractForms(t, "[a-z]+", "[a-z~ \\t]+")
	s.Fields.MaxFormBytes = 8
	s.Fields.MaxValueBytes = 8
	s.TrimRecordPadding = true
	b := ListBoundary{End: '#', Tail: '~'}
	p := contractList(t, s)
	for _, value := range []string{"", "a", "a b", "x~y", "b\tc", "abcdefgh", "abcdefghi", "å"} {
		want := contractBatch(p, []byte("a@"+value))[0]
		for _, pad := range []string{"", " ", "~", "~\t ~", strings.Repeat("~", 1024)} {
			for _, end := range []string{"", "#other@data"} {
				raw := []byte("a@" + value + pad + end)
				var c ListCursor
				c.Reset(p)
				var e ListEvent
				if !c.Attach(raw, b) || !c.Next(&e, nil, false) || e != want || c.Next(&e, nil, false) {
					t.Fatalf("value=%q padding=%d end=%q: got %+v want %+v", value, len(pad), end, e, want)
				}
				_, hi, _, next, _, done, ok := c.Release(raw)
				if !ok || done != (end != "") || hi != 2+len(value) || next != 2+len(value)+len(pad)+min(len(end), 1) {
					t.Fatal("wrong owner cursor", hi, next)
				}
			}
		}
	}
	raw := []byte("a@a  |b@bbbbbbbb~#next")
	var c ListCursor
	c.Reset(p)
	if n := testing.AllocsPerRun(100, func() {
		var e ListEvent
		if !c.Attach(raw, b) || !c.Next(&e, nil, false) || e.Value.Known || !c.Next(&e, nil, false) || !e.Value.FormsKnown || e.Value.Forms != 3 {
			t.Fatal("separator or frame state", e)
		}
		c.Release(raw)
	}); n != 0 {
		t.Fatal("per-record allocation", n)
	}
}

func TestListRecordDerivedValueEnd(t *testing.T) {
	s := contractObjectSchema(t)
	s.Fields.Syntax.Trim += "~"
	s.TrimRecordPadding = true
	p := contractList(t, s)
	for _, v := range []string{"%7B%22Item%3D", "%257B%2522Item%253D", "%7B%22item=", "%7B%22Item%2"} {
		src := "x@" + v + "alpha"
		want := contractBatch(p, []byte(src))[0]
		var c ListCursor
		c.Reset(p)
		raw := []byte(src + " ~~~#next")
		var e ListEvent
		if !c.Attach(raw, ListBoundary{End: '#', Tail: '~'}) || !c.Next(&e, nil, true) || e != want {
			t.Fatalf("got %+v want %+v", e, want)
		}
	}
}
