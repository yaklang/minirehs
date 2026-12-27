package ragel

import (
	"strings"
	"testing"
)

type flowCookieProbe struct {
	events [16]CookieEvent
	ids    [16]FlowIdentity
	count  int
}

func (p *flowCookieProbe) CommitField(o FlowOutput) {
	e, ok := o.Cookie()
	if !ok {
		return
	}
	p.events[p.count] = e
	p.ids[p.count] = o.Identity()
	p.count++
}

func TestFlowCookiesCommittedWithField(t *testing.T) {
	p := testFlowPlan(t)
	g := compactCookieGrammar(t, true)
	p.cookies = FlowCookies{Grammar: g}
	for _, raw := range []string{
		"a=b; a=; a=bc;  Name=abc%34; KEY=a=\"bb\"; c=hello there",
		"  ;plain; =; frag; k=q; Key=7; bare; n=\"abc\";n=2; ;",
		" m=a; m =blue; v= ; y=aa   ;   x=1; n=ABC",
		"x=%7b%22itemKey%3done; t=" + strings.Repeat("a", 50) + ";a=2",
	} {
		const base = 23
		var ref CookieNames
		prev := g.Read([]byte(raw))
		var want []CookieEvent
		var v CookieEvent
		for prev.Next(&v, &ref, false) {
			v.Start += base
			v.End += base
			if v.Equal >= 0 {
				v.Equal += base
			}
			want = append(want, v)
		}
		var cur FlowCursor
		for cut := 0; cut <= len(raw); cut++ {
			var got flowCookieProbe
			if err := cur.Reset(p, FlowCookie, base, &got); err != nil {
				t.Fatal(err)
			}
			if _, err := cur.Feed([]byte(raw[:cut]), false); err != nil {
				t.Fatal(err)
			}
			if _, err := cur.Feed([]byte(raw[cut:]), true); err != nil {
				t.Fatal(err)
			}
			if got.count != len(want) {
				t.Fatal(got.count, len(want))
			}
			for k, e := range want {
				if got.events[k] != e {
					t.Fatalf("width %d cut %d row %d\n%+v\n%+v", len(raw), cut, k, got.events[k], e)
				}
				id := got.ids[k]
				if id.Bare != (e.Equal < 0) || id.Part == FlowCookieValue && id.Bare {
					t.Fatal("uncommitted event")
				}
			}
			if cur.cookies.high != 0 || cur.cookies.arena != ([flowCookieStorage]byte{}) {
				t.Fatal("name retention")
			}
		}
	}
}
func TestFlowCookiesCrossHeadersAndIsolation(t *testing.T) {
	p := messageFlow(t)
	p.cookies = FlowCookies{Grammar: compactCookieGrammar(t, true), MaxNameBytes: 3}
	data := []byte("GET / HTTP/1.1\r\nCookie: n=20\r\nOther: n=1\r\nCookie: n=30; N=49; xyz=1\r\n\r\n")
	var r FlowCursor
	var q flowCookieProbe
	run := func() {
		q.count = 0
		if err := r.Reset(p, FlowRequest, 7, &q); err != nil {
			t.Fatal(err)
		}
		for i := range data {
			if _, err := r.Feed(data[i:i+1], i+1 == len(data)); err != nil {
				t.Fatal(err)
			}
		}
		if q.count != 4 || q.events[0].Duplicate || !q.events[1].Duplicate || q.events[2].Duplicate || !q.events[3].DuplicateUnknown || r.Status()&Overflow == 0 {
			t.Fatal(q.count, r.Status())
		}
		for i := 0; i < q.count; i++ {
			e := q.events[i]
			if data[e.Equal-7] != '=' || q.ids[i].Header.Role != 4 || q.ids[i].Part != FlowCookieValue {
				t.Fatal(i)
			}
		}
	}
	if n := testing.AllocsPerRun(160, run); n != 0 {
		t.Fatal(n)
	}
	if err := r.Reset(p, FlowResponse, 0, &q); err != nil {
		t.Fatal(err)
	}
	q.count = 0
	_, err := r.Feed([]byte("HTTP/1.1 204 Empty\r\nSet-Cookie: n=2\r\n\r\n"), true)
	if err != nil || q.count != 0 {
		t.Fatal("request/response leak")
	}
}
