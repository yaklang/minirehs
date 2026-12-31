package ragel

import (
	"reflect"
	"testing"
)

type locatorSnapshot struct {
	plan *ReferencePlan
	last ResolvedReference
	ok   bool
	seen int
}

func (s *locatorSnapshot) CommitField(o FlowOutput) {
	s.last, s.ok = o.Resolved(s.plan)
	s.seen++
	if _, wrong := o.Resolved(nil); wrong {
		panic("unbound locator")
	}
}

func TestResolvedReferenceSpelling(t *testing.T) {
	base, _, _, _ := newActionProbe(t, 2048)
	refs := testReferences(t)
	schema := FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), ProjectPercent}}}},
		Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Effective: true, RetainSource: true, Actions: base.fields[FlowContent].actions}},
		Sources:  []FlowSource{{Kind: entryPlain, Plan: MustCompileMachine(MachineSpec{Start: "run", States: States{"run": {Otherwise("", Take(1)), AtEnd(Emit(1))}}}), Bindings: []FlowPort{{Role: 1, Part: FlowContent, Resolved: refs}}}}}
	plan, err := CompileFlow(schema)
	if err != nil {
		t.Fatal(err)
	}
	schema.Sources[0].Bindings[0].Resolved = nil
	without, err := CompileFlow(schema)
	if err != nil {
		t.Fatal(err)
	}
	schema.Sources[0].Bindings[0].Resolved = refs
	schema.Bindings[0].Effective = false
	if _, err = CompileFlow(schema); err == nil {
		t.Fatal("bound to a missing view")
	}
	var c FlowCursor
	for _, tc := range []struct {
		in, spelling  string
		valid, v4, v6 bool
	}{
		{"https://unit.invalid/s", "https://unit.invalid/s", true, false, false},
		{"%2F%2Funit.invalid/p", "//unit.invalid/p", true, false, false},
		{"https://usr%40127.0.0.1:80/s", "https://usr@127.0.0.1:80/s", true, true, false},
		{"http%3A%2F%2F[::1]/s", "http://[::1]/s", true, false, true},
		{"http%3A//name.invalid/p%2", "", false, false, false},
		{"ordinary", "ordinary", true, false, false},
	} {
		gold := refs.Start()
		gold.Feed([]byte(tc.spelling), true)
		for offset := 0; offset <= len(tc.in); offset++ {
			for _, p := range []*FlowPlan{plan, without} {
				s := locatorSnapshot{plan: refs}
				if err := c.Reset(p, entryPlain, 2, &s); err != nil {
					t.Fatal(err)
				}
				buf := []byte(tc.in)
				if n, e := c.Feed(buf[:offset], false); n != offset || e != nil {
					t.Fatal(offset, n, e)
				}
				clear(buf[:offset])
				if n, e := c.Feed(buf[offset:], true); n != len(buf)-offset || e != nil {
					t.Fatal(offset, n, e)
				}
				clear(buf)
				w := c.Stats()
				if p == without {
					if s.ok || w.ResolvedFields != 0 || w.ResolvedBytes != 0 {
						t.Fatal("unsubscribed locator executed")
					}
					continue
				}
				if s.seen != 1 || s.ok != tc.valid || w.ResolvedFields != 1 || w.ResolvedBytes > len(tc.in) || w.ActionStarts != 1 ||
					tc.valid && (w.ResolvedWithheld != 0 || w.ResolvedBytes != len(tc.spelling) || !reflect.DeepEqual(s.last.Syntax, gold.Facts()) || s.last.Endpoint.V4 != tc.v4 || s.last.Endpoint.V6 != tc.v6) ||
					!tc.valid && (w.ResolvedWithheld != 1 || s.last.Width != 0) {
					t.Fatalf("len=%d split=%d seen=%d available=%v size=%d views=%d held=%d actions=%d v4=%v v6=%v", len(buf), offset, s.seen, s.ok, w.ResolvedBytes, w.ResolvedFields, w.ResolvedWithheld, w.ActionStarts, s.last.Endpoint.V4, s.last.Endpoint.V6)
				}
			}
		}
	}
}
