package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func TestProjectedListSpanEquivalent(t *testing.T) {
	for _, kind := range []string{"independent", "member"} {
		t.Run(kind, func(t *testing.T) { checkListSpan(t, kind == "member", false) })
	}
}
func TestProjectedListTerminalSubscription(t *testing.T) {
	for _, m := range []bool{false, true} {
		checkListSpan(t, m, true)
	}
}
func checkListSpan(t *testing.T, member, subscribed bool) {
	terminals, e := CompileTerminalRuns(nil, 64, map[byte]byte{'X': 'x'})
	if e != nil {
		t.Fatal(e)
	}

	schema := contractListSchema()
	forms := contractForms(t, "[a-z]+", "[a-z]+[.][a-z]+", "[0-9]+")
	schema.Fields.Forms, schema.Fields.MaxValueBytes, schema.Fields.MaxFormBytes = forms, 64, 64
	win, err := CompileFieldWindows(FieldWindow{0, 7, forms, 8}, FieldWindow{34, 4, forms, 16})
	if err != nil {
		t.Fatal(err)
	}
	fast, err := contractList(t, schema).WithValueWindows(win)
	if err != nil {
		t.Fatal(err)
	}
	fast, err = fast.WithValueContains(1<<31, "item", "value")
	if err != nil {
		t.Fatal(err)
	}
	if member {
		fast, err = fast.WithMemberForms(fast, 128)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !fast.fields.plainTail {
		t.Fatal("not compiled")
	}
	ref := *fast
	raw := *fast.fields
	raw.plainTail = false
	ref.fields = &raw
	rng := rand.New(rand.NewSource(69153))
	for _, view := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		p := makeFusedColumn(t, view, 134, 64).program(1)
		q, err := p.WithTerminalSelection(1, 1)
		if err != nil || q.selection.inactive == nil {
			t.Fatal("selection missing", err)
		}
		var left, right ListProjection
		for it := 0; it < 273; it++ {
			n := []int{1, 3, 4, 6, 7, 8, 9, 30, 31, 32, 33, 63, 64, 65, 67, 127, 128, 129, 130, 165, 8192}[it%21]
			body := strings.Repeat("az09X", n/5+1)[:n]
			switch it / 21 {
			case 1:
				body = strings.Repeat("2", n)
			case 2:
				body = body + "%20text"
			case 3:
				body = "\"" + body + "\""
			case 4:
				body = body + " \t tail"
			case 5:
				body = "on\x00" + body + "@abc"
			case 6:
				body = "ab" + body + "G\xff=" + body + "%ZZ"
			case 7:
				body = "item" + body + "value"
			case 8:
				body = "abc12.34" + body + "E+2"
			case 9:
				body = "%41" + body + "%42" + body
			case 10:
				body = "+z" + body + "+Q" + body
			case 11:
				body = "X\\u0041" + body + "\\n" + body
			case 12:
				body = "0%2Fitem" + body + "value%" + body + "%2"
			}
			in := []byte("key@" + body + " \t|key@" + body + "|key@99|empty@|bare|@" + body + "|z@" + body + "\r\nmore@text")
			parts := ListComponents{Key: FieldProgram{Role: 2, Plan: q}, Value: FieldProgram{Role: 1, Plan: q}, TrimTail: it&1 != 0}
			a, b := fast.Reader(nil), ref.Reader(nil)
			if a.Project(parts, 19, &left, nil) != nil || b.Project(parts, 19, &right, nil) != nil {
				t.Fatal("bind")
			}
			var ta, tb TerminalActions
			if subscribed && (left.SubscribeTerminal(terminals, &ta) != nil || right.SubscribeTerminal(terminals, &tb) != nil) {
				t.Fatal("terminal attach")
			}
			i, ordinal := 0, 0
			for i < len(in) {
				hi := len(in)
				if it%3 == 1 {
					hi = min(hi, i+1+rng.Intn(75))
				} else if it%3 == 2 {
					hi = i + 1
				}
				// Compare every member on every cut. These facts are value types.
				// Keep deep comparison for the ledger's nested byte slices below.
				var e, h ListEvent
				k, ok := a.Next(in[i:hi], hi == len(in), false, &e)
				m, have := b.Next(in[i:hi], hi == len(in), false, &h)
				ak, av := a.MemberForms()
				bk, bv := b.MemberForms()
				if ak != bk || av != bv || k < 1 || k != m || ok != have || a.Status() != b.Status() || left.Stats() != right.Stats() || left.stream.Status() != right.stream.Status() || e != h || ok && (left.key != right.key || left.value != right.value) {
					t.Fatalf("chunk view %d case %d offset %d", view, it, i)
				}
				if subscribed {
					if ta.Stats() != tb.Stats() || ta.ready != tb.ready || ta.recent != tb.recent || ta.n != tb.n || ta.start != tb.start || ta.end != tb.end || ta.active != tb.active {
						t.Fatalf("terminal action mismatch case=%d source=%d", it, i)
					}
					if ok {
						x, y := ta.Claim(ordinal, ta.start, ta.end)
						u, v := tb.Claim(ordinal, tb.start, tb.end)
						if x != u || y != v {
							t.Fatalf("terminal claim mismatch case=%d source=%d", it, i)
						}
						ordinal++
					}
				}
				i += k
			}
			a1, b1 := fast.Read(nil), ref.Read(nil)
			frame := ListBoundary{End: '\n', Tail: '\r'}
			if it%4 == 3 {
				frame.End = 'X'
			}
			if it%4 == 2 {
				frame.Tail = 'a'
			}
			if !a1.Attach(in, frame) || !b1.Attach(in, frame) || a1.Project(parts, 3, &left, nil) != nil || b1.Project(parts, 3, &right, nil) != nil {
				t.Fatal("attach")
			}
			an, bn := ListNames{Values: new(ListValues)}, ListNames{Values: new(ListValues)}
			for {
				var e, h ListEvent
				ok := a1.Next(&e, &an, false)
				have := b1.Next(&h, &bn, false)
				if !reflect.DeepEqual(an, bn) {
					t.Fatalf("column ledger view %d case %d", view, it)
				}
				ak, av := a1.MemberForms()
				bk, bv := b1.MemberForms()
				if ak != bk || av != bv || ok != have || a1.frame != b1.frame || left.Stats() != right.Stats() || e != h || left.key != right.key || left.value != right.value {
					t.Fatalf("attached view %d case %d", view, it)
				}
				if !ok {
					break
				}
			}
		}
	}
}
