package ragel

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

func TestAssignmentPadding(t *testing.T) {
	base := assignmentExample(t)
	const spaces = " \r\n\t\v\f"
	var pad [256]bool
	for i := range spaces {
		pad[spaces[i]] = true
	}
	p, err := base.WithAssignmentPadding(pad)
	if err != nil {
		t.Fatal(err)
	}
	check := func(b []byte, cut int) {
		t.Helper()
		wire, cur := base.Read(b), p.Read(b)
		var stream FormReader
		if err := stream.Reset(p, 17, FormComponents{}, nil); err != nil {
			t.Fatal(err)
		}
		for i, part := range [][]byte{b[:cut], b[cut:]} {
			for {
				var ev FormEvent
				n, ok, err := stream.Next(part, i == 1, &ev)
				if err != nil || n > len(part) || n == 0 && len(part) != 0 {
					t.Fatalf("cut=%d n=%d err=%v", cut, n, err)
				}
				part = part[n:]
				if !ok {
					if len(part) != 0 {
						t.Fatal("unconsumed suffix")
					}
					break
				}
				var orig, pair FormPair
				if !wire.Next(&orig, nil) || !cur.Next(&pair, nil) || pair != orig || cur.Details() != wire.Details() || ev.Start != pair.Start+17 || ev.End != pair.End+17 {
					t.Fatal("wire changed")
				}
				section := b[pair.Start:pair.End]
				lo, hi := 0, 0
				if pair.Start == 0 {
					x := bytes.TrimLeft(section, spaces)
					lo = len(section) - len(x)
					section = x
				}
				if pair.End == len(b) {
					x := bytes.TrimRight(section, spaces)
					hi = len(section) - len(x)
					section = x
				}
				want := refAssignment(section, pair.End < len(b))
				edges := cur.AssignmentEdges()
				if edges.Leading != lo || edges.Trailing != hi || edges != stream.AssignmentEdges() || cur.Assignment() != want || stream.Assignment() != want {
					t.Fatalf("%q cut %d field %q bounds=%+v/%+v want=%d,%d facts=%+v/%+v want %+v", b, cut, section, edges, stream.AssignmentEdges(), lo, hi, cur.Assignment(), stream.Assignment(), want)
				}
				if len(part) == 0 {
					break
				}
			}
		}
		if cur.Next(new(FormPair), nil) {
			t.Fatal("lost pair")
		}
	}
	for _, row := range []string{"", "\t \n", " page=1 & sort=+&age=%2 \r", "  page=one \t rr&age=33", "a=1&   ", " x=%2 \nX", "  page", "a=b& %2 ", "   &a=5&", "a=1&  & b=c \t  ", "   = ", "a=  X Y  Z  ", "a=%2  \r\n", "page\t =2 \t &r=1", "\f abc=& sort=1   &sort=2  ", "x=1" + strings.Repeat(" ", 300)} {
		for cut := 0; cut <= len(row); cut++ {
			check([]byte(row), cut)
		}
	}
	r := rand.New(rand.NewSource(289))
	const alphabet = " \t  \r\n\f\v&==abc/+%2rrON09"
	for i := 0; i < 1200; i++ {
		b := make([]byte, r.Intn(120))
		for j := range b {
			b[j] = alphabet[r.Intn(len(alphabet))]
		}
		check(b, r.Intn(len(b)+1))
	}
	if _, err := base.WithAssignments(nil).WithAssignmentPadding(pad); err == nil {
		t.Fatal("accepted missing assignment plan")
	}
	pad['&'] = true
	if _, err := base.WithAssignmentPadding(pad); err == nil {
		t.Fatal("accepted separator padding")
	}
}
