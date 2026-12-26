package ragel

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestCookieObjectProjection(t *testing.T) {
	s := cookieTestSchema(t)
	s.Fragment = Schema{}
	s.ExtraForms = nil
	s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = 80, 80
	var err error
	s.Fields.Forms, err = CompileASCIIClassifier([]string{"%7B%22.*", "(?i:.*green.*)"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	aux, err := CompileASCIIClassifier([]string{"(?si:.*green.*)", "(?s:.* .*)", "(?s:.*[+].*)"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	old, err := CompileCookieSchema(s)
	if err != nil {
		t.Fatal(err)
	}
	g, err := old.WithObjectForms(aux)
	if err != nil {
		t.Fatal(err)
	}
	hp, _ := linePlans(t)
	open := "%7B%22"
	cases := []string{
		open + "name%22%3A%22gr%65en%22%7D", "%7b%22green%20leaves%2Bmore",
		open + "ItemOne%3dgreen", open + "Item=blue%28", open + "a+b", open + "gree%6E",
		open + "Item%3Dgreen", open + "a%22item=grey", open + "a%20b+red", open + "one%2", open + "two%zz", open + "%00abc", open + "%E4%B8%AD", open + "色",
		open + "shade  ", open + "blue\x00lime", open + "grey\tlight", open + "Item=green\t ",
		"%257B%2522green", "%7B%20%22blue", "other", open,
	}
	for _, n := range []int{79, 80, 81} {
		cases = append(cases, open+"Item="+strings.Repeat("x", n-len(open)-5))
	}
	for i, v := range cases {
		raw := []byte("shade=" + v + "; theme=light; shade=" + v)
		a, b := old.Read(raw), g.Read(raw)
		var na, nb CookieNames
		var want []CookieEvent
		for {
			var x, y CookieEvent
			more := a.Next(&x, &na, false)
			if b.Next(&y, &nb, false) != more {
				t.Fatalf("count %d", i)
			}
			if !more {
				break
			}
			value := raw[y.Equal+1 : y.End]
			form, mask := s.Fields.Forms.ClassifyWithMask(value)
			if objectHead(value) == 6 && len(value) <= 80 && len(value) == len(v) && mask[2]|mask[3] == 0 {
				x.Value = CookieValue{Known: true, FormsKnown: true, Forms: form, Mask: [2]uint64{mask[0], mask[1]}}
				if text, err := url.PathUnescape(string(value)); err == nil {
					x.ExtraKnown, x.ExtraForms = true, aux.Classify([]byte(text))
				}
			}
			if x != y {
				t.Fatalf("case %d event %d want %+v got %+v", i, len(want), x, y)
			}
			want = append(want, x)
		}
		for cut := 0; cut <= len(raw); cut++ {
			if got := cookieParts(t, g, raw, [][]byte{raw[:cut], raw[cut:]}); !reflect.DeepEqual(got, want) {
				t.Fatalf("case %d cut %d got %+v want %+v", i, cut, got, want)
			}
		}
		compareCookieLine(t, hp, g, []byte("Cookie: "+string(raw)+" \t\r\nNote: next\r\n"))
	}
	input := []byte("shade=%7B%22green%20blue%22%7D")
	if a := testing.AllocsPerRun(20, func() {
		cur := g.Read(input)
		var e CookieEvent
		if !cur.Next(&e, nil, false) || !e.ExtraKnown {
			panic("missing projection")
		}
	}); a != 0 {
		t.Fatalf("allocations %g", a)
	}
}

func TestCookieObjectLimits(t *testing.T) {
	s := cookieTestSchema(t)
	aux := s.ExtraForms
	for _, n := range []int{0, 1, 2} {
		if n == 1 {
			s.ExtraForms = nil
		}
		if n == 2 {
			s.Fields.MaxValueBytes = 80
		}
		g, err := CompileCookieSchema(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = g.WithObjectForms(aux); err == nil {
			t.Fatal("incompatible budgets or extra classifier")
		}
	}
}

func TestCookieObjectEscapeDFA(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"(?s:.*[A-Za-z].*)", "(?s:.*[+].*)", "(?s:.* .*)", "(?s:.*[0-9].*)", "a.+"}, 96)
	if err != nil {
		t.Fatal(err)
	}
	d := cookiePercentForms(forms)
	for state := 1; state < len(forms.next); state++ {
		for _, hex := range []string{"0123456789abcdef", "0123456789ABCDEF"} {
			for c := 0; c < 256; c++ {
				x := d.next[state]['%']
				x = d.next[x][hex[c>>4]]
				x = d.next[x][hex[c&15]]
				want := forms.next[state][c]
				if want == 0 {
					want = uint16(len(forms.next))
				}
				if x != want {
					t.Fatalf("transition %d octet %d", state, c)
				}
			}
		}
	}
	if len(d.next) >= 18*len(forms.next) {
		t.Fatal("equivalent pending rows not coalesced")
	}
}

// Every quotient edge must commute with projection, including states
// reached by broken triplets and bytes never used by a normal opener.
func TestCookieObjectQuotient(t *testing.T) {
	f, err := CompileASCIIClassifier([]string{"(?si:.*(?:oak|maple|elm).*)", "(?s:.* .*)", "(?s:.*[+].*)"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	lex := cookiePercentForms(f)
	cols, reps := cookieColumns(f.next, lex.next)
	for _, tc := range []struct {
		matrix [][256]uint16
		values []uint64
	}{{f.next, f.output}, {lex.next, lex.output}} {
		labels := make([]cookieObjectRow, len(tc.matrix))
		for i, v := range tc.values {
			labels[i] = cookieObjectRow{v, i != 0}
		}
		trans, ids, out := cookieQuotient(tc.matrix, reps, labels)
		if ids[0] != 0 || ids[1] != 1 {
			t.Fatal("changed distinguished states")
		}
		for i, id := range ids {
			if out[id] != labels[i] {
				t.Fatalf("output changed in row %d", i)
			}
			for c, col := range cols {
				if trans[int(id)*len(reps)+int(col)] != ids[tc.matrix[i][c]] {
					t.Fatalf("row %d column %d", i, c)
				}
			}
		}
	}
}
