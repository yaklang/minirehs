package ragel

import (
	"net/url"
	"strings"
	"testing"
)

func contractObjects(t testing.TB, s EncodedObjectSpec) *EncodedObjectPlan {
	t.Helper()
	p, err := CompileEncodedObjectPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func contractObjectSchema(t testing.TB) ListSchema {
	s := contractListSchema()
	s.Fields.Objects = contractObjects(t, EncodedObjectSpec{Prefix: "Item", MinSingle: 10, MinRepeated: 14, Limit: 80, SingleVeto: "(", RepeatedVeto: "%+()"})
	s.Fields.Forms = contractForms(t, "%7B%22.*", "(?i:.*green.*)")
	s.Fields.MaxValueBytes, s.Fields.MaxFormBytes = 80, 80
	return s
}

func TestListContractAssignmentDepth(t *testing.T) {
	s := contractObjectSchema(t)
	p := contractList(t, s)
	for _, tc := range []struct {
		text  string
		depth uint8
	}{
		{"%7b%22ItemA%3d1", 1}, {"%7B%22ITEMa=1", 1}, {"%7B%22ItemA=1%28", 0},
		{"%7B%22ItemA=1+", 0}, {"%7B%22ItemA%3", 0}, {"%257B%2522tag%253D0", 2},
		{"%257B%2522tag%253D0%25", 0}, {"%257B%2522tag%253D0%2A", 0},
		{"%7B%22ItemA=1" + strings.Repeat("a", 80), 0},
	} {
		b := []byte("v@" + tc.text)
		want := contractBatch(p, b)
		if len(want) != 1 || want[0].End != len(b) || want[0].AssignmentDepth != tc.depth {
			t.Fatalf("%q: %+v", tc.text, want)
		}
		contractCuts(t, p, b, want)
		more := append(b, []byte("|k@2+%28%253D")...)
		got := contractBatch(p, more)
		if len(got) != 2 || got[0] != want[0] {
			t.Fatal("depth changed by next field", tc.text)
		}
		contractCuts(t, p, more, got)
	}
	spec := EncodedObjectSpec{Prefix: "tag", MinSingle: 24, MinRepeated: 40, Limit: 128}
	s.Fields.Objects = contractObjects(t, spec)
	p = contractList(t, s)
	for _, text := range []string{"a@%7B%22", "b@%257b%2522", "c@%7b%22Tag=x", "d@%257b%2522x%253d"} {
		one := contractBatch(p, []byte(text))
		two := contractBatch(p, []byte(text+"| tail@"+strings.Repeat("a", 64)))
		if len(one) != 1 || len(two) != 2 || one[0].AssignmentDepth != 0 || two[0] != one[0] {
			t.Fatal("short projection", text)
		}
	}
	spec.SingleVeto = "g"
	for _, bad := range []EncodedObjectSpec{spec, {Limit: 10, Prefix: "v9"}} {
		if _, err := CompileEncodedObjectPlan(bad); err == nil {
			t.Fatal("accepted ambiguous prefix", bad)
		}
	}
}

func TestListContractDerivedForms(t *testing.T) {
	s := contractObjectSchema(t)
	aux := contractForms(t, "(?si:.*green.*)", "(?s:.* .*)", "(?s:.*[+].*)")
	for _, change := range []func(*ListSchema){
		func(s *ListSchema) { s.ExtraForms = aux }, func(s *ListSchema) { s.Fields.MaxValueBytes = 32 },
		func(s *ListSchema) { s.Fields.MaxFormBytes = 12 }, func(s *ListSchema) { s.Fields.Objects = nil },
	} {
		bad := s
		change(&bad)
		if _, err := contractList(t, bad).WithObjectForms(aux); err == nil {
			t.Fatal("accepted incompatible projections")
		}
	}
	base := contractList(t, s)
	p, err := base.WithObjectForms(aux)
	if err != nil {
		t.Fatal(err)
	}
	const open = "%7B%22"
	values := []string{
		open + "name%22%3A%22gr%65en%22%7D", "%7b%22green%20leaves%2Bmore",
		open + "ItemOne%3dgreen", open + "Item=blue%28", open + "a+b", open + "gree%6E",
		open + "Item%3Dgreen", open + "a%22item=grey", open + "a%20b+red", open + "one%2", open + "two%zz",
		open + "%00abc", open + "%E4%B8%AD", open + "色", open + "shade  ", open + "blue\x00lime", open + "grey\tlight",
		open + "Item=green\t ", "%257B%2522green", "%7B%20%22blue", "other", open, open + "%257C%40%7C+",
	}
	for _, n := range []int{79, 80, 81} {
		values = append(values, open+"Item="+strings.Repeat("x", n-len(open)-5))
	}
	for _, v := range values {
		raw := []byte("shade@" + v + "| theme@light| shade@" + v)
		want := contractBatch(base, raw)
		if len(want) != 3 {
			t.Fatal("framing", v)
		}
		for _, i := range []int{0, 2} {
			e := &want[i]
			if e.ExtraKnown {
				t.Fatal("changed base plan")
			}
			b := raw[e.Equal+1 : e.End]
			m, mask := s.Fields.Forms.ClassifyWithMask(b)
			if !strings.HasPrefix(strings.ToUpper(v), open) || len(v) > 80 || len(b) != len(v) || mask[2]|mask[3] != 0 {
				continue
			}
			e.Value = ListValue{Known: true, FormsKnown: true, Forms: m, Mask: [2]uint64{mask[0], mask[1]}}
			// Decode one strict layer independently. Literal plus stays plus.
			if text, err := url.PathUnescape(v); err == nil {
				e.ExtraKnown, e.ExtraForms = true, aux.Classify([]byte(text))
			}
		}
		contractCuts(t, p, raw, want)
	}
	contractNoAllocs(t, p, []byte("shade@%7B%22green%20blue%22%7D"))
}

func TestListContractPercentTransitions(t *testing.T) {
	q := contractForms(t, "(?s:.*[A-Za-z].*)", "(?s:.*[+].*)", "(?s:.* .*)", "(?s:.*[0-9].*)", "a.+")
	d := listPercentForms(q)
	for state := 1; state < len(q.next); state++ {
		for _, hex := range []string{"0123456789abcdef", "0123456789ABCDEF"} {
			for c := range 256 {
				hi := d.next[d.next[state]['%']][hex[c>>4]]
				got := d.next[hi][hex[c&15]]
				want := q.next[state][c]
				if want == 0 {
					want = uint16(len(q.next))
				}
				if got != want {
					t.Fatalf("row %d byte %d got %d want %d", state, c, got, want)
				}
			}
		}
	}
	if len(d.next) >= 18*len(q.next) {
		t.Fatal("equivalent pending rows not shared")
	}
	// A quotient must preserve both labels and every edge, even on broken
	// triplets that a complete spelling would never present.
	f := contractForms(t, "(?si:.*(?:oak|maple|elm).*)", "(?s:.* .*)", "(?s:.*[+].*)")
	lex := listPercentForms(f)
	columns, reps := listColumns(f.next, lex.next)
	type label struct {
		bits uint64
		live bool
	}
	for _, a := range []struct {
		matrix [][256]uint16
		output []uint64
	}{{f.next, f.output}, {lex.next, lex.output}} {
		labels := make([]label, len(a.matrix))
		for i, v := range a.output {
			labels[i] = label{v, i != 0}
		}
		trans, ids, out := listQuotient(a.matrix, reps, labels)
		if ids[0] != 0 || ids[1] != 1 {
			t.Fatal("initial or dead state changed")
		}
		for i, id := range ids {
			if out[id] != labels[i] {
				t.Fatal("changed label", i)
			}
			for b, col := range columns {
				if trans[int(id)*len(reps)+int(col)] != ids[a.matrix[i][b]] {
					t.Fatalf("row %d byte %d", i, b)
				}
			}
		}
	}
}
