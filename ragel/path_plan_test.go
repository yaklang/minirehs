package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func samplePathSchema(t *testing.T) *PathPlan {
	t.Helper()
	mask, err := CompileLiteralMask([]LiteralBit{{0, "//"}, {1, "/z"}, {2, "100/"}})
	if err != nil {
		t.Fatal(err)
	}
	var s PathSchema
	s.Count = '+'
	s.Tags['+'] = 1
	s.Tags['.'] = 2
	s.UUID = true
	s.Base64 = true
	s.Whole = mask
	s.CountBits = [2]uint64{1, 2}
	s.Window = 16
	s.Segment.Words = []Word{
		{ID: 1, Text: "catalog", Match: WordExact, FoldASCII: true, Class: 1},
		{ID: 2, Text: "list", Match: WordBoundary, Class: 2},
		{ID: 3, Text: "en-", Match: WordPrefix, Class: 4},
		{ID: 4, Text: ".txt", Match: WordSuffix, Class: 8},
		{ID: 5, Text: "og", Match: WordContains, Class: 16},
	}
	s.Segment.Grammar.Rules = []Production{
		{ID: 1, Export: true, Test: AllOf(InRole(PathDirectory), HasWord(1))},
		When(2, AllOf(Prior(1), HasClass(2), InRole(PathLeaf))),
		When(3, AllOf(Ref(2), HasClass(8))),
	}
	p, err := CompilePathSchema(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func readPath(t *testing.T, p *PathPlan, b []byte, n int) (events []PathSegment, v PathFacts) {
	t.Helper()
	var r PathReader
	if err := r.Reset(p, 113); err != nil {
		t.Fatal(err)
	}
	for {
		var e PathSegment
		part := b[:min(n, len(b))]
		m, ok, err := r.Next(part, len(part) == len(b), &e)
		if err != nil || m > len(part) {
			t.Fatal(err, m)
		}
		b = b[m:]
		if ok {
			events = append(events, e)
		}
		if r.Status() == 0 {
			if len(b) != 0 {
				t.Fatal("unconsumed suffix")
			}
			break
		}
		if m == 0 {
			t.Fatal("stalled")
		}
	}
	return events, r.Facts()
}

func TestPathRolesAndWindow(t *testing.T) {
	p := samplePathSchema(t)
	b := []byte("///Catalog//z100/en-list++.txt")
	events, v := readPath(t, p, b, 1)
	if len(events) != 3 || events[0].Index != 0 || !events[0].More || events[1].Index != 2 || events[2].Index != 3 || events[2].Terminated || events[2].More {
		t.Fatal(events)
	}
	last := events[2]
	if !events[0].Has(1) || events[0].Classes != 17 || !last.Has(2) || !last.Has(3) || last.Classes != 14 || last.Count != 2 || last.Tags != 3 || string(b[last.Start-113:last.End-113]) != "en-list++.txt" {
		t.Fatal(events)
	}
	if v.Seen != 7 || v.Last != 0 || v.WindowSeen != 3 || v.WindowByte != '0' || v.Counts != [2]int{3, 1} || v.Exports != 1 || v.Bytes != len(b) {
		t.Fatal(v)
	}
	edges, _ := readPath(t, p, append(b, '/', '/'), 2)
	if edges[2].Has(2) || edges[2].More || !edges[2].Terminated {
		t.Fatal(edges)
	}
	if only := p.Segment([]byte("en-list.txt")); only.Has(2) {
		t.Fatal("leaked prior")
	}
	if !p.Segment([]byte("00112233-4455-6677-8899-aabbccddeeff")).UUID || p.Segment([]byte("0011223334455-6677-8899-aabbccddeeff")).UUID {
		t.Fatal("uuid")
	}
	for _, s := range []string{"YWJjZGVmZ2g=", "YWJjZGVm", "YWJjZGVmZw=="} {
		e := p.Segment([]byte(s))
		if !e.EncodedText || !e.Base64 || e.Padded != strings.HasSuffix(s, "=") {
			t.Fatal(e)
		}
	}
	for _, s := range []string{"YWJjZG=m", "YWJjZGVmA", "YWJjZGVm====", "AAAAAAAB", "////////"} {
		if p.Segment([]byte(s)).EncodedText {
			t.Fatal(s)
		}
	}
}

func TestPathLifecycle(t *testing.T) {
	p := samplePathSchema(t)
	var r PathReader
	var e PathSegment
	if r.Reset(p, -1) == nil || r.Reset(nil, 0) == nil {
		t.Fatal("invalid reset")
	}
	_ = r.Reset(p, startUnset)
	if _, _, err := r.Next([]byte("."), true, &e); err == nil {
		t.Fatal("absolute offset overflow")
	}
	_ = r.Reset(p, 0)
	if n, ok, err := r.Next([]byte("a/"), false, &e); n != 2 || ok || err != nil || r.Status() != Pending|Partial {
		t.Fatal(n, ok, err)
	}
	if n, ok, err := r.Next(nil, true, &e); n != 0 || !ok || err != nil || !e.Terminated {
		t.Fatal(n, ok, err)
	}
	if _, _, err := r.Next(nil, true, &e); err == nil {
		t.Fatal("double final")
	}
	data := []byte("/catalog/100/report.txt///")
	if a := testing.AllocsPerRun(200, func() {
		_ = r.Reset(p, 0)
		rem := data
		for r.Status() != 0 {
			n, _, _ := r.Next(rem, true, &e)
			rem = rem[n:]
		}
	}); a != 0 {
		t.Fatal("allocs", a)
	}
}

func FuzzPathReader(f *testing.F) {
	for _, s := range []string{"", "///", "a/b///c/", "catalog/100/en-list.txt", "/\x00+//z///"} {
		f.Add([]byte(s), uint8(2))
	}
	f.Fuzz(func(t *testing.T, b []byte, n uint8) {
		if len(b) > 1<<15 {
			return
		}
		p := samplePathSchema(t)
		want, v := readPath(t, p, b, len(b)+1)
		got, g := readPath(t, p, b, int(n)+1)
		if !reflect.DeepEqual(got, want) || g != v {
			t.Fatal("cut-dependent projections")
		}
		last := -1
		for _, e := range got {
			if e.Index <= last || e.Start < 113 || e.End > 113+len(b) || e.End <= e.Start {
				t.Fatal(e)
			}
			last = e.Index
		}
	})
}
