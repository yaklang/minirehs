package ragel

import (
	"bytes"
	"testing"
)

func TestLexemeProjectionAligned(t *testing.T) {
	p := labelPlan(t)
	project, err := CompileLexemeProjection(p, 3)
	if err != nil {
		t.Fatal(err)
	}
	buf := new(LexemeBuffer)
	const base = 725
	src := []byte("Tea_12  \t 12345 Book")
	var layout layoutAccum
	layout.begin(false)
	for i, b := range src {
		layout.push(i, b)
	}
	for _, runs := range []RunIndex{{}, {a: &layout, n: len(src)}} {
		var work LexemeWork
		field := project.Begin(src, base, runs, buf, &work)
		i := 0
		word := func() {
			end, cls, h := field.Word(base + i)
			n, c, g := p.Prefix(src[i:])
			if end != n || cls != c || h != g {
				t.Fatalf("different first consumer at %d", i)
			}
			i += end
		}
		word()
		i += field.Horizontal(base + i)
		i += field.Decimal(base + i)
		i += field.Horizontal(base + i)
		word()
		if i != len(src) || work.Words != 2 || work.Decimals != 1 || work.Spaces != 3 {
			t.Fatalf("field %d work %+v", i, work)
		}
		if runs.Len() != 0 && work.IndexedBytes != 10 {
			t.Fatalf("ignored run index %+v", work)
		}
		c := field.Cursor(src, base)
		var facts LexemeFacts
		if c.Word(&facts, base, base+1, 5) != 5 || facts.Match.Classes() != 4 {
			t.Fatal("lost the common literal prefix")
		}
		if c.Spaces(base+6, 20) != 2 || c.Spaces(base+9, 20) != 1 {
			t.Fatal("projected across tab")
		}
		if v, n := c.Decimal(base+10, 5); v != 123 || n != 3 {
			t.Fatalf("number %d/%d", v, n)
		}
		if c.Spaces(base+15, 4) != 1 || c.Word(&facts, base+16, base+16, 4) != 4 || facts.Match.Classes() != 8 {
			t.Fatal("tail")
		}
		if work.UsedBytes != 16 || work.UsedWords != 2 || work.UsedDecimals != 1 || work.UsedSpaces != 3 {
			t.Fatalf("used %+v", work)
		}
	}
}

func TestLexemeProjectionOwnership(t *testing.T) {
	p := labelPlan(t)
	for _, n := range []int{-1, 0, 20} {
		if _, err := CompileLexemeProjection(p, n); err == nil {
			t.Fatal(n)
		}
	}
	project, _ := CompileLexemeProjection(p, 14)
	raw := []byte("Tea Book")
	var buf LexemeBuffer
	var work LexemeWork
	f := project.Begin(raw, 0, RunIndex{}, &buf, &work)
	f.Word(0)
	f.Word(4)
	one := p.StartFacts()
	for _, c := range []LexemeCursor{f.Cursor(bytes.Clone(raw), 0), f.Cursor(raw, 1), f.Cursor(raw[:2], 0), f.Cursor(raw[1:], 1)} {
		if c.Word(&one, 0, 1, 2) != 0 || one != p.StartFacts() {
			t.Fatal("used a different field, view or chunk")
		}
	}
	c := f.Cursor(raw, 0)
	if c.Word(&one, 0, 0, 2) != 0 || c.Word(&one, 4, 4, 4) != 4 {
		t.Fatal("budget blocked subsequent spans")
	}
	if work.Rejected != 2 || work.Limited != 2 {
		t.Fatalf("limits %+v", work)
	}
	stale := f.Cursor(raw, 0)
	next := project.Begin(raw, 0, RunIndex{}, &buf, nil)
	next.Word(0)
	if stale.Word(&one, 0, 0, len(raw)) != 0 || f.HasSpans() {
		t.Fatal("stale field")
	}
}

func TestLexemeProjectionBound(t *testing.T) {
	p := labelPlan(t)
	project, _ := CompileLexemeProjection(p, 14)
	var buf LexemeBuffer
	var work LexemeWork
	words := len(buf.spans) + 4
	raw := bytes.Repeat([]byte("Tea,"), words)
	f := project.Begin(raw, 0, RunIndex{}, &buf, &work)
	for i := 0; i < len(raw); i += 4 {
		n, m, h := f.Word(i)
		l, c, fp := p.Prefix(raw[i:])
		if n != l || m != c || fp != h {
			t.Fatalf("first consumer lost word at %d", i)
		}
	}
	var facts LexemeFacts
	c := f.Cursor(raw, 0)
	if work.Overflow != 4 || c.Word(&facts, 0, 0, len(raw)) != 3 || c.Word(&facts, len(raw)-4, len(raw)-4, 4) != 0 {
		t.Fatalf("retention %+v", work)
	}
}

func TestLexemeParallelDifferentPrefixes(t *testing.T) {
	p := labelPlan(t)
	a, b := p.StartFacts(), p.StartFacts()
	a.PushASCII('T')
	b.PushASCII('t')
	alt := a.Match
	if n := a.ExtendParallel([]byte("ea?"), &b, &alt, nil); n != 2 || a.Match.Classes() != 3 || b.Match.Classes() != 1 || alt.Classes() != 3 || a.RawHash == b.RawHash || a.FoldHash != b.FoldHash {
		t.Fatal("merged different projections")
	}
}

func TestLexemeCursorPhysicalCuts(t *testing.T) {
	program, _ := CompileLexemeProjection(labelPlan(t), 4)
	raw := bytes.Repeat([]byte("Tea:"), 100)
	var store LexemeBuffer
	var work LexemeWork
	const base = 700
	f := program.Begin(raw, base, RunIndex{}, &store, &work)
	for at := 0; at < len(raw); at += 4 {
		f.Word(base + at)
	}
	for at := 0; at < len(raw); at += 4 {
		c := f.Cursor(raw[at:at+4], base+at)
		var facts LexemeFacts
		if n := c.Word(&facts, base+at, base+at, 4); n != 3 || facts.Match.Classes() != 3 {
			t.Fatal(at)
		}
	}
	if work.Skipped != 0 || work.UsedWords != 100 || work.UsedBytes != 300 {
		t.Fatalf("earlier spans re-consumed %+v", work)
	}
}
