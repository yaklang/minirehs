package ragel

import (
	"bytes"
	"testing"
)

func TestBytePatternPlanExactAndFolded(t *testing.T) {
	p, err := CompileBytePatternPlan(BytePatternSpec{
		Patterns: []BytePattern{
			{ID: 0, Bytes: []byte{0xac, 0xed, 0x00, 0x05}},
			{ID: 1, Text: "alpha"},
			{ID: 2, Text: "beta", FoldASCII: true},
			{ID: 3, Text: "AlphaBet"},
			{ID: 4, Text: ":80"},
			{ID: 5, Text: ":443"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := p.Scan([]byte{0x01, 0xac, 0xed, 0x00, 0x05, 0x02}); got != 1<<0 {
		t.Fatalf("binary scan = %#x, want %#x", got, 1<<0)
	}
	if got := p.Scan([]byte("xxBeTaxxalpha")); got != (1<<1)|(1<<2) {
		t.Fatalf("mixed scan = %#x, want %#x", got, (1<<1)|(1<<2))
	}
	if got := p.ScanString("ALPHA"); got != 0 {
		t.Fatalf("case-sensitive alpha matched uppercase: %#x", got)
	}
	if got := p.MatchPrefix([]byte("AlphaBet123")); got != 1<<3 {
		t.Fatalf("prefix = %#x, want %#x", got, 1<<3)
	}
	if got := p.MatchPrefixString("BETA-tail"); got != 1<<2 {
		t.Fatalf("folded prefix = %#x, want %#x", got, 1<<2)
	}
	if got := p.MatchSuffix([]byte("example.org:443")); got != 1<<5 {
		t.Fatalf("suffix = %#x, want %#x", got, 1<<5)
	}
	if got := p.MatchExactString("BETA"); got != 1<<2 {
		t.Fatalf("exact folded = %#x, want %#x", got, 1<<2)
	}
	if got := p.MatchExactString("BETA!"); got != 0 {
		t.Fatalf("exact non-match = %#x, want 0", got)
	}
}

func TestBytePatternPlanFindFirstLeftmostAndCountEach(t *testing.T) {
	// Overlapping pattern lengths: "bc" ends earlier, "abcd" starts earlier.
	p, err := CompileBytePatternPlan(BytePatternSpec{
		Patterns: []BytePattern{
			{ID: 0, Text: "bc"},
			{ID: 1, Text: "abcd"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	idx, id := p.FindFirst([]byte("zzabcd"))
	if idx != 2 || id != 1 {
		t.Fatalf("FindFirst = (%d, %d), want (2, 1)", idx, id)
	}

	// Independent per-ID non-overlapping counting (must match bytes.Count per needle).
	cp, err := CompileBytePatternPlan(BytePatternSpec{
		Patterns: []BytePattern{
			{ID: 0, Text: "\r\n1\r\n"},
			{ID: 1, Text: "\r\n2\r\n"},
			{ID: 2, Text: `"entries"`, FoldASCII: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	buf := []byte("\r\n1\r\n\r\n1\r\n\r\n2\r\n\"ENTRIES\"\"entries\"")
	var counts [3]int
	tot := cp.CountEach(buf, counts[:])
	if counts[0] != 2 || counts[1] != 1 || counts[2] != 2 || tot != 5 {
		t.Fatalf("CountEach = %v total=%d, want [2 1 2] total=5", counts, tot)
	}

	// Single-pattern zero-alloc Scan / FindFirst / CountEach.
	single, err := CompileBytePatternPlan(BytePatternSpec{
		Patterns: []BytePattern{{ID: 0, Text: "needle"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	hay := bytes.Repeat([]byte("abcdefghij"), 100)
	if n := testing.AllocsPerRun(50, func() {
		if single.HasAny(hay) {
			t.Fatal("unexpected hit")
		}
		if single.CountTotal(hay) != 0 {
			t.Fatal("unexpected count")
		}
	}); n != 0 {
		t.Fatalf("allocs = %v, want 0", n)
	}
}

func TestBytePrimitives(t *testing.T) {
	if got := CountByte([]byte("a.b.c."), '.'); got != 3 {
		t.Fatalf("CountByte = %d, want 3", got)
	}
	if !EqualFoldASCII([]byte("AbCd"), []byte("aBcD")) || EqualFoldASCII([]byte("AbCd"), []byte("abce")) {
		t.Fatal("EqualFoldASCII mismatch")
	}
	if !EqualFoldASCIIString("Example.COM", "example.com") {
		t.Fatal("EqualFoldASCIIString mismatch")
	}
	if idx := IndexBytes([]byte("hello world"), []byte("world")); idx != 6 {
		t.Fatalf("IndexBytes = %d, want 6", idx)
	}
	if idx := IndexBytes([]byte("hello"), []byte("xyz")); idx != -1 {
		t.Fatalf("IndexBytes miss = %d, want -1", idx)
	}
}
