package ragel

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"
)

func TestPartitionLayoutOutput(t *testing.T) {
	spec := PartitionSpec{Statement: ';', Target: 32, WideTarget: 64, WideAfter: 128, Short: 16, MaxParts: 2, ParagraphMin: 8, MinRun: 2, Surface: SurfaceSpec{Syntax: true}}
	p, err := CompilePartitions(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Layout(nil, 0, 0, PartitionActionsSpec{Prefixes: []string{""}}); err == nil {
		t.Fatal("empty anchor")
	}
	plan, err := p.Layout(nil, 0, 0, PartitionActionsSpec{Trim: " "})
	if err != nil {
		t.Fatal(err)
	}
	x := bytes.Repeat([]byte("abcd;"), 170)
	orig := bytes.Clone(x)
	var dst [200]Partition
	y := plan.Append(x, 16, dst[:0])
	if &y.Intervals()[0] != &dst[0] || y.Parts.Status != 0 || y.Parts.Count() <= spec.MaxParts || y.Complete {
		t.Fatalf("explicit partitions status=%d count=%d", y.Parts.Status, y.Parts.Count())
	}
	if _, ok := y.CompactFlags(); ok {
		t.Fatal("early proof on long field")
	}
	end := 0
	for i := 0; i < y.Parts.Count(); i++ {
		v, ok := y.Parts.At(i)
		if !ok || v.Start != end || v.End <= end || v.End > len(x) || dst[i] != v {
			t.Fatalf("bad interval %d at %d", i, end)
		}
		end = v.End
	}
	if end != len(x) || !bytes.Equal(x, orig) {
		t.Fatal("input incomplete or modified")
	}
	a := plan.Append([]byte("ab"), 0, dst[:])
	if _, ok := a.CompactFlags(); !ok || !a.Complete || a.Parts.Count() != 1 || a.Envelope.Trimmed != 2 {
		t.Fatal("no short proof after storage reuse")
	}
	b := plan.Append(x, 16, nil)
	if !slices.Equal(b.Parts.parts, plan.Append(x, 16, dst[:0]).Parts.parts) {
		t.Fatal("destination changed output")
	}
	if n := plan.Append(nil, 0, dst[:]); n.Parts.Count() != 0 || n.Complete {
		t.Fatal("empty layout retained an interval")
	}
}

// A final spelling can retire the second width hypothesis. If positions
// already committed on partial chunks, the surviving cuts must be identical.
func TestPartitionKnownWidthAndStreaming(t *testing.T) {
	spec := PartitionSpec{
		Surface:   SurfaceSpec{Syntax: true, Quotes: "'\"", Escape: '\\', Pairs: "()[]", LineEnd: '\n', LineOpen: "//", BlockOpen: "/*", BlockClose: "*/"},
		Statement: ';', Separator: ',', CR: '\r', Target: 32, WideTarget: 50, WideAfter: 91, MaxParts: 4, ParagraphMin: 15, MinRun: 3, MaxIndent: 3, Fence: "~", Indent: " ", Protected: "\\%", Backtrack: 8, PlainStop: 1,
		Open: "<p", Close: "</p>", AfterOpen: ">",
	}
	for _, b := range []byte("\"'/;,\n\r()[]~<") {
		spec.Surface.Flags[b] = 1
	}
	p, err := CompilePartitions(spec)
	if err != nil {
		t.Fatal(err)
	}
	var x, y partitionCursor
	for _, s := range []string{"abc1234", "q\\", "line\r\n~~~abc\n~~\n\n", "name; //note\nparagraph\n\n", "<p>text</p>\n", "(ab/*note*/ st,\"b\\\"z\");\n", "a~[u]'x%\n"} {
		data := bytes.Repeat([]byte(s), 301/len(s)+1)
		for _, n := range []int{31, 32, 33, 63, 64, 65, 90, 91, 92, 99, 170, 300} {
			source := data[:n]
			x.reset(p)
			x.finish(source, SurfaceFacts{})
			if n <= spec.WideAfter && x.forked {
				t.Fatalf("unobserved width evaluated at %d", n)
			}
			for _, split := range []int{1, 7, 23, 31, n} {
				y.reset(p)
				for end := split; end <= n; end += split {
					y.advance(source[:end], false)
				}
				y.finish(source, SurfaceFacts{})
				a, b := x.facts, y.facts
				if a.Status != b.Status || a.Imbalance != b.Imbalance || a.Unclosed != b.Unclosed || !slices.Equal(a.parts, b.parts) {
					t.Fatalf("n=%d split=%d closed=%+v chunked=%+v", n, split, a, b)
				}
			}
		}
	}
}

// The byte-at-a-time primary subscriber keeps both policies alive.
// It is an independent oracle for the closed wide continuation, including
// cuts within escaped strings, protected suffixes and overflow.
func TestPartitionQuotedWideContinuation(t *testing.T) {
	spec := PartitionSpec{
		Surface:   SurfaceSpec{Syntax: true, Quotes: "'\"", Escape: '\\', Pairs: "()[]", LineEnd: '\n', LineOpen: "//", BlockOpen: "/*", BlockClose: "*/"},
		Statement: ';', Separator: ',', CR: '\r', Target: 32, WideTarget: 50, WideAfter: 91, MaxParts: 4, ParagraphMin: 15, MinRun: 3, MaxIndent: 3, Fence: "~", Indent: " ", Protected: "\\%", Backtrack: 8, PlainStop: 1,
		Open: "<p", Close: "</p>", AfterOpen: ">",
	}
	for _, b := range []byte("\"'/;,\n\r()[]~<") {
		spec.Surface.Flags[b] = 1
	}
	p, err := CompilePartitions(spec)
	if err != nil {
		t.Fatal(err)
	}

	both := *p
	both.retainPrimary = true
	var x, y partitionCursor
	rng := rand.New(rand.NewPCG(0x37a, 0x90e))
	alphabet := []byte{'"', 39, '~', 10, 13, '/', 92, ';', ',', '%', '<', '(', ')', ' '}
	for trial := 0; trial < 2048; trial++ {
		n := spec.WideAfter + 1 + rng.IntN(521)
		src := bytes.Repeat([]byte{'b'}, n)
		src[0] = '"'
		for i := rng.IntN(64); i < n; i += 1 + rng.IntN(23) {
			src[i] = alphabet[rng.IntN(len(alphabet))]
		}
		x.reset(p)
		y.reset(&both)
		for i := 1; i <= n; i++ {
			y.advance(src[:i], false)
		}
		if trial%2 != 0 {
			x.advance(src[:rng.IntN(n)], false)
		}
		x.finish(src, SurfaceFacts{})
		y.finish(src, SurfaceFacts{})
		a, b := x.facts, y.facts
		if a.Status != b.Status || a.Imbalance != b.Imbalance || a.Unclosed != b.Unclosed || !slices.Equal(a.parts, b.parts) {
			t.Fatalf("trial=%d closed=%+v streaming=%+v", trial, a, b)
		}
	}
}
