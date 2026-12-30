package morpheme

import (
	"bytes"
	"math/rand"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func testDocumentPlan(t *testing.T) *DocumentPlan {
	t.Helper()
	p, err := ragel.CompilePartitions(ragel.PartitionSpec{Statement: ';', Target: 32, WideTarget: 64, WideAfter: 128, Short: 16, MaxParts: 2, ParagraphMin: 8, MinRun: 2, Surface: ragel.SurfaceSpec{Syntax: true}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := p.Layout(nil, 0, 0, ragel.PartitionActionsSpec{Trim: " "})
	if err != nil {
		t.Fatal(err)
	}
	c, err := CompileDocumentPlan(l, DocumentSpec{Products: ProductLayout | ProductColumns | ProductPair | ProductOperand, Transfer: true, Rows: true, Margin: 64})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDocumentProducts(t *testing.T) {
	p := testDocumentPlan(t)
	var facts DocumentFacts
	var ref Workspace
	var parts [8]ragel.Partition
	compare := func(raw []byte, req FieldRequest) {
		t.Helper()
		ref.ReduceField(raw, ModePayload, req)
		in := bytes.Clone(raw)
		l := p.Append(in, 32, parts[:], &facts)
		if a := p.layout.Append(raw, 32, nil); !slices.Equal(l.Intervals(), a.Intervals()) || l.Flags != a.Flags || l.Mask != a.Mask {
			t.Fatalf("layout changed at width %d", len(raw))
		}
		clear(in)
		w := facts.Select(req.Selection())
		if w == nil || !w.finished || w.cursor != nil || w.Status != ref.Status || w.Ledger != ref.Ledger ||
			!slices.Equal(w.PrimaryAtoms(), ref.PrimaryAtoms()) || !slices.Equal(w.PrimaryBoundaries(), ref.PrimaryBoundaries()) ||
			!slices.Equal(w.DerivedBoundaries(), ref.DerivedBoundaries()) || !slices.Equal(w.EffectiveAtomsForCheck(), ref.EffectiveAtomsForCheck()) ||
			!slices.Equal(w.EffectiveIslands(), ref.EffectiveIslands()) {
			if w == nil {
				t.Fatal("lost document")
			}
			t.Fatalf("width=%d status=%x/%x work=%+v/%+v", len(raw), w.Status, ref.Status, w.Ledger, ref.Ledger)
		}
		a, ak := facts.ScalarRows()
		b, bk := ref.CompleteScalarRows(raw)
		if a != b || ak != bk {
			t.Fatalf("width=%d row facts %+v/%t want %+v/%t", len(raw), a, ak, b, bk)
		}
		v, k := w.TextTransfer()
		r, j := ref.TextTransfer()
		if k != j || !bytes.Equal(v, r) || w.CompleteLayout().Len() != ref.CompleteLayout().Len() {
			t.Fatalf("auxiliary facts at width %d", len(raw))
		}
		if facts.Select(req.Selection()) != nil {
			t.Fatal("a consumed selection was returned twice")
		}
	}
	for _, raw := range [][]byte{nil, []byte("Notes; 123 = (120 + 3)"), []byte("[1, 2, 3 ]"), []byte(" [1, 2]"), []byte("\xef\xbb\xbf[1,2, 3]"), []byte("a,b\r\nc,2\r\nd,4"), []byte("\"A\";\"B\"\n\"C\";\"D\""), []byte("a,b\nc\t,2"), []byte("%E6%98%9F+4"), []byte("X=\\u00a0\\nY=3"), []byte("5 &amp; 6"), []byte("YWJjZGVmZ2hp"), {0, 255, '\t', '%', 0x8f}, bytes.Repeat([]byte("123α. 45 \n"), 100), bytes.Repeat([]byte("a"), 100000)} {
		for _, q := range []FieldRequest{{}, {Layout: true, Pair: true}, {Columns: true, Operand: true, Transfer: true}, {Columns: true, Layout: true, Pair: true, Operand: true}} {
			compare(raw, q)
		}
	}
	rng := rand.New(rand.NewSource(917))
	alphabet := []byte("aB.,;\n\t [01]\"/:=%20\\&+*Ω日")
	for i := 0; i < 300; i++ {
		b := make([]byte, rng.Intn(600))
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		compare(b, FieldRequest{Pair: i%2 == 0, Operand: i%5 == 0, Layout: i%3 != 0, Columns: i%4 != 0, Transfer: i%7 == 0})
	}
}

func TestDocumentProductsMargins(t *testing.T) {
	p := testDocumentPlan(t)
	var doc DocumentFacts
	var parts [32]ragel.Partition
	for _, pad := range []int{64, 65, 100000, 63, 64} {
		raw := append(bytes.Repeat([]byte("q"), pad), []byte("{{1+2}}")...)
		raw = append(raw, bytes.Repeat([]byte("q"), pad)...)
		p.Append(raw, 32, parts[:], &doc)
		clear(raw)
		v, ok := doc.Isolated(pad-1, pad+9, 7)
		if ok != (pad >= 64) || ok && (int(v.RawStart) != pad || int(v.RawEnd) != pad+7) {
			t.Fatalf("pad=%d: [%d,%d) %t", pad, v.RawStart, v.RawEnd, ok)
		}
		if _, ok := doc.Isolated(pad+1, pad+9, 7); ok {
			t.Fatal("accepted a clipped interval")
		}
	}
}

func TestDocumentProductsSelection(t *testing.T) {
	layout := testDocumentPlan(t).layout
	if _, err := CompileDocumentPlan(layout, DocumentSpec{Products: ProductCompact}); err == nil {
		t.Fatal("undeclared mode")
	}
	p, err := CompileDocumentPlan(layout, DocumentSpec{})
	if err != nil {
		t.Fatal(err)
	}
	var out DocumentFacts
	var dst [8]ragel.Partition
	if out.Select(FieldSelection{}) != nil {
		t.Fatal("zero state")
	}
	raw := []byte("inventory=23")
	run := func() {
		p.Append(raw, 32, dst[:], &out)
		if out.Select(FieldSelection{Layout: true}) != nil {
			t.Fatal("absent observer")
		}
		w := out.Select(FieldSelection{})
		if w == nil || w.observeOperand || w.observeLayout || w.observeColumns || w.transfer || w.EffectiveTotalAtoms() == 0 {
			t.Fatal("unexpected subscription")
		}
	}
	run()
	if n := testing.AllocsPerRun(100, run); n != 0 {
		t.Fatalf("steady state %g allocs", n)
	}
	p.Append(nil, 32, dst[:], &out)
	if w := out.Select(FieldSelection{}); w == nil || w.EffectiveTotalAtoms() != 0 {
		t.Fatal("empty field inherited atoms")
	}
}
