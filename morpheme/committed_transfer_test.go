package morpheme

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func printableProgram(t *testing.T) *ragel.Program {
	t.Helper()
	b := ragel.NewBuilder()
	pct := ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	mask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{{Bit: 0, Text: "letter"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePercentMasks(pct, 4096, mask); err != nil {
		t.Fatal(err)
	}
	if err = b.ObserveJSONMasks(4096, mask); err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePrintableTokens(ragel.RawView, ragel.FormView, ragel.JSONView); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestCommittedTransferViews(t *testing.T) {
	p := printableProgram(t)
	rs, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	cases := []string{"b3lociBmeGw=", "Lzk1MFOmn3x=", "b3lociBmeGw%3D", "%62%33lociBmeGw%3d", "Lzk1MFOmn3x\\u003d",
		"b3lo\\u0063iBmeGw\\u003d", "YQ==", "b3lociBmeGx=", "b3lociBmeGw=%", "A%2BB", "ab%00qw", "A+3==21a", "a%FF", "中文", "x\\uD800", "x\\u123"}
	for _, a := range []string{"b3lociBmeGw=", "Lzk1MFOmn3x="} {
		cases = append(cases, hex.EncodeToString([]byte(a)))
		for i := range a {
			var raw [1]byte
			raw[0] = a[i]
			pair := hex.EncodeToString(raw[:])
			cases = append(cases, a[:i]+"%"+pair+a[i+1:], a[:i]+"\\u00"+pair+a[i+1:])
		}
	}
	rng := rand.New(rand.NewSource(305))
	for i := 1; i <= 360; i++ {
		x := make([]byte, i)
		for k := range x {
			x[k] = byte(32 + rng.Intn(95))
		}
		s := base64.StdEncoding.EncodeToString(x)
		cases = append(cases, s, url.QueryEscape(s), strings.ReplaceAll(s, "=", "\\u003d"), s[:len(s)-1], "x"+s)
	}
	plan, err := CompileFieldPlan(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewWorkspace(), NewWorkspace()
	positive := 0
	for _, mode := range []InputMode{ModeHTTPField, ModeQuery, ModeForm, ModeJSON} {
		n := 0
		var retained ragel.RegionFacts
		src := make([][]byte, len(cases))
		err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 4096}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
			i := o.Index()
			n++
			retained = o.Facts()
			req := FieldRequest{Transfer: true}
			a.ReduceField(src[i], mode, req)
			clear(src[i])
			if !plan.Capture(b, ragel.ProductsOf(o), mode, req.Selection(), nil) {
				t.Fatalf("binding %d", i)
			}
			xa, ka := a.TextTransfer()
			xb, kb := b.TextTransfer()
			if ka != 0 {
				positive++
			}
			if ka != kb || string(xa) != string(xb) || a.Status != b.Status {
				t.Fatalf("row %d mode %d status %x/%x transfer %d/%d", i, mode, a.Status, b.Status, ka, kb)
			}
			for _, v := range []ragel.GrammarView{ragel.RawView, ragel.FormView} {
				vdata := cases[i]
				if v == ragel.FormView {
					s, err := url.QueryUnescape(vdata)
					if err != nil {
						continue
					}
					vdata = s
				}
				want := MayHaveTextTransferASCII([]byte(vdata))
				x, ok := ragel.ReadPrintable(o.Facts(), v)
				if ok && x.Bytes != len(vdata) || want != (ok && x.Candidate) {
					t.Fatalf("row %d view %d width %d/%d match %t/%t known %t", i, v, len(vdata), x.Bytes, want, x.Candidate, ok)
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range cases {
			src[i] = []byte(s)
			if e := plan.SubscribeNext(rs, mode, 0); e != nil {
				t.Fatal(e)
			}
			if _, err = rs.Push(i, src[i]); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = rs.Finish(); err != nil || n != len(cases) {
			t.Fatal(n, err, positive)
		}
		if _, ok := ragel.ReadPrintable(retained, ragel.RawView); ok {
			t.Fatal("stale delivery")
		}
	}

	if positive == 0 {
		t.Fatal("missing positive transfer controls")
	}
}
