package ragel

import (
	"bytes"
	"compress/gzip"
	"testing"
)

func TestExtentCompilerIsolation(t *testing.T) {
	valid := ExtentSpec{MaxInput: 512, MaxOutput: 4096, MaxSegments: 2, Segmented: 8, Rules: []ExtentRule{{3, 3, ExtentConflict}, {1, 1, ExtentGzip}, {2, 2, ExtentDeflate}}}
	p, e := CompileExtent(valid)
	if e != nil {
		t.Fatal(e)
	}
	valid.Rules[0].Codec = ExtentUnknown
	var x extentCursor
	x.plan = p
	x.begin(88, 11)
	if x.facts.Codec != ExtentConflict || !x.facts.Segmented || x.facts.Status&Invalid == 0 {
		t.Fatal(x.facts)
	}
	x.reset()
	if x.plan != nil || x.facts.Open || x.facts.Status != 0 || x.transformed {
		t.Fatal("previous extent survived reset")
	}
	for _, invalid := range []ExtentSpec{{}, {MaxInput: 20, MaxOutput: 20, MaxSegments: -1}, {MaxInput: 10, MaxOutput: 3, Rules: []ExtentRule{{1, 2, ExtentIdentity}}}, {MaxInput: 20, MaxOutput: 3, Rules: []ExtentRule{{1, 1, ExtentGzip}, {3, 3, ExtentConflict}}}} {
		if _, e := CompileExtent(invalid); e == nil {
			t.Fatalf("invalid extent accepted %+v", invalid)
		}
	}
}
func TestExtentClosureIntegrity(t *testing.T) {
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write([]byte("bounded"))
	z.Close()
	for _, tt := range []struct {
		n, cap int
		want   GrammarStatus
	}{{gz.Len(), 7, 0}, {gz.Len(), 6, Overflow}, {gz.Len() - 1, 7, Invalid}, {2, 12, Invalid}} {
		x := extentCursor{limit: tt.cap, input: gz.Bytes()[:tt.n]}
		x.facts.Codec = ExtentGzip
		x.expand()
		if x.facts.Status != tt.want || len(x.logical) > tt.cap || tt.want == 0 && string(x.logical) != "bounded" {
			t.Fatal(tt, x.facts)
		}
	}
}
