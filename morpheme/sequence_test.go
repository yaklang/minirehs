package morpheme

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestStatementSequenceOwnership(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	cfg.DeclaredOnly = true
	const edge = "67'; show column; "
	for _, tc := range []struct {
		s      string
		truth  EvalTruth
		source bool
	}{
		{"select (13+8=21)--", TruthConstantTrue, false},
		{"delete from items where 3=4;--", TruthConstantFalse, true},
		{"select -7=-7--", TruthConstantTrue, false},
	} {
		cfg.Mode = ModeQuery
		src := url.QueryEscape(edge + tc.s)
		const pre = "notes%0A"
		data := []byte(pre + src + "%20text")
		w.Scan(data, cfg)
		got := append([]StatementSequence(nil), w.EffectiveSequences()...)
		if len(got) != 1 || got[0].Separators != 2 || int(got[0].RawStart) != len(pre) || int(got[0].RawEnd) != len(src)+len(pre) ||
			got[0].Comparison != tc.truth || got[0].SourceFilter != tc.source || got[0].HeadRoles&RoleKeyword == 0 {
			t.Errorf("%q wrong statement %+v", tc.s, got)
		}
		for i := 0; i <= len(data); i++ {
			w.Reset(cfg)
			w.FeedChunk(data[:i])
			w.FeedChunk(data[i:])
			w.Finish()
			if !reflect.DeepEqual(w.EffectiveSequences(), got) {
				t.Fatalf("chunk %d changed proof for %q", i, tc.s)
			}
		}
	}
	cfg.Mode = ModePayload
	const expr = "select (5=5)--"
	for _, s := range []string{
		"~~~\n" + edge + expr + "\n~~~", edge + "\n" + expr, edge + "x; 5=5; select value--", edge + "select (5=5--", edge + ";" + expr,
		"note;" + expr, edge + "select '5=5'--", edge + "select 5=5#", edge + strings.Repeat("x ", AtomRingSize) + expr,
	} {
		w.Scan([]byte(s), cfg)
		if got := w.EffectiveSequences(); len(got) != 0 {
			t.Errorf("borrowed evidence from %q: %+v", s, got)
		}
	}
	w.Reset(cfg)
	w.FeedChunk([]byte(edge))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(expr))
	w.Finish()
	if len(w.EffectiveSequences()) != 0 {
		t.Fatal("sequence crossed fields")
	}
}
