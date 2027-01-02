package morpheme

import (
	"net/url"
	"strings"
	"testing"
)

func TestScalarFilterRelationAndOwnership(t *testing.T) {
	w := NewWorkspace()
	for _, sample := range []struct {
		before, expr, after string
		truth               EvalTruth
		named               bool
	}{
		{"limit=", "7 where 3<5--", "", TruthConstantTrue, true},
		{"?size=", "11 having 5=4--", "", TruthConstantFalse, true},
		{"source?pages=", "３ ｗｈｅｒｅ ７＜８--", "", TruthConstantTrue, true},
		{"", "4 where 2+3=5--", "", TruthConstantTrue, false},
		{"?count=", "7\twhere\t3<5  --", "", TruthConstantTrue, true},
		{"", "11 having   5=4\t--", "", TruthConstantFalse, false},
		{strings.Repeat("note ", 500) + "report?size=", "8 WHERE 6=6--", " remaining notes", TruthConstantTrue, true},
	} {
		for _, mode := range []InputMode{ModePayload, ModeForm} {
			cfg := DefaultConfig()
			cfg.Mode, cfg.DeclaredOnly = mode, mode == ModeForm
			before, expr, after := sample.before, sample.expr, sample.after
			if mode == ModeForm {
				before, expr, after = url.QueryEscape(before), url.QueryEscape(expr), url.QueryEscape(after)
			}
			b := []byte(before + expr + after)
			for i := len(before); i <= len(before)+len(expr); i++ {
				w.Reset(cfg)
				w.FeedChunk(b[:i])
				w.FeedChunk(b[i:])
				if cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
				f, ok := w.EffectiveScalarFilter()
				if !ok || int(f.RawStart) != len(before) || int(f.RawEnd) != len(before)+len(expr) || f.Truth != sample.truth || f.Named != sample.named ||
					f.ComparisonStart <= f.RawStart || f.ComparisonEnd >= f.RawEnd {
					t.Errorf("mode=%d split=%d on %q ok=%v, got %+v status=%d", mode, i, sample.expr, ok, f, w.Status)
					break
				}
			}
		}
	}
}

func TestScalarFilterRejectsUnboundEvidence(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{
		"7=8--", "３ ｗｈｅｒｅ ７≠８--", "7 where 6=6", "7 where name=blue--", "7 where 6=--", "7 where 6=6 more--", "7 where 6=6;--",
		"count=7 where 6=6//", "report size=3 where 1=2--", "page==7 where 3<4--",
		"7 where\n3<5--", "7\nwhere 3<5--", "7 where 3<5-- more", "7 anywhere 4<8--", "7 where 2x3=6--",
		"7 where 4=4; value--", "7 where 4=4 \n--", "7 where 3<5 /**/ --", "7 where 4=4 \v--", "~~~\n7 where 4=4--\n~~~",
	} {
		w.Scan([]byte(s), DefaultConfig())
		if f, ok := w.EffectiveScalarFilter(); ok {
			t.Errorf("unexpected binding for %q %+v", s, f)
		}
	}
	for _, pair := range [][2]string{{"size=7 where ", "2=2--"}, {"size=7 where 2=2--", "another"}, {"", "7 where 6=2--"}} {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte(pair[0]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(pair[1]))
		w.Finish()
		if _, ok := w.EffectiveScalarFilter(); ok {
			t.Error("evidence crossed field")
		}
	}
}
