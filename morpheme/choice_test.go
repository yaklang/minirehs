package morpheme

import "testing"

func TestProjectedChoiceRelations(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []struct {
		value         string
		nested, input bool
		truth         EvalTruth
	}{
		{"select case when (select 13)=13 then 2 else 4 end", false, true, TruthConstantTrue},
		{"select case when 14=(select 13) then 'a' else 'b' end", false, true, TruthConstantFalse},
		{"select x from tbl limit 5 offset (select case when (2+3=5) then 1 else 3 end)", true, false, TruthConstantTrue},
		{"select case when (2=1) then 1 else 3 end", false, false, TruthConstantFalse},
	} {
		for i := 0; i <= len(v.value); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk([]byte(v.value[:i]))
			w.FeedChunk([]byte(v.value[i:]))
			w.Finish()
			c, ok := w.EffectiveProjectedChoice()
			if !ok || c.Nested != v.nested || c.ScalarInput != v.input || c.Truth != v.truth || c.GuardStart <= c.RawStart || c.GuardEnd >= c.RawEnd {
				t.Fatalf("%s split=%d %+v ok=%v comps=%+v", v.value, i, c, ok, w.EffectiveComposites())
			}
		}
	}
	for _, s := range []string{
		"select case when (true) then 1 else 3 end",
		"select case when (a=1) then 1 else 3 end",
		"select case when (select 14)=14 then 1 else 3",
		"select case when (select 14)=14 then 1 else 3 end more",
		"select case when (select 14)=14 then doIt() else 3 end",
	} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.EffectiveProjectedChoice(); ok {
			t.Errorf("incomplete guard %s", s)
		}
	}
	w.Scan([]byte("when(5)"), DefaultConfig())
	if len(w.EffectiveComposites()) != 1 || w.EffectiveComposites()[0].Kind != CompFunctionCall {
		t.Fatal("ordinary call lost")
	}
}
