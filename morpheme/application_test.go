package morpheme

import (
	"strings"
	"testing"
)

func TestStatementCallOwnership(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"x=3; Emit ('note');y", "x=-abc;EMIT(\"note\") ;x", "x%3Bemit%28%27note%27%29%3Bz"} {
		raw := []byte(v)
		for i := 0; i <= len(raw); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			w.Finish()
			r := w.EffectiveStatementCalls()
			if len(r) != 1 || !r[0].Named("emit") || !r[0].ArgumentIs("note") || r[0].ArgumentIs("Note") || int(r[0].RawEnd) != len(raw)-1 || r[0].RawStart != uint32(strings.IndexAny(v, ";%")) {
				t.Fatalf("split %d %q: %v", i, v, r)
			}
		}
	}
}
func TestStatementCallRequiresClosedOwner(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"a.emit('note');", ";emit('note')", ";emit('two names');", ";emit('9a');", ";emit('');", ";emit('abc','note');", ";emit('abc'];", ";emit(upper('abc'));", ";emit('a\\b');", ";emit/*a*/('abc');", ";emit('" + strings.Repeat("a", MaxVerifySpanBytes+1) + "');", ";emit('abc')+3;", ";emit('abc'));"} {
		w.Scan([]byte(v), DefaultConfig())
		if got := w.EffectiveStatementCalls(); len(got) != 0 {
			t.Errorf("detached %q: %v", v, got)
		}
	}
	s := []byte(";emit('name');")
	for i := 1; i < len(s); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk(s[:i])
		w.InsertTransportBoundary()
		w.FeedChunk(s[i:])
		w.Finish()
		if len(w.EffectiveStatementCalls()) != 0 {
			t.Fatalf("joined at field split %d", i)
		}
	}
}
