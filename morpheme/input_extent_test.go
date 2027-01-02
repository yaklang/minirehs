package morpheme

import "testing"

func TestInputExtent(t *testing.T) {
	check := func(w *Workspace, n uint32, done bool) {
		t.Helper()
		if got, sealed := w.InputExtent(); got != n || sealed != done {
			t.Fatalf("extent = %d %v, want %d %v", got, sealed, n, done)
		}
	}
	check(nil, 0, false)
	w := NewWorkspace()
	w.Reset(DefaultConfig())
	check(w, 0, false)
	w.FeedChunk([]byte("a%"))
	check(w, 2, false)
	w.FeedChunk([]byte("20b"))
	check(w, 5, false)
	w.Finish()
	check(w, 5, true)
	w.Reset(DefaultConfig())
	check(w, 0, false)
	w.ReduceField([]byte("é"), ModeForm, FieldRequest{})
	check(w, 2, true)
	w.ReduceField(nil, ModePayload, FieldRequest{})
	check(w, 0, true)
	cfg := DefaultConfig()
	cfg.Budget.MaxInputBytes = 3
	w.Reset(cfg)
	w.FeedChunk([]byte("012345"))
	w.Finish()
	if n, sealed := w.InputExtent(); !sealed || n > 3 || !w.Status.IsIncomplete() {
		t.Fatalf("overflow = %d %v %v", n, sealed, w.Status)
	}
}
