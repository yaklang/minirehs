package morpheme

import (
	"net/url"
	"testing"
)

func TestEscapedOperandOwnership(t *testing.T) {
	w := NewWorkspace()
	const value = "size%20%EF%BC%91"
	const line = "Read /page?name="
	const tail = " V/1.1\r\nPeer: label.test\r\n\r\n"
	for _, outer := range []bool{false, true} {
		before, operand, after := line, url.QueryEscape(value), tail
		cfg := DefaultConfig()
		if outer {
			before, operand, after = url.QueryEscape(before), url.QueryEscape(operand), url.QueryEscape(after)
			cfg.Mode, cfg.DeclaredOnly = ModeForm, true
		}
		raw := []byte(before + operand + after)
		w.Scan(raw, cfg)
		base := w.ProjectVector()
		for i := 0; i <= len(raw); i++ {
			w.Reset(cfg)
			w.ObserveEscapedOperand()
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			w.Finish()
			r, v, ok := w.EscapedSection()
			if !ok || r.Len() != 3 || !v.Nested || string(v.Bytes) != value ||
				int(v.RawStart) != len(before) || int(v.RawEnd) != len(before)+len(operand) ||
				v.Transform&TransformURLPercent == 0 || base != w.ProjectVector() {
				t.Fatalf("outer=%v cut=%d section=%d operand=%+v status=%x", outer, i, r.Len(), v, w.Status)
			}
		}
	}
	w.Reset(DefaultConfig())
	w.ObserveEscapedOperand()
	w.FeedChunk([]byte(line + "value%2"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("0label" + tail))
	w.Finish()
	if _, _, ok := w.EscapedSection(); ok {
		t.Fatal("crossed a field")
	}
}
func TestEscapedOperandRejectsPartialTerm(t *testing.T) {
	w := NewWorkspace()
	for _, term := range []string{"plain", "a%2", "%XZvalue", "a%GG%20b", "a%00b", "a%20&n=value", "a%20b#c", "a%20b?u", "a%20b\nline"} {
		w.Reset(DefaultConfig())
		w.ObserveEscapedOperand()
		w.FeedChunk([]byte("Read /?key=" + term + " V/1.1\r\n\r\n"))
		w.Finish()
		if _, _, ok := w.EscapedSection(); ok {
			t.Errorf("accepted %q", term)
		}
	}
	cfg := DefaultConfig()
	cfg.Budget.MaxParallelCandidates = 1
	w.Reset(cfg)
	w.ObserveEscapedOperand()
	if !w.Status.HasOverflow() {
		t.Fatal("ignored candidate budget")
	}
}

func TestEscapedOperandLimits(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	buf := []byte("Read /?key=field%20name V/1.1\r\n\r\n")
	if n := testing.AllocsPerRun(50, func() {
		w.Reset(cfg)
		w.ObserveEscapedOperand()
		w.FeedChunk(buf)
		w.Finish()
		if _, _, ok := w.EscapedSection(); !ok {
			panic("missing assignment")
		}
	}); n != 0 {
		t.Errorf("unexpected allocation count %v", n)
	}
	w.Reset(cfg)
	w.FeedChunk(buf)
	w.Finish()
	if _, _, ok := w.EscapedSection(); ok {
		t.Fatal("stale observer after reset")
	}
	cfg.Budget.MaxDecodeBytes = 4
	w.Reset(cfg)
	w.ObserveEscapedOperand()
	w.FeedChunk(buf)
	w.Finish()
	if !w.Status.HasOverflow() || !w.Status.IsIncomplete() {
		t.Fatal("ignored byte limit")
	}
	if _, _, ok := w.EscapedSection(); ok {
		t.Fatal("truncated value accepted")
	}
}

func TestEscapedFormValueIsolation(t *testing.T) {
	w := NewWorkspace()
	for _, mode := range []InputMode{ModeForm, ModeQuery} {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = mode, true
		b := []byte(url.QueryEscape("%28blue+moon%29"))
		w.Scan(b, cfg)
		base := w.ProjectVector()
		for i := 0; i <= len(b); i++ {
			w.Reset(cfg)
			w.ObserveEscapedFormValue()
			w.FeedChunk(b[:i])
			w.FeedChunk(b[i:])
			w.Finish()
			v, ok := w.EscapedFormValue()
			if !ok || v.RawStart != 0 || int(v.RawEnd) != len(b) || string(v.Bytes) != "(blue moon)" ||
				v.Transform != TransformHypothesis|TransformFormPlus|TransformURLPercent || base != w.ProjectVector() {
				t.Fatalf("mode %d split %d invalid compact value %v status=%x", mode, i, ok, w.Status)
			}
			if _, _, ok := w.EscapedSection(); ok {
				t.Fatal("standalone value became an assignment")
			}
			if i == 0 || i == len(b) {
				continue
			}
			w.Reset(cfg)
			w.ObserveEscapedFormValue()
			w.FeedChunk(b[:i])
			w.InsertTransportBoundary()
			w.FeedChunk(b[i:])
			w.Finish()
			if _, ok := w.EscapedFormValue(); ok {
				t.Fatal("field split")
			}
		}
	}
}

func TestEscapedFormValueLimitsAndFraming(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly = ModeQuery, true
	read := func(b []byte) bool {
		w.Reset(cfg)
		w.ObserveEscapedFormValue()
		w.FeedChunk(b)
		w.InsertTransportBoundary()
		w.Finish()
		_, ok := w.EscapedFormValue()
		return ok
	}
	in := []byte(url.QueryEscape("%28tea+time%29"))
	if n := testing.AllocsPerRun(50, func() {
		if !read(in) {
			panic("missing compact value")
		}
	}); n != 0 {
		t.Errorf("unexpected allocations %v", n)
	}
	for _, s := range []string{"plain+label", "%28blue%29", "%28blue moon%29", "%2528blue+moon%29", "%28alpha+beta&more", "%28alpha+beta=1", "%28alpha+beta%", "%28alpha+beta%0", "%28alpha+beta%ZZ", "%28alpha+beta%00", "%28alpha+beta%0a"} {
		if read([]byte(url.QueryEscape(s))) {
			t.Errorf("accepted %q", s)
		}
	}
	w.Scan(in, cfg)
	if _, ok := w.EscapedFormValue(); ok {
		t.Fatal("stale value")
	}
	for _, mode := range []InputMode{ModeJSON, ModePayload, ModeHTTPField} {
		cfg.Mode = mode
		if read(in) {
			t.Errorf("unexpected second view for %v", mode)
		}
	}
	cfg.Mode = ModeForm
	cfg.Budget.MaxDecodeBytes = 4
	if read(in) || !w.Status.HasOverflow() {
		t.Error("expected a decoding budget limit")
	}
	cfg.Budget = DefaultConfig().Budget
	cfg.Budget.MaxDerivedViews = 0
	if read(in) || !w.Status.HasOverflow() {
		t.Error("expected a view limit")
	}
}
