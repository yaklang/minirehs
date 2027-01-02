package morpheme

import (
	"reflect"
	"strings"
	"testing"
)

func TestProjectionContinuity(t *testing.T) {
	cfg := DefaultConfig()
	w := NewWorkspace()
	for _, v := range []string{"18) UNION SELECT region,city FROM places--", "滞留 ＳＥＬＥＣＴ * FROM records WHERE k=2", "ſelect 12,9--", "SELECT * from cars WHERE cost=82", "2) UNION SELECT id,name FROM shop.items WHERE active=current()--"} {
		raw := []byte(v)
		w.Scan(raw, cfg)
		got := append([]Projection(nil), w.EffectiveProjections()...)
		if len(got) != 1 || got[0].RawEnd != uint32(len(raw)) || !got[0].Source && !got[0].List {
			t.Errorf("incomplete %s %+v", v, got)
			continue
		}
		for i := 0; i <= len(raw); i++ {
			w.Reset(cfg)
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			w.Finish()
			if !reflect.DeepEqual(w.EffectiveProjections(), got) {
				t.Fatalf("%s split %d: %+v want %+v", v, i, w.EffectiveProjections(), got)
			}
		}
	}
}

func TestProjectionBoundaries(t *testing.T) {
	w := NewWorkspace()
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("8) union"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("select *"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("from values --"))
	w.Finish()
	p := w.EffectiveProjections()
	if len(p) != 1 || p[0].Source || p[0].Connector || p[0].Terminated || p[0].FieldID == 0 {
		t.Errorf("cross-field join %+v", p)
	}
	for _, s := range []string{"select * from", "select x,", "select name from t where a="} {
		w.Scan([]byte(s), DefaultConfig())
		p = w.EffectiveProjections()
		if len(p) != 1 || p[0].Predicate || p[0].List || int(p[0].RawEnd) >= len(s) {
			t.Errorf("incomplete %q %+v", s, p)
		}
	}
	const tail = "select a,b from places where x=7"
	s := strings.Repeat("note ", 4400) + tail + strings.Repeat(" note", 2700)
	w.Scan([]byte(s), DefaultConfig())
	p = w.EffectiveProjections()
	if len(p) != 1 || s[p[0].RawStart:p[0].RawEnd] != tail || !p[0].Predicate || !p[0].Source || !p[0].List {
		t.Errorf("wrong local span %+v", p)
	}
}

func TestLiteralProjection(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	for _, s := range []string{"select sample(72,105)", "select SAMPLE(72)||SAMPLE(105)", "select X'4869'"} {
		for i := 0; i <= len(s); i++ {
			w.Reset(cfg)
			w.FeedChunk([]byte(s[:i]))
			w.FeedChunk([]byte(s[i:]))
			w.Finish()
			x := w.EffectiveProjections()
			if len(x) != 1 || x[0].Constants != 2 || int(x[0].RawEnd) != len(s) || !(x[0].Octets && x[0].TargetNamed("x") || !x[0].Octets && x[0].TargetNamed("sample")) {
				t.Errorf("split %d %q: %+v", i, s, x)
				break
			}
		}
	}
	for _, s := range []string{"select f(42,", "select f(65,66,)", "select f(1,66)", "select f(2400,66)", "select f(44,-32)", "select f(44,1.1)", "select f(44,2+65)", "select f(44)||g(65)", "select f(44] + f(65)", "select x'123'", "select x'4869", "select x'41\\6262'", "select x '4869'", "select x'01ff'", "select x'4Z6a'", "select f(65,66]"} {
		w.Scan([]byte(s), cfg)
		for _, p := range w.EffectiveProjections() {
			if p.Constants > 1 {
				t.Errorf("invented series %q %+v", s, p)
			}
		}
	}
	w.Reset(cfg)
	w.FeedChunk([]byte("select f(65)"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("||f(66)"))
	w.Finish()
	for _, p := range w.EffectiveProjections() {
		if p.Constants > 1 {
			t.Fatal("cross-field series")
		}
	}
}

func TestFormattingBoundaries(t *testing.T) {
	w := NewWorkspace()
	for _, data := range []string{"se\blect * from desks", "s\x1b[31melect id from customers", "\x1b[0mselect a,b from db", "\u009b2Kselect color from tools"} {
		b := []byte(data)
		for i := 0; i <= len(b); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(b[:i])
			w.FeedChunk(b[i:])
			w.Finish()
			got := w.EffectiveProjections()
			if len(got) != 1 || !got[0].Source || got[0].Transform&TransformControl == 0 || int(got[0].RawEnd) != len(b) {
				t.Fatalf("split %d %q %+v", i, data, got)
			}
		}
	}
	for _, v := range []string{"se\x1b\nlect * from x", "se\x1b[00 0mlect * from x", "se\x1b[" + strings.Repeat("7", MaxCarryBytes) + "mlect * from x", "se\x1b[31"} {
		w.Scan([]byte(v), DefaultConfig())
		if len(w.EffectiveProjections()) > 0 {
			t.Errorf("malformed control %q", v)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("se\x1b[2"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("Jlect * from x"))
	w.Finish()
	if len(w.EffectiveProjections()) != 0 {
		t.Fatal("presentation state crossed field")
	}
}

func TestProjectionKeepsOperandOwnership(t *testing.T) {
	w := NewWorkspace()
	for _, expr := range []string{"select 23 /* keep */ union select 5", "select 51,31 union select 8"} {
		w.Scan([]byte(expr), DefaultConfig())
		x := w.EffectiveProjections()
		if len(x) != 2 || !x[1].Connector || x[1].Edge != AtomNone || int(x[1].RawStart) != strings.Index(expr, "union") {
			t.Errorf("left target was reused: %q %+v", expr, x)
		}
	}
	w.Scan([]byte("23/**/union select 5"), DefaultConfig())
	x := w.EffectiveProjections()
	if len(x) != 1 || x[0].Edge != AtomInteger || !x[0].InlineComment || x[0].RawStart != 0 {
		t.Fatalf("missing external edge: %+v", x)
	}
	for _, s := range []string{"select f(72,105)+f(name)", "select f(66)||f(70)||", "select f(65)||f(66)+cost", "select x'4142'||entry"} {
		for j := 0; j <= len(s); j++ {
			w.Reset(DefaultConfig())
			w.FeedChunk([]byte(s[:j]))
			w.FeedChunk([]byte(s[j:]))
			w.Finish()
			p := w.EffectiveProjections()
			if len(p) != 1 || p[0].Constants != 0 || p[0].Calls != 0 || p[0].Octets {
				t.Fatalf("incomplete series %q at %d: %+v", s, j, p)
			}
		}
	}
}

func TestProjectionCallInList(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"select stamp(),a,b", "select null,stamp(),null", "select a,stamp() from items", "select a,stamp()--", "select a(),b(),c()"} {
		b := []byte(s)
		for i := 0; i <= len(b); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(b[:i])
			w.FeedChunk(b[i:])
			w.Finish()
			p := w.EffectiveProjections()
			if len(p) != 1 || !p[0].List || p[0].Constants != 0 || p[0].Calls != 0 || int(p[0].RawEnd) != len(b) {
				t.Fatalf("split %d %q: %+v", i, s, p)
			}
		}
	}
	for _, s := range []string{"select a,stamp(", "select a,7()", "select a,null()", "select a,b()()", "select a,stamp(,)", "select a,f(71,)", "select a,stamp( --", "select a,b(]"} {
		w.Scan([]byte(s), DefaultConfig())
		for _, p := range w.EffectiveProjections() {
			if int(p.RawEnd) == len(s) {
				t.Errorf("accepted unterminated item %q", s)
			}
		}
	}
}
