package morpheme

import "testing"

func TestWholeWordApplication(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"scan a.test", "scan 0.5.10.255", "scan -x 4 10.2.3.4", "scan%20-aB-%20demo://alpha-qa.example/a", "scan+alpha.example"} {
		s := []byte(v)
		for i := 0; i <= len(s); i++ {
			cfg := DefaultConfig()
			cfg.DeclaredOnly = true
			cfg.Mode = ModeQuery
			w.Reset(cfg)
			w.FeedChunk(s[:i])
			w.FeedChunk(s[i:])
			w.InsertTransportBoundary()
			w.Finish()
			x, ok := w.EffectiveWordApplication()
			if !ok || !x.HeadIs("scan") || x.HeadIs("Scan") || x.RawStart != 0 || x.RawEnd != uint32(len(s)) || x.Qualified == x.Octets {
				t.Fatalf("split %q %d: %+v, status %v", v, i, x, w.Status)
			}
			if x.HasScheme() && (!x.SchemeIs("demo") || !x.PrefixIs("aB") || !x.Dash || !x.Path) {
				t.Fatalf("lost prefix %+v", x)
			}
		}
	}
}
func TestWordApplicationHasNoLooseEdges(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"10.0.0.1", "name.test", "scan 0.0.1", "scan 1.2.3.4.5", "scan 1.02.3.4", "scan 256.0.0.0", "scan 0..0.0", "scan 0.0.0.", "scan -1.0.0.1", "scan 1.2.3.4xxx", "scan=app.test", "scan app.test notes", "scan a .test", "scan a.test.", "scan a.test#note", "scan image_001.png", "scan -x 0 a.test", "scan\na.test", "scan -", "scan -v", "scan test:/a.b", "scan 1.2.3.4;"} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.EffectiveWordApplication(); ok {
			t.Errorf("accepted %q", s)
		}
	}
	for _, pair := range [][2]string{{"scan ", "a.test"}, {"scan a.test", "text"}, {"note", "scan a.test"}} {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte(pair[0]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(pair[1]))
		w.Finish()
		if _, ok := w.EffectiveWordApplication(); ok {
			t.Errorf("cross-field %v", pair)
		}
	}
}

func TestVersionedTail(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"job-r3.4.5.abc.def", "item2.3.4.data", "foo-x3.255.0.meta"} {
		for i := 0; i <= len(v); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk([]byte(v[:i]))
			w.FeedChunk([]byte(v[i:]))
			w.Finish()
			if suffix := w.VersionedTail(); len(suffix) == 0 || int(suffix[len(suffix)-1].RawEnd) != len(v) {
				t.Fatalf("%s split=%d", v, i)
			}
		}
	}
	for _, v := range []string{"job-r2..3.4.abc", "job-r2.03.4.abc", "job-r2.3..abc", "job-r2.3.4abc", "job-r2.3.4. abc", "job-r2.3.4.abc.", "job-r2.3.4.abc%2Edef", "job-r2.3.4.abc;run", "../job-r2.3.4.abc"} {
		w.Scan([]byte(v), DefaultConfig())
		if w.VersionedTail() != nil {
			t.Errorf("unverified version %s", v)
		}
	}
}
