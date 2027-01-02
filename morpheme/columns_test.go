package morpheme

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestColumnLayout(t *testing.T) {
	w := NewWorkspace()
	for _, mode := range []InputMode{ModePayload, ModeQuery, ModeForm, ModeJSON} {
		cfg := DefaultConfig()
		cfg.Mode = mode
		cfg.DeclaredOnly = mode != ModePayload
		encode := func(s string) string {
			switch mode {
			case ModeQuery, ModeForm:
				return url.QueryEscape(s)
			case ModeJSON:
				b, _ := json.Marshal(s)
				return string(b[1 : len(b)-1])
			default:
				return s
			}
		}
		pre, mid, post := encode("  FIRST\tx/y-v12 .stem\r\n\n"), encode("next\t  .leaf"), encode("\n")
		b := []byte(pre + mid + post)
		for j := 0; j <= len(b); j++ {
			w.Reset(cfg)
			w.ObserveColumns()
			w.FeedChunk(b[:j])
			w.FeedChunk(b[j:])
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			s := w.CompleteColumns()
			if s == nil || s.Len() != 2 || len(s.Row(0)) != 3 || len(s.Row(1)) != 2 {
				t.Fatalf("mode=%d split=%d status=%v", mode, j, w.Status)
			}
			a, z := s.Row(0), s.Row(1)
			if !a[0].IsName() || !a[0].IsFold("first") || !a[1].VersionOf("x/y-v") || a[1].VersionOf("x/y-v1more") ||
				!a[2].MarkedName('.') || !z[0].IsFold("next") || !z[1].MarkedName('.') || int(z[0].RawStart) != len(pre) || int(z[1].RawEnd) != len(pre)+len(mid) {
				t.Fatalf("grammar at %d/%d", mode, j)
			}
			if j > 0 && j < len(b) {
				w.Reset(cfg)
				w.ObserveColumns()
				w.FeedChunk(b[:j])
				w.InsertTransportBoundary()
				w.FeedChunk(b[j:])
				w.Finish()
				if w.CompleteColumns() != nil {
					t.Errorf("field crossing %d/%d", mode, j)
				}
			}
		}
	}
}
func TestIncompleteColumns(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"a\rb", "a\r", "a\x00b", "head \xff", "~~~\na .b\n~~~", strings.Repeat("w ", MaxGrammarIslands+1), strings.Repeat("w\n", MaxExprStackDepth+1), strings.Repeat("w", MaxVerifySpanBytes+1)} {
		w.Reset(DefaultConfig())
		w.ObserveColumns()
		w.FeedChunk([]byte(s))
		w.Finish()
		if w.CompleteColumns() != nil {
			t.Errorf("unexpected layout for %q", s)
		}
	}
	w.Scan([]byte("a b"), DefaultConfig())
	if w.CompleteColumns() != nil {
		t.Error("opt-in survived reset")
	}
	cfg := DefaultConfig()
	cfg.Budget.MaxAtoms = 1
	w.Reset(cfg)
	w.ObserveColumns()
	w.FeedChunk([]byte("a b c"))
	w.Finish()
	if !w.Status.HasOverflow() || w.CompleteColumns() != nil {
		t.Error("partial layout escaped budget")
	}
}

func TestColumnTermsAndVersions(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []struct {
		s    string
		mark byte
		want bool
	}{
		{".blue.r2", '.', true}, {".a-b.z", '.', true}, {".a..z", '.', false},
		{".blue.", '.', false}, {"..blue", '.', false}, {".a-.", '.', false},
		{"/abc/f-1", '/', true}, {"/abc/w.z", '/', false}, {"/a//z", '/', false},
		{"ab/cd", '/', false}, {"/a/..", '/', false},
	} {
		w.Reset(DefaultConfig())
		w.ObserveColumns()
		w.FeedChunk([]byte(v.s + " AAA-X12 aaa-x12 abc/def\n"))
		w.Finish()
		r := w.CompleteColumns()
		if r == nil || r.Len() != 1 || len(r.Row(0)) != 4 {
			t.Fatalf("lost %q", v.s)
		}
		x := r.Row(0)
		if x[0].MarkedSequence(v.mark) != v.want || !x[1].SameFold(&x[2]) || x[1].SameFold(&x[3]) ||
			!x[3].NamePair('/') || x[2].NamePair('/') || !x[1].VersionOf("aaa-x") || x[1].VersionOf("aaa-x1") {
			t.Errorf("unexpected classification for %q", v.s)
		}
	}
}
