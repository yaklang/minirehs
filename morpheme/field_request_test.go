package morpheme

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func TestFieldViewSelection(t *testing.T) {
	var st ragel.StreamStats
	st.BytesTotal = 100
	check := func(mode InputMode, hyp, lang, single, early bool) {
		t.Helper()
		a, b := SelectFieldViews(mode, 100, &st, hyp, lang)
		if a != single || b != early {
			t.Fatalf("mode %v: %v,%v", mode, a, b)
		}
	}
	check(ModeJSON, false, false, true, false)
	check(ModeQuery, false, false, true, false)
	check(ModeHTTPField, false, false, true, false)
	check(ModePayload, false, false, false, false)
	st.HasDecoded = true
	st.URLEncBytes = 3
	st.RawByteMask[0] = 1 << '%'
	check(ModeQuery, false, false, false, true)
	check(ModeForm, false, true, false, false)
	check(ModeJSON, false, false, true, false)
	check(ModeJSON, true, false, false, false)
	st.Backslashes = 1
	check(ModeJSON, false, false, false, true)
	st.HighBytes = 1
	check(ModeJSON, false, false, false, false)
	check(ModeForm, false, false, false, false)
	if StatsProveLimits(8, ModeJSON, &st) || StatsProveLimits(1, ModeQuery, nil) {
		t.Fatal("borrowed a different track")
	}
	if a, b := SelectFieldViews(ModeJSON, 99, &st, false, false); a || b {
		t.Fatal("partial view")
	}
}

func TestFieldRequestWholeAndIncremental(t *testing.T) {
	full, parts := NewWorkspace(), NewWorkspace()
	for _, mode := range []InputMode{ModeHTTPField, ModeJSON, ModeQuery, ModePayload, ModeForm} {
		for _, input := range []string{"Green tea 55", "Green+Tea%20中", "notes\\tTable\\u00201", "name=item&qty=5"} {
			raw := []byte(input)
			full.ReduceField(raw, mode, FieldRequest{})
			cfg := DefaultConfig()
			cfg.Mode = mode
			cfg.DeclaredOnly = mode != ModePayload
			cfg.StopOnOverflow = true
			parts.Reset(cfg)
			parts.FeedChunk(raw)
			if cfg.DeclaredOnly {
				parts.InsertTransportBoundary()
			}
			parts.Finish()
			if !sameFieldProjection(full, parts) {
				t.Fatalf("mode %v: %q", mode, input)
			}
		}
	}
}
