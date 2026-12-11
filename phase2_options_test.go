package minirehs

import (
	"os"
	"testing"
)

// Scope switches to this test or benchmark invocation. Production reads them
// only while constructing immutable databases; no parallel tests change them.
func phase2Mode(t testing.TB, mode string) {
	t.Helper()
	a, f, s, h := teddyAVX2Enabled, nativeTriggerFusionEnabled, nativeSparseFollowEnabled, nativeLeanTablesEnabled
	t.Cleanup(func() {
		teddyAVX2Enabled, nativeTriggerFusionEnabled, nativeSparseFollowEnabled, nativeLeanTablesEnabled = a, f, s, h
	})
	switch mode {
	case "off", "avx2", "fusion", "sparse", "heap", "on":
	default:
		t.Fatalf("unknown phase2 mode %q", mode)
	}
	teddyAVX2Enabled = mode == "avx2" || mode == "on"
	nativeTriggerFusionEnabled = mode == "fusion" || mode == "on"
	nativeSparseFollowEnabled = mode == "sparse" || mode == "on"
	nativeLeanTablesEnabled = mode == "heap" || mode == "on"
}

func selectedPhase2Mode(t testing.TB) string {
	mode := os.Getenv("MINIREHS_PHASE2_MODE")
	if mode == "" {
		mode = "on"
	}
	phase2Mode(t, mode)
	return mode
}
