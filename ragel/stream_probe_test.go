//go:build cgo

package ragel

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs"
)

func TestStarterProbeExtent(t *testing.T) {
	for _, tc := range []struct {
		re      string
		bounded bool
	}{
		{`&[a-z0-9_.-]{1,16};&[a-z0-9_.-]{1,16};`, true},
		{`[?!][a-z0-9_]+=z`, true},
		{`[?!][a-z?!_]+=z`, false},
		{`[ab]{1,7}c`, false},
		{`[ab]{1,6}c`, true},
	} {
		gp, _, ok := compileGlushkovPattern(tc.re, minirehs.FlagCaseless, 0)
		if !ok || gp.hasZW || gp.boundedRestarts() != tc.bounded {
			t.Errorf("restart bound for %s, compiled=%v", tc.re, ok)
		}
	}
}

func TestStarterProbeFoldedAndPartial(t *testing.T) {
	b := NewBuilder()
	hits := b.Slot("pair")
	b.RuleCount(hits, 1, b.Re(`&[a-z0-9_.-]{1,16};&[a-z0-9_.-]{1,16};`, minirehs.FlagCaseless))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	rows, roots, limits := starterProbes(&p.machines[0])
	if len(roots) != 1 || roots[0] < probeFirst || limits[0] <= 16 || len(rows) > probeMaxRows {
		t.Fatalf("inactive probe or row budget exceeded: %v %v %d", roots, limits, len(rows))
	}
	probe := func(s string) byte {
		state := roots[0]
		for i := 0; i < len(s) && state >= probeFirst; i++ {
			state = rows[state-probeFirst][s[i]]
		}
		return state
	}
	pair := "&" + strings.Repeat("k", 16) + ";&" + strings.Repeat("s", 16)
	if probe(pair+"x") != 0 || probe(pair) == 0 || probe(pair+";") != probeFallback || probe("&K;&ſ;") != probeFallback {
		t.Fatal("inconclusive or accepting prefix was rejected, or a dead prefix was kept")
	}
	q := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	for _, text := range []string{pair + ";", pair + "x", pair + ";&K;&ſ;", "&ſ;&K;", "%26K%3b%26ſ%3b", "%2526k%253b%2526s%253b", "&\xe2\x84;&xx;"} {
		raw := []byte("a long enough prefix " + text)
		for n := 20; n <= len(raw); n++ {
			if _, err := p.ScanStream(raw[:n], 0, contentOptions(), got); err != nil {
				t.Fatal(err)
			}
			if _, err := q.ScanStream(raw[:n], 0, contentOptions(), want); err != nil {
				t.Fatal(err)
			}
			if got.Slot(hits) != want.Slot(hits) {
				t.Fatalf("input=%q got %v, want %v", raw[:n], got.Slot(hits), want.Slot(hits))
			}
		}
	}
}
