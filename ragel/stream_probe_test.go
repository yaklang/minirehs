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

func TestStarterUnionFallback(t *testing.T) {
	// Two probes with a common first pair, and an uncompiled rule whose
	// second byte differs. Exercise the highest byte-sized probe ID.
	var cm compiledMachine
	probes := make([][256]byte, probeMaxRows)
	for b := range 256 {
		probes[0][b], probes[1][b] = 64, 128
	}
	probes[64-probeFirst]['k'], probes[128-probeFirst]['k'] = 191, 255
	probes[191-probeFirst][':'], probes[255-probeFirst]['='] = probeFallback, probeFallback
	for b := range 256 {
		for i, c := range []byte{'k', 'k', 0xff} {
			tr := starterTrigger{gIdx: uint16(i), canAccept1: b == 0}
			tr.nextValid[c>>6] = uint64(1) << (c & 63)
			cm.starters[b] = append(cm.starters[b], tr)
		}
	}
	cm.compileStarterPairs()
	rows, front := unionStarterProbes(&cm, probes, []byte{2, 3, 0})
	if len(rows) != probeMaxRows || front[0] != probeFallback || front[255] != probeFallback || front[1] < probeFirst {
		t.Fatalf("bad union budgets or accepting starts: %d, %d/%d/%d", len(rows), front[0], front[255], front[1])
	}
	for b, state := range front {
		for _, tail := range []string{"k", "k:", "k=", "k!", "\xff", "z"} {
			s := state
			for j := 0; j < len(tail) && s >= probeFirst; j++ {
				s = rows[s-probeFirst][tail[j]]
			}
			possible := state == probeFallback || (tail != "k!" && tail != "z")
			if (s != 0) != possible {
				t.Fatalf("lead %d tail %q unexpected state %d", b, tail, s)
			}
		}
	}
}

// A literal zero can acquire an x in a subsequent decoding stage.
// It contributes the same lead as %30, retaining earlier lead classes.
func TestQueuedLeadAcrossLiteralZero(t *testing.T) {
	x := newProductPrefixTest(t)
	if !x.stream.hasC99Fast() {
		t.Skip("native scanner unavailable")
	}
	for _, pre := range []string{"%2Bwords", "%2Akey", "%09label"} {
		lead := func(zero string) uint8 {
			x.check(t, []byte(pre+zero+strings.Repeat("z", 48)), 0, x.modes[1])
			return uint8(x.fast.cgo.raw.sd.q1_may_decode)
		}
		literal, escaped := lead("0"), lead("%30")
		if literal != escaped || escaped == 0 {
			t.Fatalf("%s: lead classes after literal zero %d, escaped zero %d", pre, literal, escaped)
		}
	}
}

// Move each fragment across the boundary between two full prefix blocks.
// A literal can affect a later queue even if it leaves the final bytes alone.
func TestLateDecodePrefixState(t *testing.T) {
	x := newProductPrefixTest(t)
	if !x.stream.hasC99Fast() {
		t.Skip("native scanner unavailable")
	}
	suffix := "%41" + strings.Repeat("b", 48)
	for _, part := range []string{"AZ", "0", "*", "0\t", "+", " +", "Ł", "雪", "🍊", "<ab", "<a>b<c", "<a+b", "<a\nb"} {
		// The short prefix uses scalar emission. Padding adds no lead.
		x.check(t, []byte(part+suffix), 0, x.modes[1])
		lead := x.fast.cgo.raw.sd.q1_may_decode
		for start := 0; start < 16; start++ {
			prefix := strings.Repeat("m", start) + part + strings.Repeat("z", 32-start-len(part))
			x.check(t, []byte(prefix+suffix), 0, x.modes[1])
			got, age := &x.fast.cgo.raw.sd, x.slow.sd.s0.tagOpenAge
			if got.forked == 0 || got.q1_may_decode != lead || int(got.s0_tag_age) != age {
				t.Fatalf("fragment %q at %d: lead %d age %d, want lead %d age %d",
					part, start, got.q1_may_decode, got.s0_tag_age, lead, age)
			}
		}
	}
}
