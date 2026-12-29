package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestPercentContinuation(t *testing.T) {
	m, err := CompileLiteralMask([]LiteralBit{{0, "blue ice"}, {1, "a%b"}, {2, "%00"}, {3, "b+"}, {4, "A\x00b"}, {5, "ice!"}, {6, "3b"}, {7, "+ "}, {8, "%2"}, {9, "%%"}, {10, "%"}})
	if err != nil {
		t.Fatal(err)
	}
	strict := CompilePercentPlan(PercentOptions{RequireUTF8: true, PlusAsSpace: true})
	keep := CompilePercentPlan(PercentOptions{PlusAsSpace: true, AllowMalformed: true, PreserveEscapedNUL: true})
	b := NewBuilder()
	if b.ObservePercentContinuation(keep, 96, m) == nil {
		t.Fatal("undeclared source plan")
	}
	if err = b.ObserveJSONMasks(128, m); err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePercentMasks(strict, 128, m); err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePercentContinuation(keep, 96, m); err != nil {
		t.Fatal(err)
	}
	if b.ObservePercentContinuation(keep, 128, m) == nil || b.ObservePercentContinuation(strict, 96, m) == nil {
		t.Fatal("conflicting continuation")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	scan, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scan.Close()
	cases := []string{"blue+ice", "blue+ice%21", "a%%62", "a%00b", "blue%2520ice", "blue%2\\u0030ice", "bl\\u0075e%2520ice", "%2B%21%", "%2521%25", "a%2", "b%2b%00", "%00%2561", "a%25b%G", "a%2\\u0030", "%2\\\\%2%32b", "x%Z%3263b", "%2B%00%252B%20", "%FF%2525", "%2542%2500%25", "%25%25%25", "a%00b%2B", "%2525a\\u0025%20ice%21", "a%b%2520%25", "plain"}
	rng := rand.New(rand.NewSource(843))
	words := []string{"b", "ice", "blue", "%", "%2", "%21", "%25", "%42", "%00", "%a", "%ff", "%2b", "%B", " ", "+", "a", "%20", "\\u0025", "\\n", "\\", "!", "b+", "\x00", "\xff", "%2525", "%2520", "%2%", "3", "2", "0", "%2521"}
	for i := 0; i < 1600; i++ {
		s := strings.Repeat("x", rng.Intn(78))
		for j := rng.Intn(15) + 1; j > 0; j-- {
			s += words[rng.Intn(len(words))]
		}
		cases = append(cases, s)
	}
	specs := []ViewSpec{{Kind: ViewRaw}, {Kind: ViewJSON}, {Kind: ViewJSON, JSONStrict: true}, {Kind: ViewPercent, Percent: strict}, {Kind: ViewPercent, Percent: keep}}
	for _, mode := range []bool{true, false} {
		n := 0
		err = scan.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: mode, MaxDecodeBytes: 128, CollectMorphology: true}, RegionLimits{}, func(o RegionOutput) {
			i := o.Index()
			n++
			for _, v := range specs {
				raw := []byte(cases[i])
				data, ok := raw, len(raw) <= 96
				var buf, dec [256]byte
				if ok {
					switch v.Kind {
					case ViewPercent:
						data, ok = v.Percent.Decode(buf[:0], raw, nil)
					case ViewJSON:
						data, _, ok = decodeJSONStringBody(raw, buf[:0], v.JSONStrict)
					}
					ok = ok && len(data) > 0
				}
				var want uint64
				if ok {
					want, _ = m.Matches(data)
					if child, valid := keep.Decode(dec[:0], data, nil); valid && len(child) < len(data) {
						x, _ := m.Matches(child)
						want |= x
					}
				}
				got, ready := keep.ContinuationTerms(o, v, m)
				if ok != ready || ready && want != got {
					t.Fatalf("sample=%d %q kind=%d relaxed=%v got=%x,%t want=%x,%t", i, raw, v.Kind, v.Percent == keep, got, ready, want, ok)
				}
			}
			if _, ready := strict.ContinuationTerms(o, specs[0], m); ready {
				t.Fatal("wrong policy")
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range cases {
			if _, e := scan.Push(i, []byte(s)); e != nil {
				t.Fatal(e)
			}
		}
		if _, err = scan.Finish(); err != nil || n != len(cases) {
			t.Fatal(err, n)
		}
	}
}
