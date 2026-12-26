package ragel

import (
	"strings"
	"testing"
)

// Materialize the original subset construction independently of the
// optimizer. This is also the reference for the small compiler benchmarks.
func classifierReference(states []*asciiSubset) *ASCIIClassifier {
	m := &ASCIIClassifier{next: make([][256]uint16, len(states)+1), output: make([]uint64, len(states)+1)}
	for i, s := range states {
		m.output[i+1] = s.output
		for c, dst := range s.next {
			if dst != DeadDFAState {
				m.next[i+1][c] = uint16(dst) + 1
			}
		}
	}
	return m
}

func classifierReferenceScan(m *ASCIIClassifier, data []byte) uint64 {
	if m == nil || len(m.next) < 2 {
		return 0
	}
	state := uint16(1)
	for _, c := range data {
		state = m.next[state][c]
		if state == 0 {
			return 0
		}
	}
	return m.output[state]
}

var classifierPlanCases = []struct {
	name    string
	exprs   []string
	samples []string
}{
	{"numbers", []string{"[+-]?[0-9]+", "-?[0-9]+[.][0-9]{1,8}"}, []string{
		"74", "123456", "20261226", "-9123.240", "+12345678901", "1623704000000", "12345678901234567890",
	}},
	{"hex", []string{"[0-9a-fA-F]+", "[a-fA-F]+"}, []string{
		strings.Repeat("abCDeF49", 4), strings.Repeat("aB", 20), strings.Repeat("12d4ABcf", 8),
	}},
	{"groups", []string{"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"}, []string{
		"abcdef99-1234-4321-aaaa-000000000001", "abcdef99-1234-4321-aaaa-00000000000z",
	}},
	{"labels", []string{
		"[a-zA-Z0-9_.]{24,}-[0-9]{10}-1[.][a-zA-Z0-9_.-]+",
		"[a-zA-Z0-9_.:|#$*-]*[.][.][a-zA-Z0-9_.:|#$*-]*",
		"[a-zA-Z0-9_.:|#$-]*--[a-zA-Z0-9_.:|#$-]*",
		"(?:[a-zA-Z0-9_:.-]|[$][A-Za-z_])+",
		"(?i:bird|desk:|fern:|leaf:)[a-zA-Z0-9_.:|#-]*",
	}, []string{
		strings.Repeat("elm.city", 6) + "-2026122600-1.green", strings.Repeat("a17:sun.$day.", 14),
		strings.Repeat("green..hill", 36), strings.Repeat("autumn.9", 128),
	}},
	{"reject", []string{"[0-9a-fA-F]+", "[a-fA-F]+"}, []string{
		"hello there", "a/very/long/path", "garden.1023", "tree house", "3.4.257.11",
	}},
	{"suffix", []string{"", "(?:red|green|blue|gold)/zone", "(?:red/zone|blue/zone|green/zone|gold/zone)", "[a-z]+/[a-z]+"}, []string{
		"red/zone", "gold/zone", "blue/path", "green/zone", "gold/zone-2", "",
	}},
}

func TestClassifierPlanEquivalence(t *testing.T) {
	for _, tc := range classifierPlanCases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := classifierSubsets(tc.exprs, 1024)
			if err != nil {
				t.Fatal(err)
			}
			want, got := classifierReference(raw), compileClassifier(raw)
			// Propagate the quotient from the start. Check outputs and the
			// distinction between a dead edge and a live, unaccepted prefix.
			image := make([]uint16, len(want.next))
			image[1] = 1
			for i, row := range want.next {
				q := image[i]
				if (i == 0) != (q == 0) || got.output[q] != want.output[i] {
					t.Fatalf("output or liveness changed at state %d", i)
				}
				for c, dst := range row {
					actual := got.next[q][c]
					if (dst == 0) != (actual == 0) || image[dst] != 0 && image[dst] != actual {
						t.Fatalf("inconsistent transition at state %d byte %d", i, c)
					}
					image[dst] = actual
				}
			}
			if tc.name == "suffix" {
				if len(got.next) >= len(want.next) {
					t.Fatal("equivalent suffix states survived")
				}
				if _, err := CompileASCIIClassifier(tc.exprs, len(raw)-1); err == nil {
					t.Fatal("state budget applied after minimization")
				}
			}
			if (tc.name == "groups" || tc.name == "numbers" || tc.name == "hex" || tc.name == "labels") && got.blocks == nil {
				t.Fatal("missing compact whole-field plan")
			}
			base, extra := 0, 0
			if p := got.blocks; p != nil {
				base, extra = p.base, classifierBlockHeader+len(p.code)+2*len(p.next)
				if extra > 64<<10 || extra > min(len(got.next)*128, 16<<10) && extra > (len(want.next)-len(got.next))*512 {
					t.Fatalf("oversized plan: %d", extra)
				}
				checkClassifierBlocks(t, got)
			}
			t.Logf("rows %d -> %d, dense bytes %d -> %d, alphabet %d extra %d", len(want.next), len(got.next), len(want.next)*512, len(got.next)*512, base, extra)
			for _, text := range tc.samples {
				b := []byte(text)
				for n := 0; n <= len(b); n++ {
					if got.Classify(b[:n]) != classifierReferenceScan(want, b[:n]) {
						t.Fatalf("partial or tail mismatch at %d", n)
					}
				}
				for i := 0; i < min(12, len(b)); i++ {
					saved := b[i]
					b[i] = 0xff
					if got.Classify(b) != 0 {
						t.Fatal("high byte did not reject")
					}
					b[i] = saved
				}
			}
		})
	}
}

func TestClassifierBlockFallback(t *testing.T) {
	// More than 32 distinct live columns must stay on the byte path.
	const text = "abcdefghijklmnopqrstuvwxyz0123456789"
	m, err := CompileASCIIClassifier([]string{text}, len(text)+1)
	if err != nil {
		t.Fatal(err)
	}
	if m.blocks != nil || m.Classify([]byte(text)) != 1 || m.Classify([]byte(text+"a")) != 0 {
		t.Fatal("unexpected wide-alphabet plan or result")
	}
}

func checkClassifierBlocks(t *testing.T, m *ASCIIClassifier) {
	t.Helper()
	p := m.blocks
	var repr [32]byte
	for c, id := range p.class {
		repr[id] = byte(c)
	}
	for c, id := range p.class {
		for state := range m.next {
			if m.next[state][c] != m.next[state][repr[id]] {
				t.Fatalf("byte class mismatch at state %d byte %d", state, c)
			}
		}
	}
	symbols := 2
	if p.base <= 4 {
		symbols = 4
	}
	for key, id := range p.code {
		var seq [4]byte
		v := key
		for i := symbols - 1; i >= 0; i-- {
			seq[i], v = repr[v%p.base], v/p.base
		}
		for state := range m.next {
			q := uint16(state)
			for _, c := range seq[:symbols] {
				q = m.next[q][c]
			}
			if p.next[state*int(p.stride)+int(id)] != q*p.stride {
				t.Fatalf("block mismatch at state %d code %d", state, key)
			}
		}
	}
}

func BenchmarkClassifierPlanCompile(b *testing.B) {
	for _, tc := range classifierPlanCases {
		if tc.name != "numbers" && tc.name != "labels" {
			continue
		}
		for _, opt := range []bool{false, true} {
			name := "original"
			if opt {
				name = "planned"
			}
			b.Run(tc.name+"/"+name, func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					states, err := classifierSubsets(tc.exprs, 1024)
					if err != nil {
						b.Fatal(err)
					}
					if opt {
						compileClassifier(states)
					} else {
						classifierReference(states)
					}
				}
			})
		}
	}
}

func BenchmarkClassifierPlan(b *testing.B) {
	for _, tc := range classifierPlanCases {
		raw, err := classifierSubsets(tc.exprs, 1024)
		if err != nil {
			b.Fatal(err)
		}
		var samples [][]byte
		for _, text := range tc.samples {
			samples = append(samples, []byte(text))
		}
		for i, m := range []*ASCIIClassifier{classifierReference(raw), compileClassifier(raw)} {
			b.Run(tc.name+"/"+[]string{"original", "planned"}[i], func(b *testing.B) {
				b.ReportAllocs()
				var sum uint64
				if i == 0 {
					for j := 0; j < b.N; j++ {
						sum ^= classifierReferenceScan(m, samples[j%len(samples)])
					}
				} else {
					for j := 0; j < b.N; j++ {
						sum ^= m.Classify(samples[j%len(samples)])
					}
				}
				classifierPlanSink = sum
			})
		}
	}
}

var classifierPlanSink uint64
