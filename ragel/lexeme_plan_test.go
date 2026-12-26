package ragel

import (
	"hash/fnv"
	"testing"
)

func TestLexemePlan(t *testing.T) {
	cls, err := CompileASCIIClassifier([]string{"(?i:bird)", "[A-Z][a-z]+", "bird.*"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"", "aí"} {
		if _, err := CompileLexemePlan(a, cls); err == nil {
			t.Fatalf("accepted alphabet %q", a)
		}
	}
	if _, err := CompileLexemePlan("b", nil); err == nil {
		t.Fatal("accepted nil classifier")
	}
	p, err := CompileLexemePlan("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_", cls)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		raw  string
		end  int
		want uint64
	}{
		{"", 0, 0}, {"Bird/End", 4, 3}, {"bird_b", 6, 4}, {"bird!", 4, 5},
		{"xBird", 5, 0}, {"BIRD一", 4, 1}, {"-Bird", 0, 0}, {"b!ird", 1, 0},
	} {
		raw := []byte(tc.raw)
		end, mask, hash := p.Prefix(raw)
		fp := fnv.New32a()
		fp.Write(raw[:tc.end])
		if end != tc.end || mask != tc.want || hash != fp.Sum32() {
			t.Fatalf("%q: %d/%d/%x", tc.raw, end, mask, hash)
		}
		s := p.Start()
		for _, b := range raw[:tc.end] {
			if !p.Step(&s, b) {
				t.Fatalf("rejected %q", b)
			}
		}
		before := s
		if p.Step(&s, '/') || s != before {
			t.Fatal("consumed separator")
		}
		if m, h := p.Result(s); m != mask || h != hash {
			t.Fatal("step and prefix disagree")
		}
	}
}
