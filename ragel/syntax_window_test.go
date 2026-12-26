package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

// Deliberately count each overlapping slice independently of the packed LUT.
func referenceWindow(data []byte) SyntaxWindow {
	var best SyntaxWindow
	for start := 0; start < len(data); start += 32 {
		w := SyntaxWindow{Start: start, End: min(start+64, len(data))}
		for _, b := range data[start:w.End] {
			if b > 32 && b < 127 && !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9') {
				w.Punctuation++
			}
			switch {
			case bytes.IndexByte([]byte("'\"`"), b) >= 0:
				w.Quotes++
			case bytes.IndexByte([]byte("()[]{}"), b) >= 0:
				w.Brackets++
			case bytes.IndexByte([]byte("%\\"), b) >= 0:
				w.Escapes++
			case bytes.IndexByte([]byte("<>|&$;=!+*^"), b) >= 0:
				w.Operators++
			case bytes.IndexByte([]byte("/:,.?#"), b) >= 0:
				w.Separators++
			case bytes.IndexByte([]byte(" \t\n\r\v\f"), b) >= 0:
				w.Spaces++
			case b < 32 || b == 127:
				w.Controls++
			}
		}
		if best.End == 0 || w.Punctuation > best.Punctuation {
			best = w
		}
		if w.End == len(data) {
			break
		}
	}
	return best
}

func TestSyntaxWindow(t *testing.T) {
	b := NewBuilder()
	flag := b.Flag("tag")
	b.RuleFlag(flag, b.LitI("blue"))
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	r, e := p.NewRegionScanner()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	rng := rand.New(rand.NewSource(20261212))
	samples := [][]byte{nil, []byte("blue"), bytes.Repeat([]byte("x"), 120), bytes.Repeat([]byte("!"), 513), append(bytes.Repeat([]byte("x"), 128), []byte("blue%20[]{},")...)}
	for n := 0; n < 260; n++ {
		v := make([]byte, n)
		rng.Read(v)
		samples = append(samples, v)
	}
	for i := 0; i < 256; i++ {
		samples = append(samples, bytes.Repeat([]byte{byte(i)}, 64))
	}
	sc, e := p.NewScratch()
	if e != nil {
		t.Fatal(e)
	}
	defer sc.Close()
	for _, enabled := range []bool{true, false, true} {
		opts := StreamOptions{EnableSyntaxWindow: enabled, EnableInlineDecode: true, CollectMorphology: true, EnableSketch12: true, EnableWindowEntropy: true}
		seen := 0
		e := r.Begin(0, opts, RegionLimits{}, func(i int, raw []byte, got *Scratch) {
			seen++
			want := SyntaxWindow{}
			if enabled {
				want = referenceWindow(raw)
			}
			if got.Stats.SyntaxWindow != want {
				t.Fatalf("region %d, len=%d got %+v want %+v", i, len(raw), got.Stats.SyntaxWindow, want)
			}
			off := opts
			off.EnableSyntaxWindow = false
			if _, err := p.ScanStream(raw, 0, off, sc); err != nil {
				t.Fatal(err)
			}
			st := got.Stats
			st.SyntaxWindow = SyntaxWindow{}
			if st != sc.Stats || got.HasFlag(flag) != sc.HasFlag(flag) {
				t.Fatal("existing features changed", i)
			}
		})
		if e != nil {
			t.Fatal(e)
		}
		for i, raw := range samples {
			if _, e := r.Push(i, raw); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := r.Finish(); e != nil || seen != len(samples) {
			t.Fatal(e, seen)
		}
	}
}

func TestObserveSyntaxIndependentConsumers(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"[a-z ]*", "[A-Za-z. ]+"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(912))
	for n := 0; n <= 388; n++ {
		b := bytes.Repeat([]byte("a"), n)
		for j := 0; j < 5; j++ {
			if j == 1 && n > 0 {
				b[n/2] = '.'
			}
			if j == 2 && n > 0 {
				b[0] = 0xff
			}
			if j == 3 {
				r.Read(b)
			}
			if j == 4 {
				b = bytes.Repeat([]byte("+"), n)
			}
			want := referenceWindow(b)
			for _, f := range []*ASCIIClassifier{nil, {}, forms} {
				wantForms, wantMask := f.ClassifyWithMask(b)
				mask := [4]uint64{1, 2, 3, 4}
				win, bits := ObserveSyntax(b, f, &mask)
				win2, bits2 := ObserveSyntax(b, f, nil)
				if win != want || win2 != want || bits != wantForms || bits2 != wantForms || mask != wantMask {
					t.Fatalf("n=%d j=%d got %v %v #%x mask=%x want %v #%x mask=%x", n, j, win, win2, bits, mask, want, wantForms, wantMask)
				}
			}
		}
	}
}
