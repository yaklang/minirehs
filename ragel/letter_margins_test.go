package ragel

import (
	"strings"
	"testing"
)

func TestLetterMarginsChunks(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("observe"), b.Lit("x"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := StreamOptions{CollectMorphology: true, EnableSyntaxWindow: true, EnableInlineDecode: true, MaxDecodeBytes: 4096}
	fill := strings.Repeat("x", 213)
	for _, body := range []string{"(2+38)", "[31:204]", "{ 111 * 3 }"} {
		field := []byte(fill + body + fill)
		for _, step := range []int{1, 2, 31, 32, 33, 64, 65, 95, 127, 208, 213, 214, 216, len(field)} {
			var m LetterMargins
			for i := 0; i < len(field); i += step {
				end := min(i+step, len(field))
				if _, err := p.ScanStream(field[i:end], 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				m.Add(i, &sc.Stats)
			}
			lo, hi, n, ok := m.Window(len(field))
			if !ok || lo > len(fill) || hi < len(fill)+len(body) || n != len(body) {
				t.Fatalf("step=%d range=%d..%d width=%d ok=%v state=%+v", step, lo, hi, n, ok, m)
			}
		}
	}
	for _, bad := range []string{fill, fill + "(2+3)", "(2+3)" + fill, fill + "(2x+3)" + fill, fill + "(2+3)y" + fill, fill + "(2+%33)" + fill, fill + "(2\n3)" + fill, "  " + fill + "(2)" + fill} {
		if _, err := p.ScanStream([]byte(bad), 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		var m LetterMargins
		m.Add(0, &sc.Stats)
		if _, _, _, ok := m.Window(len(bad)); ok {
			t.Errorf("unexpected interval %+v", m)
		}
	}
	var g LetterMargins
	g.Add(1, &sc.Stats)
	if _, _, _, ok := g.Window(len(fill)); ok {
		t.Fatal("gap")
	}
}

func TestLetterMarginsNotApplicable(t *testing.T) {
	var empty LetterMargins
	if _, _, _, ok := empty.Window(0); ok {
		t.Fatal("empty window")
	}
	for _, invalid := range []*StreamStats{nil, {}, {BytesTotal: 65536}, {BytesTotal: 2, ZeroSignalCertified: true}} {
		if new(LetterMargins).Add(0, invalid) {
			t.Fatal("incomplete statistics")
		}
	}
}
func TestLetterMarginsLetterIdentity(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("event"), b.Lit("!"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := StreamOptions{CollectMorphology: true, EnableSyntaxWindow: true}
	const alphabet = "jJ0."
	// Exhaust the short fields and all two-way partitions. A reported
	// candidate must contain the single interval independently found here.
	for n := 1; n <= 6; n++ {
		field := make([]byte, n)
		for pat := 0; pat < 1<<(2*n); pat++ {
			for i := range field {
				field[i] = alphabet[pat>>(2*i)&3]
			}
			lo, hi := 0, n
			for lo < n && field[lo] == field[0] {
				lo++
			}
			for hi > lo && field[hi-1] == field[0] {
				hi--
			}
			want := (field[0] == 'j' || field[0] == 'J') && lo < hi && hi < n
			for _, b := range field[lo:hi] {
				want = want && b != 'J' && b != 'j'
			}
			for cut := 1; cut <= n; cut++ {
				var m LetterMargins
				for pos := 0; pos < n; {
					end := n
					if pos == 0 {
						end = cut
					}
					if _, err := p.ScanStream(field[pos:end], 0, opts, sc); err != nil {
						t.Fatal(err)
					}
					if !m.Add(pos, &sc.Stats) {
						break
					}
					pos = end
				}
				a, b, w, ok := m.Window(n)
				if ok && (!want || a > lo || b < hi || w != hi-lo) {
					t.Fatalf("unexpected field=%q cut=%d range=%d:%d width=%d", field, cut, a, b, w)
				}
				if !ok && want && strings.Contains(string(field), ".") {
					t.Fatalf("unreported field=%q cut=%d", field, cut)
				}
				if _, _, _, ok := m.Window(n + 1); ok {
					t.Fatal("accepted partial input")
				}
			}
		}
	}
}
