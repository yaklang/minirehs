package ragel

import "testing"

func TestCommittedFormOwnership(t *testing.T) {
	class, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "name"}})
	if err != nil {
		t.Fatal(err)
	}
	form := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	b := NewBuilder()
	if err = b.ObservePercentMasks(form, 256, class); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	lost := []string{"u%", "u%f", "u%g1", "u%00", "u%7F", "u%ff", "x%09", "%E4%BD%A0", "plain"}
	cases := []struct{ source, expected string }{
		{"v%2BAD+one", "v+AD one"}, {"z%2BCD+one", "z+CD one"}, {"same%2b", "same+"}, {"name+is+a", "name is a"},
	}
	for _, bad := range lost {
		cases = append(cases, struct{ source, expected string }{bad, ""})
	}
	var stale FormSpelling
	var prior LexemeCursor
	var buf [256]byte
	for pass := 0; pass < 3; pass++ {
		for i, c := range cases {
			src := buf[:copy(buf[:], c.source)]
			got := 0
			if err = r.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: pass&1 != 0}, RegionLimits{}, func(o RegionOutput) {
				got++
				if i == 1 {
					// Both fields share storage, length and the same position.
					src[3] = '1'
					if b, n := prior.FormByte(src[1:], 1, 1); b != '!' || n != 3 {
						t.Fatal("stale cursor used a different field")
					}
					src[3] = 'B'
				}
				if stale.Valid() {
					t.Fatal("expired lease revived on buffer reuse")
				}
				f := CommittedForm(o.Facts())
				if f.Valid() != (c.expected != "") {
					t.Fatalf("case %d view availability %v", i, f.Valid())
				}
				if f.Valid() {
					if _, ok := (LexemeCursor{}).WithForm(append([]byte(nil), src...), f); ok {
						t.Fatal("accepted another interval")
					}
					if _, ok := (LexemeCursor{}).WithForm(src[1:], f); ok {
						t.Fatal("accepted a subspan")
					}
					cursor, ok := (LexemeCursor{}).WithForm(src, f)
					if !ok {
						t.Fatal("wrong owner")
					}
					if i == 0 {
						src[2], src[3] = 'F', 'F'
						if b, n := cursor.FormByte(src[1:], 1, 1); n != 3 || b != '+' {
							t.Fatal("recomputed escaped byte")
						}
					}
					clear(src)
					if string(f.value) != c.expected {
						t.Fatal("uncommitted spelling")
					}
					stale = f
					prior = cursor
				}
			}); err != nil {
				t.Fatal(err)
			}
			if _, err = r.Push(i, src); err != nil {
				t.Fatal(err)
			}
			if _, err = r.Finish(); err != nil || got != 1 || stale.Valid() {
				t.Fatal(err, got)
			}
		}
	}
}
