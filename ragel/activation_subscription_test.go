package ragel

import (
	"strings"
	"testing"
)

func TestActivationSubscription(t *testing.T) {
	vocab, err := CompileLexemeProjection(labelPlan(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := vocab.CompileActivation(teaActivation())
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if err = b.ObserveActivation(plan, 1); err != nil {
		t.Fatal(err)
	}
	other, _ := vocab.CompileActivation(teaActivation())
	if b.ObserveActivation(other, 1) == nil || b.ObserveActivation(nil, 1) == nil || b.ObserveActivation(plan, 0) == nil {
		t.Fatal("invalid binding")
	}
	flag := b.Flag("sample")
	b.OnMatch(b.Lit("word"), func(c *ActionCtx) { c.SetFlag(flag) })
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var stale LexemeField
	var expired RegionFacts
	for _, raw := range []string{"Tea=Book::((12)) Book", "Tea%3DBook+word", "Tea%20book", "Tea%3DTea", "Tea%09Tea", "Tea%3d%54ea", "Tea%2F" + strings.Repeat("Tea%20", 230), strings.Repeat("Tea ", 200), "word"} {
		for role := 0; role < 2; role++ {
			data := []byte(raw)
			delivered := false
			err = rs.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, RegionLimits{MaxRegions: 2, MaxBytes: len(data) + 1}, func(o RegionOutput) {
				delivered = true
				if stale.live() {
					t.Fatal("expired projection revived")
				}
				expired = o.Facts()
				if _, _, ok := other.Activation(expired, TrackRaw, true, nil); ok {
					t.Fatal("plan identity ignored")
				}
				if _, _, ok := plan.Activation(expired, TrackBase64, true, nil); ok {
					t.Fatal("undeclared track")
				}
				expected := make(map[TrackKind]uint32)
				for _, track := range []TrackKind{TrackRaw, TrackDecoded} {
					input := data
					if track == TrackDecoded {
						input = o.activeNorm()
						if len(input) == 0 || !o.BorrowStats().HasDecoded {
							continue
						}
					}
					reference := vocab.Begin(input, 0, RunIndex{}, nil, nil)
					expected[track], _ = reference.Activate(plan, nil, nil)
				}
				// Once delivered, neither the mask nor an identifier may depend
				// on the source contents. Identity remains necessary for reuse.
				clear(data)
				for tr, want := range expected {
					var work LexemeWork
					got, field, ok := plan.Activation(expired, tr, true, &work)
					if ok != (role == 0) || ok && got != want {
						t.Fatalf("role %d track %d got %v/%t want %v", role, tr, got, ok, want)
					}
					if !ok {
						continue
					}
					if _, again := field.Activate(plan, nil, nil); again || field.src != nil || field.mapping != nil {
						t.Fatal("committed output permits a rescan")
					}
					if tr == TrackRaw && len(data) > 512 && work.Overflow == 0 {
						t.Fatal("dropped spans without accounting")
					}
					if tr == TrackDecoded && raw == "Tea%3DTea" {
						// The last hex digit is also an identifier byte on the raw track.
						// The suffix still owns a complete, case-sensitive physical word.
						c := field.Cursor(data[6:], 6)
						var facts LexemeFacts
						if c.Word(&facts, 6, 6, 3) != 3 || facts.Match.Classes() != 3 {
							t.Fatal("lost literal suffix at escaped boundary")
						}
						cut := field.Cursor(data[6:8], 6)
						if cut.Word(&facts, 6, 6, 3) != 0 {
							t.Fatal("word crossed a chunk boundary")
						}
						wrong := field.Cursor(data[6:], 4)
						if wrong.field != nil {
							t.Fatal("accepted wrong field offset")
						}
					}
					if strings.HasPrefix(raw, "Tea") {
						cur := field.Cursor(data, 0)
						var facts LexemeFacts
						if n := cur.Word(&facts, 0, 0, len(data)); n != 3 || facts.Match.Classes() != 3 {
							t.Fatalf("missing leading word track=%d n=%d class=%v", tr, n, facts.Match.Classes())
						}
						dup := field.Cursor([]byte(raw), 0)
						if dup.Word(&facts, 0, 0, len(data)) != 0 {
							t.Fatal("borrowed spans accepted foreign input")
						}
					}
					stale = field
				}
				copy(data, raw)
			})
			if err != nil {
				t.Fatal(err)
			}
			rs.SetNextFieldRole(FieldRole(role))
			if _, err = rs.Push(0, data); err != nil {
				t.Fatal(err)
			}
			if _, err = rs.Finish(); err != nil || !delivered {
				t.Fatalf("delivery=%v err=%v", delivered, err)
			}
			if _, _, ok := plan.Activation(expired, TrackRaw, true, nil); ok || stale.live() {
				t.Fatal("lease outlived its delivery")
			}
		}
	}
}
