package ragel

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
)

func TestTextReductionStreaming(t *testing.T) {
	w, base := wordReductionFixture(t)
	spec := base.spec
	for i := range spec.Separators {
		spec.Separators[i] = byte(1 + i%251)
	}
	plan, err := CompileWordReduction(spec)
	if err != nil {
		t.Fatal(err)
	}
	text, err := CompileTextPlan(TextSpec{WordStats: true, Brackets: "{}"})
	if err != nil {
		t.Fatal(err)
	}
	input := []string{"", "00", "abc.def.123", "abc%2e100%7c245", "UA%74h", "%61%62%63", "a%%20b", "tail%", "bad%Ax", "%00cc", "a%2Bb+1%2B", "++_", "a%2c%3Ax:42", "", "a.b%gg.00%.9", "ff%20", strings.Repeat("ab3_", 4200)}
	rng := rand.New(rand.NewSource(407))
	for i := 0; i < 55; i++ {
		alpha := "aAB%2027c1-P_00+,:~\xff\x00"
		buf := make([]byte, 3+i)
		for j := range buf {
			buf[j] = alpha[rng.Intn(len(alpha))]
		}
		input = append(input, string(buf))
	}
	for _, plus := range []bool{false, true} {
		wire := CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: plus, EscapedPlusAsSpace: plus})
		for number, v := range input {
			data := []byte(v)
			view := make([]byte, len(data))
			out := text.StartPercent(w, wire, view, nil)
			st := out.Feed(data, true, nil)
			view = view[:out.Bytes]
			ref := plan.Start(w)
			var expected []TextWord
			starts := make([]int, 1, len(data)+1)
			for i := 0; i < len(data); {
				if data[i] == '%' && i+2 < len(data) && syntaxBytes[data[i+1]].hex < 16 && syntaxBytes[data[i+2]].hex < 16 {
					i += 3
				} else {
					i++
				}
				starts = append(starts, i)
			}
			ref.Feed(view, true, func(f WordFacts) bool {
				e := TextWord{WordFacts: f, RawStart: starts[f.Start], RawEnd: starts[f.End]}
				if f.Start != 0 {
					e.Before = spec.Separators[view[f.Start-1]]
				}
				if !f.Final {
					e.After = spec.Separators[view[f.End]]
				}
				expected = append(expected, e)
				return true
			})
			for cut := 0; cut <= min(64, len(data)); cut++ {
				r := text.StartPercentStream(w, wire)
				if e := r.ObserveWords(plan); e != nil {
					t.Fatal(e)
				}
				var got []TextWord
				record := func(f TextWord) { got = append(got, f) }
				r.FeedReduced(data[:cut], false, record)
				state := r.FeedReduced(data[cut:], true, record)
				if state != st || r.Mask != out.Mask || r.Pairs != out.Pairs || r.Bytes != out.Bytes || r.RawBytes != len(data) || !slices.Equal(got, expected) {
					t.Fatalf("fixture %d cut %d flags %v/%v words %d/%d", number, cut, state, st, len(got), len(expected))
				}
				if r.Projection().ok || len(r.wire.view.data) != 0 || len(r.wire.origin) != 0 {
					t.Fatal("materialized a transient stream")
				}
			}
		}
		data := []byte("word1,word2%2C23%2D4")
		var seen int
		if a := testing.AllocsPerRun(100, func() {
			r := text.StartPercentStream(w, wire)
			_ = r.ObserveWords(plan)
			r.FeedReduced(data, true, func(e TextWord) { seen += e.End })
		}); a != 0 || seen == 0 {
			t.Fatalf("stream %g allocations, observed %d", a, seen)
		}
	}
}

func TestTextReductionLifecycle(t *testing.T) {
	w, words := wordReductionFixture(t)
	text, err := CompileTextPlan(TextSpec{})
	if err != nil {
		t.Fatal(err)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	m := text.StartPercent(w, wire, make([]byte, 10), nil)
	if m.ObserveWords(words) == nil {
		t.Fatal("accepted incompatible stored view")
	}
	x := text.StartPercentStream(w, wire)
	if x.ObserveSpelling(nil, make([]byte, 12)) == nil || x.ObserveWords(nil) == nil || x.FeedReduced(nil, false, nil) != Invalid {
		t.Fatal("invalid configuration accepted")
	}
	if x.ObserveWords(words) != nil || x.ObserveWords(words) == nil {
		t.Fatal("word subscription lifecycle")
	}
	if _, st := x.FeedWordPrefixes(nil, false, words.spec.Prefix, nil); st != Invalid {
		t.Fatal("mixed subscription")
	}
	if x.FeedReduced([]byte("ab%"), false, nil)&Pending == 0 || x.FeedReduced([]byte("6"), false, nil)&Pending == 0 {
		t.Fatal("pending")
	}
	var e TextWord
	if x.FeedReduced([]byte("3"), true, func(w TextWord) { e = w }) != 0 || e.RawStart != 0 || e.RawEnd != 5 || e.End != 3 || !e.Final {
		t.Fatal("wrong EOF commitment", e)
	}
	if x.FeedReduced(nil, true, nil) != Invalid || x.Projection().plan != nil {
		t.Fatal("stale view")
	}
	if _, ok := x.Span(0, 1); ok {
		t.Fatal("transient offsets escaped")
	}
	r := text.Start(w)
	if r.ObserveWords(words) != nil || r.FeedReduced([]byte("abc"), true, func(w TextWord) { e = w }) != 0 || e.RawEnd != 3 || !e.Final {
		t.Fatal("plain view")
	}
	if r.ObserveWords(words) == nil {
		t.Fatal("activation after EOF")
	}
}
