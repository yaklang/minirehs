package ragel

import (
	"bytes"
	"testing"
)

// The independent oracle may read the completed test buffer. Production
// must emit the same facts as each word is closed, including before EOF.
func checkWordPrefixes(t *testing.T, p *ASCIIClassifier, b []byte, spans []WordSpan, got []WordFacts, final bool) {
	t.Helper()
	if len(got) != len(spans) {
		t.Fatalf("word events: got %d, want %d", len(got), len(spans))
	}
	for i, span := range spans {
		prefix, _ := p.PrefixClasses(b[span.Start:span.End])
		want := WordFacts{WordSpan: span, Prefix: prefix, Final: final && span.End == len(b)}
		if got[i] != want {
			t.Fatalf("word %d: changed prefix, span, tag, trigram or EOF", i)
		}
	}
}

func TestTextWordPrefixesEveryCut(t *testing.T) {
	w, reduction := wordReductionFixture(t)
	p := reduction.spec.Prefix
	text, err := CompileTextPlan(TextSpec{WordStats: true, Brackets: "()", Forms: reduction.spec.Whole,
		Words: []Word{{ID: 1, Text: "oak", Class: 1, Match: WordContains, FoldASCII: true}}})
	if err != nil {
		t.Fatal(err)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: true})
	for _, input := range []string{
		"", "...", "Oak 007..maple (OAK)", "maple", "%4Fak+Ma%70le", "maple%2B%6Dak%65",
		"m%61p..Oak%20", "Oak%2", "%Oa%6b%zz+MAP", "abc%00Oak", "a中文Map", "Oak\xffmaple",
	} {
		data := []byte(input)
		for mode := 0; mode < 3; mode++ {
			for cut := 0; cut <= len(data); cut++ {
				var dst, ref, folded [64]byte
				var origin [64]uint16
				a, b := text.Start(w), text.Start(w)
				if mode != 0 {
					a = text.StartPercent(w, wire, ref[:], nil)
					var offsets []uint16
					if mode == 2 {
						offsets = origin[:]
					}
					b = text.StartPercent(w, wire, dst[:], offsets)
					if mode == 2 && b.ObserveSpelling(p, folded[:]) != nil {
						t.Fatal("spelling subscription failed")
					}
				}
				var spans []WordSpan
				var got []WordFacts
				var sources []GrammarSpan
				plain := func(x WordSpan) { spans = append(spans, x) }
				observe := func(x WordFacts) bool {
					got = append(got, x)
					if mode != 1 {
						src, ok := b.WordSource(x.WordSpan)
						if !ok {
							t.Fatal("word lost its source")
						}
						sources = append(sources, src)
					}
					return true
				}
				for i, chunk := range [][]byte{data[:cut], data[cut:]} {
					final := i != 0
					want := a.Feed(chunk, final, plain)
					stopped, status := b.FeedWordPrefixes(chunk, final, p, observe)
					if stopped || status != want || a.RawBytes != b.RawBytes || a.Bytes != b.Bytes || a.Count != b.Count ||
						a.Mask != b.Mask || a.Pairs != b.Pairs || a.Words != b.Words || a.Classes != b.Classes ||
						a.Forms != b.Forms || a.Depth != b.Depth || a.Opens != b.Opens || a.run.forms != nil {
						t.Fatalf("mode %d cut %d changed original text projection", mode, cut)
					}
					view := data[:a.Bytes]
					if mode != 0 {
						view = ref[:a.Bytes]
						if !bytes.Equal(view, dst[:b.Bytes]) {
							t.Fatal("changed emitted spelling")
						}
					}
					checkWordPrefixes(t, p, view, spans, got, final)
				}
				for _, span := range sources {
					if committed, ok := b.Span(span.Start, span.End); !ok || span != committed {
						t.Fatal("prefix changed word source offsets")
					}
				}
			}
		}
	}
}

func prefixSegments(t *testing.T) *SegmentPlan {
	t.Helper()
	lit, err := CompileLiteralMask([]LiteralBit{{Bit: 4, Text: "map"}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := CompileSegmentPlan(SegmentSpec{
		Alphabet: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ./", Separators: "|",
		Escaped: "|/Oa", EscapedOnly: "/", NotFirst: "./", NotLast: ".", NoRepeat: "./",
		MinItems: 2, MaxItems: 3, MaxWidth: 9, Literals: lit,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSegmentWordPrefixesEveryCut(t *testing.T) {
	w, reduction := wordReductionFixture(t)
	p := reduction.spec.Prefix
	plan := prefixSegments(t)
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	lex, err := CompileLexicalPlan([]Word{{ID: 1, Text: "maple", Match: WordContains, Class: 1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"", "Oak", "Oak|maple", "%4Fak%7cmaple", "O%61k%2Fma|Map", "Oak|Oak.maple",
		"Oak||maple", "Oak|", "Oak|maple.", "Oak|a|b|maple", "Oak|aaaaaaaaaa", "Oak%7", "Oak%zz|maple", "Oak%61|maple"} {
		raw := []byte(input)
		for _, transport := range []bool{false, true} {
			for cut := 0; cut <= len(raw); cut++ {
				var dst, ref [64]byte
				var origins [64]uint16
				var a, b SegmentField
				var passive LexicalCursor
				if transport {
					a = plan.StartPercent(w, wire, ref[:], nil)
					b = plan.StartPercent(w, wire, dst[:], origins[:])
					if err := b.ObserveLexicon(lex, &passive); err != nil {
						t.Fatal(err)
					}
				} else {
					a.Parts, b.Parts = plan.Start(w), plan.Start(w)
				}
				var spans []WordSpan
				var got []WordFacts
				plain := func(x WordSpan) { spans = append(spans, x) }
				observe := func(x WordFacts) bool { got = append(got, x); return true }
				for i, chunk := range [][]byte{raw[:cut], raw[cut:]} {
					final := i != 0
					var want, status GrammarStatus
					var stopped bool
					if transport {
						want = a.Feed(chunk, final, plain)
						stopped, status = b.FeedWordPrefixes(chunk, final, p, observe)
					} else {
						want = a.Parts.Feed(chunk, ref[:], final, plain)
						stopped, status = b.Parts.FeedWordPrefixes(chunk, dst[:], final, p, observe)
					}
					x, y := &a.Parts, &b.Parts
					if stopped || status != want || x.Mask != y.Mask || x.Bits != y.Bits || x.Items != y.Items ||
						x.Bytes != y.Bytes || x.RawBytes != y.RawBytes || ref != dst || x.word.forms != nil {
						t.Fatalf("transport %v cut %d changed segment status or output", transport, cut)
					}
					checkWordPrefixes(t, p, ref[:x.Bytes], spans, got, final && want == 0)
				}
				if transport {
					for _, event := range got {
						span, ok := b.Span(event.Start, event.End)
						if !ok {
							t.Fatal("missing segment origin")
						}
						view, ok := wire.Decode(make([]byte, 0, len(raw)), raw[span.RawStart:span.RawEnd], nil)
						if !ok || !bytes.Equal(view, dst[event.Start:event.End]) {
							t.Fatal("wrong segment origin")
						}
					}
					layer := b.Projection()
					view, _, ok, known := layer.Read(wire)
					if !known || !ok {
						t.Fatal("segment rejection cancelled independent transport")
					}
					if len(view) != 0 {
						f, _, _, ok := layer.Lexical(lex, view)
						if !ok || f.Has(1) != bytes.Contains(view, []byte("maple")) {
							t.Fatal("lost independent emission after list rejection")
						}
					}
				}
			}
		}
	}
}

func TestWordPrefixLifecycle(t *testing.T) {
	status := func(stopped bool, st GrammarStatus) GrammarStatus {
		t.Helper()
		if stopped {
			t.Fatal("unexpected stop")
		}
		return st
	}
	w, reduction := wordReductionFixture(t)
	p := reduction.spec.Prefix
	text, err := CompileTextPlan(TextSpec{})
	if err != nil {
		t.Fatal(err)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	r := text.Start(w)
	stopAtEOF := func(x WordFacts) bool { return !x.Final }
	if stopped, st := r.FeedWordPrefixes([]byte("maple"), true, p, stopAtEOF); !stopped || st != 0 {
		t.Fatal("final word did not stop independently of field success")
	}
	r = text.Start(w)
	buf := []byte("ma")
	if status(r.FeedWordPrefixes(buf, false, p, nil)) != Partial ||
		status(r.FeedWordPrefixes(nil, false, reduction.spec.Whole, nil)) != Invalid {
		t.Fatal("accepted a changed classifier")
	}
	clear(buf)
	var got WordFacts
	visit := func(x WordFacts) bool { got = x; return true }
	if status(r.FeedWordPrefixes([]byte("ple"), true, p, visit)) != 0 || got.Prefix != 13 || !got.Final ||
		status(r.FeedWordPrefixes(nil, true, p, visit)) != Invalid {
		t.Fatal("lost cross-chunk facts or reopened EOF")
	}
	var dst [4]byte
	s := text.StartPercent(w, wire, dst[:], nil)
	if s.Feed([]byte("%"), false, nil) != Partial|Pending || status(s.FeedWordPrefixes(nil, true, p, visit)) != Invalid {
		t.Fatal("accepted late subscription in an escape")
	}
	s = text.StartPercent(w, wire, dst[:], nil)
	got = WordFacts{}
	if status(s.FeedWordPrefixes([]byte("maple"), true, p, visit))&Overflow == 0 || got != (WordFacts{}) {
		t.Fatal("published overflowing text prefix")
	}
	plan := prefixSegments(t)
	list := plan.StartPercent(w, wire, dst[:], nil)
	if status(list.FeedWordPrefixes([]byte("Oak|maple"), true, p, visit))&Overflow == 0 || got.Final || got.End != 3 {
		t.Fatal("changed provisional segment event")
	}
	layer := list.Projection()
	if _, _, _, known := layer.Read(wire); known {
		t.Fatal("published overflowing transport")
	}
	cur := plan.Start(w)
	if status(cur.FeedWordPrefixes(nil, nil, false, nil, nil)) != Invalid ||
		status(cur.FeedWordPrefixes(nil, nil, false, new(ASCIIClassifier), nil)) != Invalid {
		t.Fatal("accepted invalid prefix classifier")
	}
	got = WordFacts{}
	empty := text.Start(nil)
	if status(empty.FeedWordPrefixes([]byte("maple"), true, p, visit)) != 0 || empty.run.forms != nil || got != (WordFacts{}) {
		t.Fatal("activated without a word plan")
	}
}

func TestWordPrefixAllocations(t *testing.T) {
	w, reduction := wordReductionFixture(t)
	p := reduction.spec.Prefix
	text, err := CompileTextPlan(TextSpec{})
	if err != nil {
		t.Fatal(err)
	}
	seg := prefixSegments(t)
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	raw := []byte("%4Fak%7Cmaple")
	var dst, dst2 [32]byte
	var count int
	visit := func(x WordFacts) bool { count++; return true }
	if alloc := testing.AllocsPerRun(20, func() {
		count = 0
		a := text.StartPercent(w, wire, dst[:], nil)
		b := seg.StartPercent(w, wire, dst2[:], nil)
		c := seg.Start(w)
		for i := range raw {
			last := i == len(raw)-1
			a.FeedWordPrefixes(raw[i:i+1], last, p, visit)
			b.FeedWordPrefixes(raw[i:i+1], last, p, visit)
			c.FeedWordPrefixes(raw[i:i+1], nil, last, p, visit)
		}
	}); alloc != 0 || count != 6 {
		t.Fatalf("prefix readers allocated %g times, saw %d events", alloc, count)
	}
}

// Stopping a local subscriber must not change grammar state, transport,
// mask, literal results or a second lexical subscription.
func TestWordPrefixSubscriberStop(t *testing.T) {
	w, red := wordReductionFixture(t)
	p := red.spec.Prefix
	text, err := CompileTextPlan(TextSpec{WordStats: true, Words: []Word{{ID: 1, Class: 1, Text: "maple", Match: WordSuffix}}})
	if err != nil {
		t.Fatal(err)
	}
	plan := prefixSegments(t)
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	lex, err := CompileLexicalPlan([]Word{{ID: 1, Class: 1, Text: "maple", Match: WordSuffix}})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		wire   string
		status GrammarStatus
	}{
		{"Oak%7Celm%7Cmaple", 0},
		{"Oak%7C%7Cmaple", Invalid},
	} {
		raw := []byte(spec.wire)
		for cut := 0; cut <= len(raw); cut++ {
			var dst, transported, standalone [32]byte
			var passive LexicalCursor
			a := text.StartPercent(w, wire, dst[:], nil)
			b := plan.StartPercent(w, wire, transported[:], nil)
			c := plan.Start(w)
			if err := b.ObserveLexicon(lex, &passive); err != nil {
				t.Fatal(err)
			}
			calls := 0
			reject := func(x WordFacts) bool {
				calls++
				if x.Start != 0 || x.End != 3 || x.Final || x.Prefix != 6 {
					t.Fatal("wrong terminal word")
				}
				return false
			}
			for i, part := range [][]byte{raw[:cut], raw[cut:]} {
				last := i == 1
				sa, ta := a.FeedWordPrefixes(part, last, p, reject)
				sb, tb := b.FeedWordPrefixes(part, last, p, reject)
				sc, tc := c.FeedWordPrefixes(part, standalone[:], last, p, reject)
				stopped := last || cut >= len("Oak%7C")
				if sa != stopped || sb != stopped || sc != stopped {
					t.Fatal("subscription restarted or stopped on a pending escape")
				}
				if last && (ta != 0 || tb != spec.status || tc != tb) {
					t.Fatalf("lost production status at cut %d", cut)
				}
			}
			layer := b.Projection()
			view, _, ok, known := layer.Read(wire)
			f, _, _, have := layer.Lexical(lex, view)
			if spec.status == 0 && (b.Parts.Bits[0] != 1<<4 || b.Parts.Bits != c.Bits || b.Parts.Items != 3) {
				t.Fatal("word stop changed trailing literal or list count")
			}
			if calls != 3 || !ok || !known || !have || !f.Has(1) || a.Classes != 1 || a.Mask != BuildByteSetMask(string(view)) ||
				!bytes.Equal(view, dst[:a.Bytes]) || a.run.state != 0 || b.Parts.word.state != 0 || c.word.state != 0 {
				t.Fatalf("stop changed independent outputs at cut %d", cut)
			}
		}
	}
}
