package ragel

import (
	"math/bits"
	"strings"
	"testing"
)

func TestCookieStepColumns(t *testing.T) {
	q, err := CompileASCIIClassifier([]string{
		"[a-zA-Z0-9_-]*", "[0-9]{1,12}", "blue(-sky)?", "[A-F0-9]+", "a.+",
	}, 96)
	if err != nil {
		t.Fatal(err)
	}
	s := compileCookieSteps(q)
	if s == nil {
		t.Fatal("missing composed transitions")
	}
	for a := range s.code {
		for b, id := range s.code[a] {
			if a <= ' ' || a == ';' || a == 127 || b <= ' ' || b == ';' || b == 127 {
				if id != 0 {
					t.Fatalf("special bytes %02x %02x have code %d", a, b, id)
				}
				continue
			}
			if id == 0 || int(id) >= s.stride {
				t.Fatalf("invalid code %d for %02x %02x", id, a, b)
			}
			for k := range q.next {
				if got, want := s.step(uint16(k), id), q.next[q.next[k][a]][b]; got != want {
					t.Fatalf("state %d on %02x %02x got %d want %d", k, a, b, got, want)
				}
			}
		}
	}
}

func TestCookieStepBudget(t *testing.T) {
	// The literal distinguishes both aligned and unaligned pairs.
	// The first two plans require column IDs with the high bit set.
	// The last two exceed the byte budget and use the single-byte DFA.
	for _, width := range []byte{9, 11, 12, 16} {
		var word strings.Builder
		for a := byte('a'); a < 'a'+width; a++ {
			for b := byte('A'); b < 'A'+width; b++ {
				word.WriteByte(a)
				word.WriteByte(b)
			}
		}
		q, err := CompileASCIIClassifier([]string{word.String()}, 1024)
		if err != nil {
			t.Fatal(err)
		}
		p, err := CompileCookiePlan(CookieSpec{Forms: q})
		if err != nil {
			t.Fatal(err)
		}
		if p.steps == nil || len(p.steps.blocks) != len(q.next) || len(p.steps.single) != len(q.next)<<p.steps.shift {
			t.Fatalf("missing single-byte or block plan for width %d", width)
		}
		for i := range q.next {
			for c := range p.steps.class[:128] {
				if p.steps.one(uint16(i), byte(c)) != q.next[i][c] {
					t.Fatalf("width %d state %d byte %d", width, i, c)
				}
			}
		}
		if width < 12 {
			if p.steps.cookieSteps == nil || p.steps.stride <= 128 || p.steps.stride > 256 || len(p.steps.next) != p.steps.stride*len(q.next) {
				t.Fatalf("missing compact wide plan for width %d", width)
			}
		} else if p.steps.cookieSteps != nil {
			t.Fatalf("expected single-byte plan for width %d", width)
		}
		c := p.Read([]byte("k=" + word.String() + "; j=" + word.String() + "z"))
		var pair CookiePair
		for _, want := range []uint64{1, 0} {
			if !c.Next(&pair, nil) || !pair.Value.FormsKnown || pair.Value.Forms != want {
				t.Fatalf("width %d: classification %v want %d", width, pair.Value, want)
			}
		}
	}
}

func TestCookieStepsAndStreaming(t *testing.T) {
	g := compactCookieGrammar(t, true)
	if g.fields.steps == nil {
		t.Fatal("missing composed transitions")
	}
	// Both byte positions encounter boundaries, whitespace, rejection,
	// high bytes and NUL. Check every fact against the streaming reader.
	for _, text := range []string{
		"k=; k=a; k=AB; n=aZ09-_7; plain; cat=hidden; =x; k=\"a=b\"",
		"a=BC.123456789abc; b=ABCD\x00Z; c=ABC\x00Y; d=\xffX; e=x\xff",
		"a=ab cd; b=xyz\t ; c=ab\r\ncd; d=\x7f\x01; e=0123456789abcdef",
		"n=" + strings.Repeat("A", 32) + "; n=" + strings.Repeat("b", 33) + "; d=Z",
	} {
		raw := []byte(text)
		for cut := 0; cut <= len(raw); cut++ {
			checkCookieEquivalence(t, g, raw, [][]byte{raw[:cut], nil, raw[cut:]})
		}
	}
}

func TestCookieStepOddLimits(t *testing.T) {
	forms := cookieTestSchema(t).Fields.Forms
	raw := []byte("a=; b=A; c=AB; d=ABC; e=ABCD; f=AB.CD; g=ABC.D; h=ABCD123; i=ABCD1234")
	for _, limits := range [][2]int{{1, 0}, {0, 1}, {7, 3}, {5, 7}, {0, 0}} {
		spec := CookieSpec{Forms: forms, MaxValueBytes: limits[0], MaxFormBytes: limits[1]}
		g, err := CompileCookieSchema(CookieSchema{Fields: spec})
		if err != nil {
			t.Fatal(err)
		}
		if s := g.fields.steps; s == nil || len(s.single) == 0 ||
			(s.cookieSteps == nil) != (limits[0] == 1 || limits[1] == 1) ||
			(len(s.blocks) != 0) != (limits == [2]int{}) {
			t.Fatalf("unexpected plan for limits %v", limits)
		}
		checkCookieEquivalence(t, g, raw, [][]byte{raw[:9], raw[9:25], raw[25:]})
	}
}

func TestCookieStepsWireBoundaries(t *testing.T) {
	h, gs := linePlans(t)
	g := gs[0]
	for _, n := range []int{1, 2, 3, 11, 12, 13, 31, 32, 33} {
		for _, end := range []string{";", ";k=1", " \t", "\tZ", "\x00", "\xff", "\n", "\r\n"} {
			compareCookieLine(t, h, g, []byte("Cookie: key="+strings.Repeat("a", n)+end+"\r\nNote: next\x00\r\n"))
		}
	}
	raw := []byte("id=ABC123abc; k=AA.234xyz; v=1234567890ABCD; lang=en\r\nNote: next")
	if n := testing.AllocsPerRun(100, func() {
		c := g.CookieHeaders()
		if !c.startLine(raw) {
			panic("missing header cursor")
		}
		var e CookieEvent
		for c.Next(&e, nil, false) {
		}
	}); n != 0 {
		t.Fatalf("wire cursor allocated %g times", n)
	}
}

func TestCookieBlockBreaks(t *testing.T) {
	// Adjacent low and high printable lanes exercise borrow and carry.
	for _, fill := range []uint64{0x2121212121212121, 0x7e7e7e7e7e7e7e7e} {
		for i := 0; i < 8; i++ {
			for c := 0; c < 256; c++ {
				word := fill&^(uint64(255)<<(8*i)) | uint64(c)<<(8*i)
				want := 8
				if c <= ' ' || c >= 127 || c == ';' {
					want = i
				}
				if got := bits.TrailingZeros64(cookieBreaks(word)) / 8; got != want {
					t.Fatalf("lane %d, byte %d: got %d, want %d", i, c, got, want)
				}
			}
		}
	}
}

func TestCookieBlockTransitions(t *testing.T) {
	q, err := CompileASCIIClassifier([]string{"([0-9]{5})+", "[a-z]+", "[a-z]+[.][a-z]+", "[A-Z]{2,15}"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookiePlan(CookieSpec{Forms: q})
	if err != nil || p.steps == nil {
		t.Fatal("missing compiled steps", err)
	}
	var moving, fixed bool
	for start, pair := range p.steps.blocks {
		block := pair.primary
		if block.mask == [2]uint64{} {
			continue
		}
		checkCookieBlock(t, q, start, block)
		state := block.next
		moving = moving || int(state) != start
		fixed = fixed || int(state) == start
	}
	if !moving || !fixed {
		t.Fatal("expected both advancing and stationary blocks")
	}
}

func checkCookieBlock(t *testing.T, q *ASCIIClassifier, start int, block cookieBlockStep) {
	t.Helper()
	// Every member of the mask must take the same edge at every
	// position, not merely return to the same state when repeated.
	state := uint16(start)
	for i := 0; i < 8; i++ {
		var next uint16
		for b, mask := range cookieMasks {
			if block.mask[0]&mask[0]|block.mask[1]&mask[1] == 0 {
				continue
			}
			dst := q.next[state][b]
			if dst == 0 || next != 0 && next != dst {
				t.Fatalf("nonuniform edge from %d at position %d", start, i)
			}
			next = dst
		}
		state = next
	}
	if state != block.next {
		t.Fatalf("state %d ends at %d, got %d", start, state, block.next)
	}
}

func TestCookieBlockDualAlphabet(t *testing.T) {
	// The hex counter advances at each position. Its broader neighbour
	// would drop the entire hex intersection after the first byte.
	q, err := CompileASCIIClassifier([]string{"[a-zA-Z0-9]+", "[0-9a-fA-F]{8}"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileCookieSchema(CookieSchema{Fields: CookieSpec{Forms: q}})
	if err != nil {
		t.Fatal(err)
	}
	blocks := g.fields.steps.blocks
	first := blocks[1]
	if first.primary.mask == [2]uint64{} || first.alt.mask == [2]uint64{} ||
		q.output[first.primary.next] != 1 || q.output[first.alt.next] != 3 {
		t.Fatalf("missing distinct alphanumeric and hex paths: %+v", first)
	}
	for start, pair := range blocks {
		for _, step := range [...]cookieBlockStep{pair.primary, pair.alt} {
			if step.mask == [2]uint64{} {
				continue
			}
			checkCookieBlock(t, q, start, step)
		}
	}
	raw := []byte("k=0a1B2c3D; k=zhYWxTVr; k=0a1B2c3g; k=abcdef0123456789; k=1234567!")
	checkCookieEquivalence(t, g, raw, [][]byte{raw[:5], raw[5:19], raw[19:]})
}

func TestCookieBlockEveryCut(t *testing.T) {
	q, err := CompileASCIIClassifier([]string{"([0-9]{5})+", "[a-z]+", "[a-z]+[.][a-z]+", "[A-Z]{2,15}"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := linePlans(t)
	raw := []byte("id=12345678901234567890; id=abcdefgh.abcd; label=Blue%20Lake+Park; k=\"new town\"; k=; n=ABCDEFGHJKLMN   ; z=Z")
	for _, limits := range [][2]int{{0, 0}, {7, 0}, {8, 7}, {9, 8}, {15, 9}, {16, 0}, {17, 15}, {0, 16}, {0, 17}} {
		g, err := CompileCookieSchema(CookieSchema{Fields: CookieSpec{Forms: q, MaxValueBytes: limits[0], MaxFormBytes: limits[1]}})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i <= len(raw); i++ {
			checkCookieEquivalence(t, g, raw, [][]byte{raw[:i], nil, raw[i:]})
		}
		compareCookieLine(t, h, g, []byte("Cookie: "+string(raw)+"\r\nNote: next\r\n"))
		// The first byte beyond the value limit is still wire framing.
		if n := limits[0]; n > 0 {
			prefix := "Cookie: id=" + strings.Repeat("a", n)
			for _, suffix := range []string{"; k=z", "\x00more; k=z", " ", " x", "\n", "é"} {
				compareCookieLine(t, h, g, []byte(prefix+suffix+"\r\nNote: next\r\n"))
			}
		}
	}
}

func TestCookieBlockBranchWithNoLoop(t *testing.T) {
	// Both alternatives stay live at the first byte. Only the larger
	// group should own the primary eight-byte transition.
	q, err := CompileASCIIClassifier([]string{"[0-9]{8}", "[a-z]{8}"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileCookieSchema(CookieSchema{Fields: CookieSpec{Forms: q}})
	if err != nil {
		t.Fatal(err)
	}
	step := g.fields.steps.blocks[1].primary
	var want [2]uint64
	for c := byte('a'); c <= 'z'; c++ {
		want[c>>6] |= 1 << (c & 63)
	}
	if step.mask != want || q.output[step.next] != 2 {
		t.Fatal("missed the larger uniform branch")
	}
	raw := []byte("a=abcdefgh; b=01234567; c=abcd1234; d=ABcdEfgh; e=abcdefghx")
	for cut := range raw {
		checkCookieEquivalence(t, g, raw, [][]byte{raw[:cut], nil, raw[cut:]})
	}
}

// Force a dictionary miss while a word and a positional window still
// need bytes from both sides of the handoff. The wide form has no pair DFA.
func TestCookieWideDictionaryContinuation(t *testing.T) {
	var word strings.Builder
	for a := byte('a'); a <= 'l'; a++ {
		for b := byte('A'); b <= 'L'; b++ {
			word.WriteByte(a)
			word.WriteByte(b)
		}
	}
	forms, err := CompileASCIIClassifier([]string{word.String(), "[a-zA-Z]+", "a.*"}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	window, err := CompileASCIIClassifier([]string{"aAaB", "aEaF"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := CompileFieldWindows(FieldWindow{0, 4, window, 20}, FieldWindow{8, 4, window, 32})
	if err != nil {
		t.Fatal(err)
	}
	dict, err := CompileExactIDs([]string{"a", "aZ", "a x", "\"a\""}, []uint16{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := linePlans(t)
	for _, limits := range [][2]int{{0, 0}, {25, 19}, {12, 1}, {1, 0}} {
		g, err := CompileCookieSchema(CookieSchema{Fields: CookieSpec{Forms: forms, MaxValueBytes: limits[0], MaxFormBytes: limits[1]}})
		if err != nil || g.fields.steps.cookieSteps != nil {
			t.Fatal("expected a single-byte grammar", err)
		}
		g, err = g.WithValueWindows(jobs)
		if err != nil {
			t.Fatal(err)
		}
		g, err = g.WithValueContains(1<<56, "aAaB", "aEaF")
		if err != nil {
			t.Fatal(err)
		}
		g, err = g.WithValueDictionary(dict)
		if err != nil {
			t.Fatal(err)
		}
		for n := 0; n < 8; n++ {
			prefix := word.String()[:18+n]
			for _, tail := range []string{"", " \t", " \x00x\t ", "\xff z", "\"", "a\x7fA"} {
				src := "k=" + prefix + tail + "; k=a x ; q=\"a\"; r=\"ab" + prefix + tail
				raw := []byte(src)
				checkCookieEquivalence(t, g, raw, [][]byte{raw[:3], raw[3:4], raw[4:12], raw[12:]})
				compareCookieLine(t, h, g, []byte("Cookie: "+src+"\r\nNext: x\n"))
			}
		}
		raw := []byte("k=" + word.String() + "; m=a; q=aZ")
		if n := testing.AllocsPerRun(50, func() {
			c := g.Read(raw)
			var e CookieEvent
			for c.Next(&e, nil, false) {
			}
		}); n != 0 {
			t.Fatalf("allocated %g times", n)
		}
	}
}
