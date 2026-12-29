package ragel

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestStableQueueMatchesStagedDecode(t *testing.T) {
	type output struct {
		norm     []byte
		from, to []int32
		stats    StreamStats
	}
	var sd streamDecoder
	decode := func(raw []byte, capacity int, staged bool) (output, bool) {
		sd.reset(len(raw))
		words := normEndpointWords(capacity)
		x := output{norm: make([]byte, capacity), from: make([]int32, words), to: make([]int32, words)}
		for i := range raw {
			sd.stepRawByte(raw, i, x.norm, x.from, x.to, &x.stats)
		}
		if staged {
			sd.drainStaged(true, x.norm, x.from, x.to, &x.stats)
		}
		sd.finish(x.norm, x.from, x.to, &x.stats)
		return x, x.stats.HasDecoded && !sd.s1FlagsChecked
	}
	for _, tc := range []struct {
		text   string
		direct bool
	}{
		{"Prefix%41Blue%20雪", true},
		{"%2541", false},
		{"%41" + strings.Repeat("B", 1078), true},
		{"%41" + strings.Repeat("B", 1079), true},
		{"%41" + strings.Repeat("B", 1080), false},
		{strings.Repeat("A", 2048) + "%41", false},
		{"%2b%2F%2a", false},
		{"%41%42%43", true},
		{"%41/one/02/name+field&count=0%2B", true},
		{"%26amp%3B", false},
		{"%2Fnote%2A%2F", false},
		{"%3Cx%3E", false},
		{"%3Cname%3E", true},
		{"%41%20%20%20%20%20%20%20", true},
		{"%20%20%20%20%20%20%20%20", true},
		{"%41%3A%20%20%20%20%20%20雪", true},
		{"%30x2e%30x2e", false},
		{"%27abc%27", true},
		{"%27%27", false},
	} {
		raw := []byte(tc.text)
		for _, capacity := range []int{len(raw), denseNormLimit + 1} {
			got, direct := decode(raw, capacity, false)
			want, _ := decode(raw, capacity, true)
			if direct != tc.direct || !reflect.DeepEqual(got, want) {
				t.Fatalf("length %d capacity %d direct %t, want %t, decoded %q vs %q", len(raw), capacity, direct, tc.direct, got.norm[:got.stats.NormLen], want.norm[:want.stats.NormLen])
			}
		}
	}
}

func TestReuseDecodeQueuesAcrossEngines(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	pure := p.PureGoView()
	shared, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	opts := StreamOptions{EnableInlineDecode: true, EnableSketch12: true, CollectMorphology: true, MaxDecodeBytes: 65537}
	for i, text := range []string{
		strings.Repeat("AS%2541%2520", 480),
		"%42",
		strings.Repeat("ab%2543AS", 360),
		strings.Repeat("x%2b%41%20", 880),
		"blue%41",
		strings.Repeat("xy%41AS", 9200),
		"%252541",
		strings.Repeat("AS%20", 777),
	} {
		raw := []byte(text)
		engine := p
		if i == 2 || i == 5 {
			engine = pure
		}
		ref, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, sc := range []*Scratch{shared, ref} {
			if _, err := engine.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
		}
		if !reflect.DeepEqual(shared.Stats, ref.Stats) || !reflect.DeepEqual(shared.NormBytes(), ref.NormBytes()) {
			t.Fatalf("stale decoder data at step %d", i)
		}
		for j := range ref.NormBytes() {
			x, y := ref.NormRawRange(j, j+1)
			a, b := shared.NormRawRange(j, j+1)
			if x != a || y != b {
				t.Fatalf("stale mapping at step %d byte %d", i, j)
			}
		}
		if err := ref.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPercentForkProbe(t *testing.T) {
	// Every pair of bytes after a percent sign, including truncated
	// escapes at the decode limit. The full decoder defines the fork.
	var sd streamDecoder
	raw := []byte("href=%00%AF")
	const at = 5
	var stats StreamStats
	for i := 0; i < 1<<16; i++ {
		raw[at+1], raw[at+2] = byte(i>>8), byte(i)
		for _, end := range []int{at + 1, at + 2, at + 3, len(raw)} {
			sd.decLimit = end
			var ref StreamStats
			step := decodeOneStep(nil, raw[at:end], raw[:at], 0, false, false, false, false, false, false, -1, &ref)
			if sd.changesAt(raw, at, &stats) != step.changed {
				t.Fatalf("probe mismatch at %x", raw[:end])
			}
		}
	}
	sd.seenPlus, sd.s0.convertQueryPlus, sd.decLimit = true, true, 2
	if !sd.changesAt([]byte("+%"), 1, &stats) {
		t.Fatal("translated plus in prefix did not cause a fork")
	}
	if !reflect.DeepEqual(stats, StreamStats{}) {
		t.Fatal("probe changed live counters")
	}
}

func TestPercentASCIIEndpoints(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	const hex = "0123456789ABCDEF"
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for b := byte(32); b < 128; b++ {
			raw := []byte{'%', hex[b>>4], hex[b&15]}
			if _, err = engine.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 3}, sc); err != nil {
				t.Fatal(err)
			}
			out := sc.NormBytes()
			if len(out) != 1 || out[0] != asciiLowerLUT[b] || sc.Stats.URLEncBytes != 3 {
				t.Fatalf("%s decoded as %q, encoded bytes %d", raw, out, sc.Stats.URLEncBytes)
			}
			if from, to := sc.NormRawRange(0, 1); from != 0 || to != 3 {
				t.Fatalf("%s mapped to [%d,%d)", raw, from, to)
			}
		}
	}
}

func TestDecodeQueueHistory(t *testing.T) {
	// Retain the last ten emitted bytes even if the consumer has
	// already advanced past part or all of the live history.
	for _, capacity := range []int{16, 17, 30, 1081, decodeStageBufCap} {
		var q decodeStageBuf
		q.ensure(capacity)
		cut := 0
		for n := 0; n < 16*capacity; n++ {
			if q.tail == len(q.data) {
				q.head = q.tail - cut%15
				cut++
			}
			pending, full := q.tail-q.head, q.tail == len(q.data)
			q.push(byte(n), int32(n*2), int32(n*2+2))
			if full && (q.head != 0 || q.tail != pending+1) {
				t.Fatalf("changed drain point at step %d: head=%d tail=%d pending=%d", n, q.head, q.tail, pending)
			}
			trail := q.trail()
			if len(trail) != min(n+1, 10) || q.tail-q.head != pending+1 {
				t.Fatalf("capacity %d step %d history %d pending %d", capacity, n, len(trail), q.tail-q.head)
			}
			for i, b := range trail {
				if b != byte(n+1-len(trail)+i) {
					t.Fatalf("step %d history %x", n, trail)
				}
			}
			if !full {
				continue
			}
			for j := q.head; j < q.tail; j++ {
				k := n + 1 - q.tail + j
				if q.data[j] != byte(k) || q.rawFrom[j] != int32(2*k) || q.rawTo[j] != int32(2*k+2) {
					t.Fatalf("capacity %d step %d wrong queued byte or endpoints at %d", capacity, n, j)
				}
			}
		}
		q.reset()
		if len(q.trail()) != 0 {
			t.Fatal("old history after reset")
		}
	}
}

func TestOrdinaryDecodeStep(t *testing.T) {
	// The queues bypass decodeOneStep for these bytes, even with
	// active lookbehind, a pending tag or a CSS escape in progress.
	for i, trigger := range decodeLead {
		if trigger != 0 {
			continue
		}
		src := []byte{byte(i), '1', '2', ';'}
		for pass := 0; pass < 3; pass++ {
			st := StreamStats{CommentHits: 1}
			before := st
			got := decodeOneStep(nil, src, []byte("a+bc&d<e\\"), pass, true, true, true, true, true, true, 2, &st)
			want := decodeStepResult{consumed: 1, emitLen: 1, emit: [3]byte{asciiLowerLUT[i]}}
			if got != want || !reflect.DeepEqual(st, before) {
				t.Fatalf("ordinary byte %#x changed pass %d: %+v", i, pass, got)
			}
		}
	}
}

// Compare the final candidate, including JWT placement, against the full
// classifier without trusting a histogram outside the candidate's bounds.
func TestBase64CandidateHistogram(t *testing.T) {
	for _, s := range []string{
		"abcdefghijklmnopqrstuvwx", "ABCDEFGHIJKLMNOPQRSTUVWX",
		"Ab0123456789_-+/abcd==", "///::::a-ZZZZZZZzzzzzzzzz=",
		"  ZXN0YWJsaXNoZWQgdGV4dA== ", "eyJrZXkiOjF9",
		"eyJrZXkiOjF9.ZXN0YWJsaXNoZWQgdGV4dA==",
		strings.Repeat("ZGVtbyB0ZXh0", 57) + "_",
		strings.Repeat("a", 680) + "A", "A." + strings.Repeat("x", 65536),
	} {
		var sc Scratch
		raw := []byte(s)
		for _, b := range raw {
			sc.rawFreq[b]++
			sc.Stats.RawByteMask[b>>6] |= 1 << (b & 63)
		}
		sc.finishHistogram(len(raw))
		for _, limit := range []int{12, 16, 24, 64, 679, 680, 681, len(raw)} {
			for _, usePfx := range []bool{false, true} {
				var t0 b64Tracker
				if usePfx {
					t0.resetWithPrefix([3]byte{'e', 'y', 'J'}, 3)
				} else {
					t0.reset()
				}
				for i, b := range raw[:min(len(raw), limit)] {
					t0.step(b, i, i%2 == 0)
				}
				t1 := t0
				var a, b [512]byte
				s0, s1 := sc.Stats, sc.Stats
				f0 := t0.finish(raw, limit, &a, &s0, false)
				f1 := t1.finish(raw, limit, &b, &s1, true)
				if f0 != f1 || t0 != t1 || s0.B64Len != s1.B64Len || a != b {
					t.Fatalf("Base64 projection changed for length %d limit %d pfx=%v", len(raw), limit, usePfx)
				}
			}
		}
	}
}

func TestBase64ResumeAfterPaddingAndJWT(t *testing.T) {
	prevPfx, _ := Base64PriorityPrefix()
	SetBase64PriorityPrefix([3]byte{'e', 'y', 'J'})
	defer SetBase64PriorityPrefix(prevPfx)

	b := NewBuilder()
	b.GateToggle(CtxMarkdownFence, b.Lit("\x60\x60\x60"))
	b.RuleFlag(b.Flag("text"), b.Lit("text"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, ref)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	const suffix = ".eyJrZXkiOjF9. ZGVtbyB0ZXh0IHNhbXBsZQ== "
	for pad := 0; pad < 32; pad++ {
		head := strings.Repeat("!", pad)
		for _, token := range []string{"Y29udGVudA==", "QWxwaGEtYmV0YQ=", "abcdey=", "eyJ" + strings.Repeat("a", 8),
			"eyJ" + strings.Repeat("A", 9), "eyJ" + strings.Repeat("z", 317), "eyJ" + strings.Repeat("a", 318),
			"eyJ" + strings.Repeat("z", 512) + "eyJrZXkiOjF9"} {
			raw := []byte(head + token + suffix + "\x60\x60\x60" + token + "==" + suffix)
			for _, limit := range []int{pad + len(token), pad + len(token) + 2, len(raw)} {
				opts.MaxDecodeBytes = limit
				if _, err := p.ScanStream(raw, 0, opts, got); err != nil {
					t.Fatal(err)
				}
				if _, err := ref.ScanStream(raw, 0, opts, want); err != nil {
					t.Fatal(err)
				}
				if got.Stats != want.Stats || !bytes.Equal(got.B64Bytes(), want.B64Bytes()) ||
					got.b64State.pfxMatched != want.b64State.pfxMatched ||
					got.b64State.pfxMatched && (got.b64State.pfxStart != want.b64State.pfxStart || got.b64State.pfxEnd != want.b64State.pfxEnd || got.b64State.pfxInFence != want.b64State.pfxInFence) {
					t.Fatalf("padding=%d token=%d limit=%d changed Base64 or priority-prefix evidence", pad, len(token), limit)
				}
			}
		}
	}
}

func TestWholeTokenBase64Parity(t *testing.T) {
	prevPfx, _ := Base64PriorityPrefix()
	SetBase64PriorityPrefix([3]byte{'e', 'y', 'J'})
	defer SetBase64PriorityPrefix(prevPfx)

	b := NewBuilder()
	hits := b.Slot("hits")
	b.OnMatch(b.Lit("yield"), func(c *ActionCtx) { c.AddSlot(hits, 1) })
	b.GateToggle(CtxMarkdownFence, b.Lit("\x60\x60\x60"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, ref)
	opts := contentOptions()
	opts.ContentMinBytes = 0
	const token = "ZGVtbyB0ZXh0IHNhbXBsZQ"
	parts := []string{
		strings.Repeat("abc123", 50), strings.Repeat("a", 96) + "Z",
		"ey" + strings.Repeat("a", 32), "eyJrZXkiOjF9",
		token, token + "==", token + "-_", strings.Repeat(token, 34), "abc\x80" + token,
	}
	for _, prefix := range []string{"", "yield", "eyJrZXkiOjF9. ", ".\x60\x60\x60."} {
		for _, part := range parts {
			raw := []byte(prefix + part)
			for _, n := range []int{11, 12, 16, len(raw) - 1, len(raw)} {
				opts.MaxDecodeBytes = n
				if _, err := p.ScanStream(raw, 0, opts, got); err != nil {
					t.Fatal(err)
				}
				if _, err := ref.ScanStream(raw, 0, opts, want); err != nil {
					t.Fatal(err)
				}
				splitA, repA := got.Base64Boundary()
				splitB, repB := want.Base64Boundary()
				if got.Stats != want.Stats || got.Slot(hits) != want.Slot(hits) || splitA != splitB || repA != repB ||
					!bytes.Equal(got.B64Bytes(), want.B64Bytes()) || got.b64State.pfxMatched != want.b64State.pfxMatched ||
					got.Stats.B64Len > 0 && got.b64State.bestFrom != want.b64State.bestFrom {
					t.Fatalf("prefix=%d bytes=%d limit=%d changed token evidence", len(prefix), len(raw), n)
				}
				for k := 0; k < got.Stats.B64Len; k++ {
					lo, hi, ok := got.TrackRawRange(TrackBase64, k, k+1)
					x, y, valid := want.TrackRawRange(TrackBase64, k, k+1)
					if lo != x || hi != y || ok != valid {
						t.Fatalf("prefix=%d bytes=%d limit=%d mapping at %d", len(prefix), len(raw), n, k)
					}
				}
			}
		}
	}
}

func TestBase64BlockRunOrdering(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("punctuation"), b.Lit("!!"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ref := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, ref)
	opts := contentOptions()
	opts.ContentMinBytes = 0

	// The middle block can finish an earlier token, hold tied interior
	// runs, or start a token continuing into the last block. Keep the
	// earliest maximum and its byte interval even below the decode cutoff.
	for _, before := range []int{0, 1, 7, 12, 15} {
		for _, after := range []int{0, 1, 8, 12, 15} {
			raw := []byte(strings.Repeat("!", 16-before) + strings.Repeat("A", before) +
				strings.Repeat(".", 16) + strings.Repeat("B", after) + strings.Repeat("!", 16-after))
			for _, bits := range []uint16{0, 1, 2, 0x8000, 0x7ffe, 0xfffe, 0x7fff, 0xffff,
				0x5555, 0xaaaa, 0xf00f, 0x06cd, 0x3e7c, 0x7f7f, 0xe7ce, 0xc3fc} {
				for j := 0; j < 16; j++ {
					raw[16+j] = ".C"[bits>>j&1]
				}
				if _, err := p.ScanStream(raw, 0, opts, got); err != nil {
					t.Fatal(err)
				}
				if _, err := ref.ScanStream(raw, 0, opts, want); err != nil {
					t.Fatal(err)
				}
				a, z := &got.b64State, &want.b64State
				if a.bestFrom != z.bestFrom || a.bestTo != z.bestTo || a.bestInFence != z.bestInFence ||
					got.Stats != want.Stats || !bytes.Equal(got.B64Bytes(), want.B64Bytes()) {
					t.Fatalf("mask=%04x before=%d after=%d: got [%d,%d), want [%d,%d)", bits,
						before, after, a.bestFrom, a.bestTo, z.bestFrom, z.bestTo)
				}
			}
		}
	}
}

func TestQueueCountersResume(t *testing.T) {
	var input [decodeStageBufCap]byte
	for _, b := range []byte{' ', '\n', 'a', 0, 255} {
		for i := range input {
			if i%5 < 2 {
				input[i] = b
			} else {
				input[i] = byte(i % 128)
			}
		}
		for _, n := range []int{0, 1, 3, 4, 7, 8, 9, 127, 128, 131, 512, 1079, 1080, len(input)} {
			var fast, slow streamDecoder
			fast.normTrimAcc.reset()
			slow.normTrimAcc.reset()
			var got, want StreamStats
			at := fast.foldNormASCII(input[:n], &got)
			for i, c := range input[:n] {
				if i >= at {
					accumNormByteStats(c, i, &fast, &got)
				}
				accumNormByteStats(c, i, &slow, &want)
			}
			if got != want || fast.normTrimAcc != slow.normTrimAcc || fast.decUTF8State != slow.decUTF8State || fast.decRune != slow.decRune {
				t.Fatalf("byte=%x len=%d committed=%d got %+v want %+v", b, n, at, fast.normTrimAcc, slow.normTrimAcc)
			}
		}
	}
}

func TestPercentHexAlphabet(t *testing.T) {
	for b := 0; b <= 255; b++ {
		want := strings.IndexByte("0123456789abcdef", byte(b))
		if b >= 'A' && b <= 'F' {
			want = b - 'A' + 10
		}
		if got := unhexByte(byte(b)); got != want || isHexByte(byte(b)) != (want >= 0) {
			t.Fatalf("hex byte %02x: digit %d valid %t, want %d", b, got, isHexByte(byte(b)), want)
		}
	}
}

func TestBase64WordPreview(t *testing.T) {
	tags := Base64WordTags()
	for _, s := range []string{
		"", "a", "abcdefghijklmnop", "ABCDEF0123456789", "AbCdEf01234567890",
		"bGlnaHQgYmx1ZSBza3kgYW5kIGdyZWVuIHRyZWVz",
		strings.Repeat("QUFC", 175) + "a", "a" + strings.Repeat("QUFC", 200),
		strings.Repeat("YWJj", 8), strings.Repeat("YWJj", 7) + "IGQ",
		strings.Repeat("YWJj", 7) + "IGQ_", strings.Repeat("YWJj", 7) + "KG4-",
	} {
		b := []byte(s)
		var bucket byte
		for _, c := range b {
			bucket |= tags[c]
		}
		var tracker b64Tracker
		tracker.reset()
		for i, c := range b {
			tracker.step(c, i, false)
		}
		var buf [512]byte
		var stats StreamStats
		tracker.finish(b, len(b), &buf, &stats, false)
		if Base64WordPreview(b, bucket|0xf8) != (stats.B64Len > 0) {
			t.Fatalf("preview disagrees at length %d", len(s))
		}
	}
}

// A block may contain ordinary leads before the first substitution. The
// suffix proving a lead literal can extend past the block, and a substitution
// can create a new neighbor for that same byte in the following queue.
func TestDecodeQueueLiteralPrefixParity(t *testing.T) {
	b := NewBuilder()
	calls := b.Slot("calls")
	type event struct {
		track                TrackKind
		start, end, from, to int
	}
	var events []event
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		c.AddSlot(calls, 1)
		events = append(events, event{c.Track(), c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd()})
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	opts := StreamOptions{EnableInlineDecode: true, EnableSketch12: true, CollectMorphology: true, EnableWindowEntropy: true}
	for lane := 0; lane < 16; lane++ {
		for _, n := range []int{0, 1072, decodeStageBufCap - 16} {
			prefix := "%41" + strings.Repeat("b", n+lane+15)
			for _, fragment := range []string{
				"%26%2561mp;!%2521", " & note\tline%252520item!",
				"<note>雪!%26amp;", "café\nnext & day!%2521",
			} {
				raw := []byte(prefix + fragment + strings.Repeat("page & part%20two! ", 72))
				// End inside a lead, at a callback boundary, or after live drains.
				for _, budget := range []int{len(prefix) + 2, len(prefix) + len(fragment), len(raw)} {
					opts.MaxDecodeBytes = budget
					events = nil
					ctx, err := p.ScanStream(raw, 0, opts, got)
					if err != nil {
						t.Fatal(err)
					}
					native := events
					events = nil
					ref, err := q.ScanStream(raw, 0, opts, want)
					if err != nil {
						t.Fatal(err)
					}
					checkNativeSpan(t, got, want, calls, len(raw), budget)
					if ctx != ref || !reflect.DeepEqual(native, events) {
						t.Fatalf("context or callbacks differ at lane %d, length %d, budget %d", lane, len(raw), budget)
					}
				}
			}
		}
	}
}
