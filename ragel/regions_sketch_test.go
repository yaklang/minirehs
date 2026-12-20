package ragel

import (
	"bytes"
	"testing"
)

type testRegionKeys struct {
	keys [maxWideDeferredBytes - 2]uint32
	n    int
}

func (p *testRegionKeys) Reset()                   { p.n = 0 }
func (*testRegionKeys) Step(*ActionCtx, byte) bool { return false }
func (*testRegionKeys) OnEOF(*ActionCtx)           {}
func (*testRegionKeys) EOFOnly() bool              { return true }
func (p *testRegionKeys) DeferRegionRawSketch12(n int) []uint32 {
	switch n {
	case 5:
		return nil
	case 6:
		return p.keys[:n-3] // decline with an insufficient buffer
	}
	p.n = n - 2
	return p.keys[:p.n]
}

type testWideRegionKeys struct{ testRegionKeys }

func (*testWideRegionKeys) RegionRawSketchLimit() int { return maxWideDeferredBytes }

type testPackedRegionKeys struct {
	testWideRegionKeys
	packed int
}

func (s *testPackedRegionKeys) Reset() {
	s.testWideRegionKeys.Reset()
	s.packed = 0
}

func (s *testPackedRegionKeys) DeferRegionPackedSketch12(n int) []uint32 {
	if n <= 256 || n == 511 {
		return nil
	}
	if n == maxWideDeferredBytes || n == 777 {
		return s.keys[:(n+3)/4-1]
	}
	s.packed = n
	return s.keys[:(n+3)/4]
}

func TestDeferredRegionSketch(t *testing.T) {
	b := NewBuilder()
	slot := b.Slot("callbacks")
	b.OnMatch(b.LitI("AS"), func(c *ActionCtx) { c.AddSlot(slot, 1) })
	newReceiver := func() TrackState { return &testPackedRegionKeys{} }
	id := b.RegisterTrackState("keys", true, newReceiver)
	other := b.RegisterTrackState("also keys", true, newReceiver)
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
	ref := p.PureGoView()
	eager, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer eager.Close()

	inputs := [][]byte{nil, []byte("%41%53x"), []byte("Z3JlZW4gYmFza2V0IGxpc3Q=")}
	for n := 1; n <= maxDeferredBytes+1; n++ {
		// Place a callback at every possible commit boundary, including
		// both sides of the buffered Go sketch and the native handoff.
		for split := 0; split < n; split++ {
			raw := bytes.Repeat([]byte{'q'}, n)
			copy(raw[split:], "AS")
			inputs = append(inputs, raw)
		}
	}
	for _, n := range []int{130, 255, 256, 257, 511, 512, maxWideDeferredBytes - 1, maxWideDeferredBytes, maxWideDeferredBytes + 1, 770, 771, 772, 777, 1025, 3061, 3062, 3063, 3064, 3065} {
		for _, split := range []int{0, 1, 3, 31, 64, 127, n / 2, n - 3, n - 2, n - 1} {
			raw := make([]byte, n)
			for j := range raw {
				raw[j] = byte(23*j + split)
			}
			copy(raw[split:], "AS")
			inputs = append(inputs, raw)
		}
	}
	for _, opt := range []StreamOptions{
		{EnableSketch12: true, EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true, SkipSubMachines: 1 << other},
		{EnableSketch12: true}, // ambiguous ownership
		{SkipSubMachines: 1 << other},
		{EnableSketch12: true, SkipSubMachines: 1 << other},
	} {
		if err := r.SetSyntaxPlan(func(i int) SyntaxOptions {
			if i%13 == 7 {
				return SyntaxOptions{Languages: SyntaxAll, FieldProfile: true, Field: FieldIdentity}
			}
			return SyntaxOptions{}
		}); err != nil {
			t.Fatal(err)
		}
		seen := 0
		visit := func(i int, raw []byte, sc *Scratch) {
			seen++
			if _, err := ref.ScanStream(raw, 0, opt, eager); err != nil {
				t.Fatal(err)
			}
			state := sc.TrackSubState(TrackRaw, id).(*testPackedRegionKeys)
			n := len(raw)
			eligible := opt.EnableSketch12 && opt.SkipSubMachines != 0 && i%13 != 7
			compact := eligible && n > 256 && n <= maxPackedDeferredBytes && n != 511 && n != maxWideDeferredBytes && n != 777
			want := eligible && n >= 7 && n <= maxWideDeferredBytes && !compact
			got := sc.Stats
			if (state.n != 0) != want || want && state.n != n-2 {
				t.Fatalf("input %d size %d keys %d want transfer %t", i, n, state.n, want)
			}
			if compact {
				if state.packed != n || got.RawSketch12 != [12]float32{} {
					t.Fatalf("input %d, size %d, invalid transfer %d", i, n, state.packed)
				}
				var key uint32
				for j, b := range raw {
					key = key<<8 | uint32(asciiLowerLUT[b])
					if (j%4 == 3 || j == n-1) && state.keys[j/4] != key {
						t.Fatalf("input %d byte %d key %x want %x", i, j, state.keys[j/4], key)
					}
				}
				got.RawSketch12 = eager.Stats.RawSketch12
			} else if state.packed != 0 {
				t.Fatalf("input %d unexpected packed transfer", i)
			}
			if want {
				if got.RawSketch12 != [12]float32{} {
					t.Fatal("eager and deferred output")
				}
				var k uint32
				for j, b := range raw {
					k = k<<8 | uint32(asciiLowerLUT[b])
					if j >= 2 && state.keys[j-2] != k {
						t.Fatalf("input %d, byte %d, key %x want %x", i, j, state.keys[j-2], k)
					}
				}
				// Rebuild from committed keys alone.
				a := sketchAccum{cnt: 3, g3: uint64(state.keys[0])}
				for _, key := range state.keys[1:state.n] {
					a.push(byte(key))
				}
				a.finish(&got.RawSketch12)
			}
			if got != eager.Stats || sc.TrackSlot(TrackRaw, slot) != eager.TrackSlot(TrackRaw, slot) {
				t.Fatalf("inconsistent statistics or callbacks at input %d", i)
			}
		}
		if err := r.Begin(0, opt, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for i, raw := range inputs {
			if ok, err := r.Push(i, raw); err != nil || !ok {
				t.Fatalf("push %d, ok=%t, err=%v", i, ok, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != len(inputs) {
			t.Fatalf("finish visits=%d err=%v", seen, err)
		}
	}
}

func TestRegionSketchReceiverSwitch(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("word"), b.Lit("blue"))
	newReceiver := func() TrackState { return &testRegionKeys{} }
	a := b.RegisterTrackState("first", true, newReceiver)
	z := b.RegisterTrackState("second", true, newReceiver)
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
	for _, active := range []SubMachineID{a, z, a, z} {
		opts := StreamOptions{EnableSketch12: true, SkipSubMachines: (1<<a | 1<<z) &^ (1 << active)}
		for _, raw := range []string{"blue sky", "short", "green", "abcdef", "blue fields", string(bytes.Repeat([]byte("x"), maxDeferredBytes+1))} {
			visited := false
			if err := r.Begin(0, opts, RegionLimits{}, func(_ int, input []byte, sc *Scratch) {
				visited = true
				state := sc.TrackSubState(TrackRaw, active).(*testRegionKeys)
				if len(input) < 7 || len(input) > maxDeferredBytes {
					if state.n != 0 || sc.Stats.RawSketch12 == [12]float32{} {
						t.Fatalf("size %d: missing eager sketch", len(input))
					}
				} else if state.n != len(input)-2 || sc.Stats.RawSketch12 != [12]float32{} {
					t.Fatalf("active %d got %d keys for %q", active, state.n, input)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if ok, err := r.Push(0, []byte(raw)); !ok || err != nil {
				t.Fatalf("push %v %v", ok, err)
			}
			if _, err := r.Finish(); err != nil || !visited {
				t.Fatalf("finish %v %v", visited, err)
			}
		}
	}
}

type testRegionNormKeys struct {
	testWideRegionKeys
	eof, early bool
	norm       int
}

func (r *testRegionNormKeys) Reset() {
	r.n, r.norm, r.eof, r.early = 0, 0, false, false
}
func (r *testRegionNormKeys) OnEOF(c *ActionCtx) { r.eof = c.Track() == TrackRaw }
func (r *testRegionNormKeys) DeferRegionNormSketch12(n int) []uint32 {
	r.early = !r.eof
	if n == 4 {
		return r.keys[:1]
	} // decline with a short slice
	r.norm = n - 2
	return r.keys[:r.norm]
}

func TestDeferredRegionNormalizedSketch(t *testing.T) {
	b := NewBuilder()
	slot := b.Slot("calls")
	b.OnMatch(b.Lit("AS"), func(c *ActionCtx) { c.AddSlot(slot, 1) })
	id := b.RegisterTrackState("views", true, func() TrackState { return &testRegionNormKeys{} })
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
	ref := p.PureGoView()
	eager, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer eager.Close()
	inputs := []string{"red%20fox", "%2541%2542", "%41%42%43", "%41%42%43%44", "%41%42AS", "a%20b", "a%20bc", "notEncoded", "A%2BB+C", "A%00%FEZ", "%25%32%46x%41y", "%zzAS"}
	for _, n := range []int{32, 64, 127, 128, 129, 255, 256, 257, 383, 384, 510, 767, 768, 769} {
		pad := string(bytes.Repeat([]byte{'p'}, n-5))
		inputs = append(inputs, "AS"+pad+"%41", pad+"%41AS")
	}
	for _, cap := range []int{0, 7, 64} {
		seen, accepted := 0, 0
		opt := StreamOptions{EnableSketch12: true, EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true, MaxDecodeBytes: cap}
		visit := func(i int, raw []byte, sc *Scratch) {
			seen++
			if _, err := ref.ScanStream(raw, 0, opt, eager); err != nil {
				t.Fatal(err)
			}
			state := sc.TrackSubState(TrackRaw, id).(*testRegionNormKeys)
			if state.early || !bytes.Equal(sc.NormBytes(), eager.NormBytes()) {
				t.Fatalf("late raw EOF or wrong decoding at %d", i)
			}
			got := sc.Stats
			want := state.n > 0 && got.HasDecoded && got.NormLen >= 3 && got.NormLen != 4
			if (state.norm != 0) != want {
				t.Fatalf("size %d cap %d input %d: norm keys=%d, want transfer=%t", len(raw), cap, i, state.norm, want)
			}
			if state.n != 0 {
				got.RawSketch12 = eager.Stats.RawSketch12
			}
			if want {
				accepted++
				if state.norm != got.NormLen-2 || got.NormSketch12 != [12]float32{} {
					t.Fatalf("duplicate or partial transfer at %d", i)
				}
				a := sketchAccum{cnt: 3, g3: uint64(state.keys[0])}
				for _, key := range state.keys[1:state.norm] {
					a.push(byte(key))
				}
				a.finish(&got.NormSketch12)
			}
			if got != eager.Stats || sc.TrackSlot(TrackRaw, slot) != eager.TrackSlot(TrackRaw, slot) || sc.TrackSlot(TrackDecoded, slot) != eager.TrackSlot(TrackDecoded, slot) {
				t.Fatalf("input %d, cap %d: eager and deferred outputs differ", i, cap)
			}
		}
		if err := r.Begin(0, opt, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for i, s := range inputs {
			if ok, err := r.Push(i, []byte(s)); !ok || err != nil {
				t.Fatalf("push %d: %v", i, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != len(inputs) || accepted == 0 {
			t.Fatalf("visited %d, accepted %d, error %v", seen, accepted, err)
		}
	}
}

type testRegionPreference struct {
	testRegionKeys
	opted, rawEOF bool
	raw           [12]float32
}

func (r *testRegionPreference) Reset() { *r = testRegionPreference{} }
func (r *testRegionPreference) PreferRegionNormalizedSketch12(n int) bool {
	r.opted = n != maxPackedDeferredBytes+2
	return r.opted
}
func (r *testRegionPreference) OnEOF(c *ActionCtx) {
	if c.Track() == TrackRaw {
		r.rawEOF = true
		r.raw = c.Stats().RawSketch12
	}
}

func TestRegionNormalizedSketchPreference(t *testing.T) {
	b := NewBuilder()
	hit := b.Slot("hit")
	b.OnMatch(b.Lit("AS"), func(c *ActionCtx) { c.AddSlot(hit, 1) })
	id := b.RegisterTrackState("preferred", true, func() TrackState { return &testRegionPreference{} })
	other := b.RegisterTrackState("other", true, func() TrackState { return &testRegionKeys{} })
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
	ref := p.PureGoView()
	eager, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer eager.Close()
	if err := r.SetSyntaxPlan(func(i int) SyntaxOptions {
		if i == 16 {
			return SyntaxOptions{Languages: SyntaxAll, FieldProfile: true, Field: FieldIdentity}
		}
		return SyntaxOptions{}
	}); err != nil {
		t.Fatal(err)
	}
	// Move an edit across the raw callbacks, EOF and the decode cap.
	// Repeat with empty output, a declined transfer and a reused lane.
	const limit = maxPackedDeferredBytes
	mid := bytes.Repeat([]byte("Az28c"), 1540)
	copy(mid[37:], "AS")
	copy(mid[3801:], "AS")
	var inputs [][]byte
	for _, n := range []int{limit, limit + 1, limit + 2, len(mid)} {
		for _, at := range []int{0, 35, 1079, n - 3, -1} {
			raw := bytes.Clone(mid[:n])
			if at >= 0 {
				copy(raw[at:], "%41")
			}
			inputs = append(inputs, raw)
		}
	}
	inputs = append(inputs, bytes.Repeat([]byte("%00"), 1300), bytes.Repeat([]byte("\u200b"), 1300))
	for _, opt := range []StreamOptions{
		{EnableSketch12: true, EnableInlineDecode: true, SkipSubMachines: 1 << other, CollectMorphology: true, EnableBase64Peek: true},
		{EnableSketch12: true, EnableInlineDecode: true, SkipSubMachines: 1 << other, MaxDecodeBytes: 8},
		{EnableSketch12: true, EnableInlineDecode: true},
		{EnableSketch12: true, SkipSubMachines: 1 << other},
		{EnableInlineDecode: true, SkipSubMachines: 1 << other},
	} {
		seen := 0
		visit := func(i int, raw []byte, sc *Scratch) {
			seen++
			if _, err := ref.ScanStream(raw, 0, opt, eager); err != nil {
				t.Fatal(err)
			}
			got := sc.Stats
			state := sc.TrackSubState(TrackRaw, id).(*testRegionPreference)
			want := opt.EnableInlineDecode && opt.EnableSketch12 && opt.SkipSubMachines != 0 && len(raw) > limit && len(raw) != limit+2 && i != 16
			if state.opted != want || !state.rawEOF {
				t.Fatalf("input %d: opted %v, want %v, EOF %v", i, state.opted, want, state.rawEOF)
			}
			if want {
				if i == len(inputs)-1 && opt.MaxDecodeBytes == 0 && (!got.HasDecoded || got.NormLen != 0) {
					t.Fatal("test did not exercise an empty normalized view")
				}
				if state.raw != [12]float32{} {
					t.Fatalf("input %d: premature raw sketch", i)
				}
				if eager.Stats.HasDecoded && eager.Stats.NormLen > 0 {
					if got.RawSketch12 != [12]float32{} {
						t.Fatalf("input %d: incomplete raw prefix exposed", i)
					}
					got.RawSketch12 = eager.Stats.RawSketch12
				}
			} else if state.raw != eager.Stats.RawSketch12 {
				t.Fatalf("input %d: raw sketch hidden", i)
			}
			if got != eager.Stats || !bytes.Equal(sc.NormBytes(), eager.NormBytes()) || sc.TrackSlot(TrackRaw, hit) != eager.TrackSlot(TrackRaw, hit) || sc.TrackSlot(TrackDecoded, hit) != eager.TrackSlot(TrackDecoded, hit) {
				t.Fatalf("input %d: eager mismatch with %+v", i, opt)
			}
		}
		if err := r.Begin(0, opt, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for i, raw := range inputs {
			if ok, err := r.Push(i, raw); err != nil || !ok {
				t.Fatalf("push %d: %v", i, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != len(inputs) {
			t.Fatalf("finish %v, visited %d", err, seen)
		}
	}
}

type testCompactRegionKeys struct {
	testRegionNormKeys
	raw, decoded   [maxPackedDeferredBytes / 4]uint32
	rawN, decodedN int
	outOfOrder     bool
}

func (r *testCompactRegionKeys) Reset() {
	r.testRegionNormKeys.Reset()
	r.rawN, r.decodedN, r.outOfOrder = 0, 0, false
}

func (r *testCompactRegionKeys) DeferRegionCompactSketch12(track TrackKind, n int) []uint32 {
	if (track == TrackDecoded) != r.eof || n < 5 {
		r.outOfOrder = true
	}
	if n == 6 || n == 8 {
		return r.decoded[:1] // decline before either an eager or an ordinary fallback
	}
	if track == TrackRaw {
		r.rawN = n
		return r.raw[:(n+3)/4]
	}
	r.decodedN = n
	return r.decoded[:(n+3)/4]
}

func TestCompactRegionSketchViews(t *testing.T) {
	b := NewBuilder()
	slot := b.Slot("calls")
	b.OnMatch(b.Lit("AS"), func(c *ActionCtx) { c.AddSlot(slot, 1) })
	id := b.RegisterTrackState("views", true, func() TrackState { return &testCompactRegionKeys{} })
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
	ref := p.PureGoView()
	eager, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer eager.Close()
	check := func(view []byte, words []uint32) {
		t.Helper()
		var k uint32
		for j, b := range view {
			k = k<<8 | uint32(asciiLowerLUT[b])
			if (j%4 == 3 || j+1 == len(view)) && words[j/4] != k {
				t.Fatalf("view length %d position %d: got %08x want %08x", len(view), j, words[j/4], k)
			}
		}
	}
	inputs := [][]byte{[]byte("a%00%feB%41s"), []byte("Z3JlZW4gYmFza2V0IGxpc3Q=")}
	for n := 3; n <= maxPackedDeferredBytes+1; n++ {
		if n > 260 && n < maxPackedDeferredBytes-3 && n != maxWideDeferredBytes {
			continue
		}
		raw := bytes.Repeat([]byte("AbcdEfgH"), (n+7)/8)[:n]
		copy(raw[n-3:], "%41")
		copy(raw[(n-3)/2:n-3], "AS")
		inputs = append(inputs, raw)
	}
	for _, limit := range []int{0, 7} {
		opt := StreamOptions{EnableSketch12: true, EnableInlineDecode: true, EnableBase64Peek: true, MaxDecodeBytes: limit}
		seen := 0
		visit := func(i int, raw []byte, sc *Scratch) {
			seen++
			if _, err := ref.ScanStream(raw, 0, opt, eager); err != nil {
				t.Fatal(err)
			}
			st := sc.TrackSubState(TrackRaw, id).(*testCompactRegionKeys)
			got := sc.Stats
			if st.early || st.outOfOrder || !bytes.Equal(sc.NormBytes(), eager.NormBytes()) {
				t.Fatalf("view order at %d", i)
			}
			canPack := func(n int) bool { return n >= 5 && n <= maxPackedDeferredBytes && n != 6 && n != 8 }
			if (st.rawN != 0) != canPack(len(raw)) {
				t.Fatalf("unexpected raw offer at %d", i)
			}
			if st.rawN != 0 {
				if st.rawN != len(raw) || st.n != 0 || got.RawSketch12 != [12]float32{} {
					t.Fatalf("invalid raw transfer at %d", i)
				}
				check(raw, st.raw[:])
			}
			if st.rawN != 0 || st.n != 0 {
				got.RawSketch12 = eager.Stats.RawSketch12
			}
			if st.decodedN != 0 {
				if st.decodedN != got.NormLen || st.norm != 0 || got.NormSketch12 != [12]float32{} {
					t.Fatalf("invalid normalized transfer at %d", i)
				}
				check(sc.NormBytes(), st.decoded[:])
			}
			if (st.rawN != 0 || st.n != 0) && got.HasDecoded && canPack(got.NormLen) && got.NormLen <= 256 && st.decodedN == 0 {
				t.Fatalf("missing normalized transfer at %d len %d", i, got.NormLen)
			}
			if st.decodedN != 0 || st.norm != 0 {
				got.NormSketch12 = eager.Stats.NormSketch12
			}
			if got != eager.Stats || sc.TrackSlot(TrackRaw, slot) != eager.TrackSlot(TrackRaw, slot) || sc.TrackSlot(TrackDecoded, slot) != eager.TrackSlot(TrackDecoded, slot) {
				t.Fatalf("eager and deferred differ at %d limit %d", i, limit)
			}
		}
		if err := r.Begin(0, opt, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for i, raw := range inputs {
			if ok, err := r.Push(i, raw); !ok || err != nil {
				t.Fatalf("push %d: %v", i, err)
			}
		}
		if _, err := r.Finish(); err != nil || seen != len(inputs) {
			t.Fatalf("finish visits %d: %v", seen, err)
		}
	}
}
