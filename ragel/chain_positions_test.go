package ragel

import (
	"bytes"
	"encoding/base64"
	"math"
	"testing"
	"unsafe"
)

func positionProgram(t testing.TB) (*Program, ChainID) {
	t.Helper()
	b := NewBuilder()
	b.GateToggle(CtxCodeFenceMask, b.Lit("%%"))
	b.Chain("last", 0, Step(b.Lit("b")))
	b.Chain("pair", 0, Step(b.Lit("ab")))
	b.Chain("overlap", 0, Step(b.Lit("bc")))
	b.Chain("tail", 0, Step(b.Lit("d")))
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {})
	id := b.Chain("parts", 0, Step(b.Lit("j")), Gap(6), Step(b.Lit("k")))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, id
}

func positionScratch(t testing.TB, p *Program) *Scratch {
	t.Helper()
	s, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestChainPositions(t *testing.T) {
	p, id := positionProgram(t)
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc := positionScratch(t, prog)
		opts := StreamOptions{CollectChainPositions: true, EnableInlineDecode: true, CollectMorphology: true, SkipLegacyMaterialize: true}
		run := func(x string) ChainPositions {
			t.Helper()
			if _, err := prog.ScanStream([]byte(x), 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			pos, ok := sc.TrackChainPositions(TrackRaw)
			actions := sc.Actions()
			if facts, valid := actions.ChainPositions(TrackRaw); valid != ok || facts != pos {
				t.Fatal("position fact drift")
			}
			if !ok {
				t.Fatal("missing raw track")
			}
			return pos
		}
		// Three full endpoints 2,3,6. Two independent intervals, two
		// activations ending at 2, an overlap at 3, and a callback at 4.
		for _, pad := range []string{"", string(bytes.Repeat([]byte("x"), 300))} {
			pos := run("abc! d" + pad)
			want := ChainPositions{Count: 3, Disjoint: 2, DistanceSum: 8, GapSquares: 10, FirstFrom: 0, FirstTo: 2, LastFrom: 5, LastTo: 6}
			if pos != want {
				t.Fatalf("got %+v want %+v", pos, want)
			}
			if m, ok := pos.MeanDistance(); !ok || m != 8.0/3 {
				t.Fatal(m, ok)
			}
			if v, ok := pos.GapVariance(); !ok || v != 1 {
				t.Fatal(v, ok)
			}
			pos = run(pad + "j%%d%%")
			if pos != (ChainPositions{}) || sc.TrackActiveChainMask(TrackRaw)&(1<<id) == 0 {
				t.Fatal("partial or fenced match", pos)
			}
			pos = run("j k" + pad)
			if pos.Count != 1 || pos.Disjoint != 1 || pos.FirstFrom != 0 || pos.LastTo != 3 {
				t.Fatal(pos)
			}
			if _, ok := pos.MeanDistance(); ok {
				t.Fatal("singleton distance")
			}
			if _, ok := pos.GapVariance(); ok {
				t.Fatal("singleton variance")
			}
			pos = run("%61%62x%64" + pad)
			if pos.Count != 0 {
				t.Fatal(pos)
			}
			n, ok := sc.TrackChainPositions(TrackDecoded)
			actions := sc.Actions()
			if facts, valid := actions.ChainPositions(TrackDecoded); valid != ok || facts != n {
				t.Fatal("position fact drift")
			}
			if !ok || n.Count != 2 || n.FirstFrom != 0 || n.FirstTo != 2 || n.LastFrom != 3 || n.LastTo != 4 || n.DistanceSum != 2 {
				t.Fatal("decoded", n)
			}
			lo, hi := sc.NormRawRange(int(n.FirstFrom), int(n.FirstTo))
			if lo != 0 || hi != 6 {
				t.Fatal("mapped", lo, hi)
			}
			if _, ok := n.GapVariance(); ok {
				t.Fatal("one gap")
			}
			if next := run(""); next != (ChainPositions{}) {
				t.Fatal("reuse", next)
			}
			if _, ok := sc.TrackChainPositions(TrackDecoded); ok {
				t.Fatal("stale decoder")
			}
			if _, ok := sc.TrackChainPositions(TrackKind(99)); ok {
				t.Fatal("unknown track")
			}
			if _, err := prog.ScanStream([]byte("abc"+pad), 0, StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			if _, ok := sc.TrackChainPositions(TrackRaw); ok {
				t.Fatal("disabled")
			}
		}
	}
}

func TestChainPositionTracksAndReuse(t *testing.T) {
	p, _ := positionProgram(t)
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc := positionScratch(t, prog)
		opts := StreamOptions{CollectChainPositions: true, EnableBase64Peek: true, EnableInlineDecode: true}
		b := []byte("xxabxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxd")
		in := []byte("v=" + base64.StdEncoding.EncodeToString(b))
		if _, err := prog.ScanStream(in, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		pos, ok := sc.TrackChainPositions(TrackBase64)
		actions := sc.Actions()
		if facts, valid := actions.ChainPositions(TrackBase64); valid != ok || facts != pos {
			t.Fatal("position fact drift")
		}
		if !ok || pos.Count != 2 || pos.FirstFrom != 2 || pos.FirstTo != 4 || pos.LastTo != int32(len(b)) ||
			pos.DistanceSum != uint64(len(b)-4) || !bytes.Equal(sc.B64Bytes(), b) {
			t.Fatalf("base64 %v %+v bytes=%q", ok, pos, sc.B64Bytes())
		}
		if _, err := prog.ScanStream([]byte("ab"), 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if _, ok := sc.TrackChainPositions(TrackBase64); ok {
			t.Fatal("stale base64 track")
		}
		if _, err := (*Program)(nil).ScanStream(nil, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if _, ok := sc.TrackChainPositions(TrackRaw); ok {
			t.Fatal("fallback exposed prior chain events")
		}
	}
}

func TestChainPositionScanLimits(t *testing.T) {
	p, _ := positionProgram(t)
	data := bytes.Repeat([]byte("d"), math.MaxUint16+1)
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc := positionScratch(t, prog)
		for _, n := range []int{math.MaxUint16, math.MaxUint16 + 1, 1} {
			// Exercise both scan implementations, including the native
			// binding handler under cgo, across counter saturation.
			opts := StreamOptions{CollectChainPositions: true, CollectMorphology: true, SkipLegacyMaterialize: true}
			if _, err := prog.ScanStream(data[:n], 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			pos, ok := sc.TrackChainPositions(TrackRaw)
			k := uint64(min(n, math.MaxUint16))
			if !ok || uint64(pos.Count) != k || pos.Disjoint != pos.Count || pos.Incomplete != (n > math.MaxUint16) ||
				pos.DistanceSum != k*(k-1)*(k+1)/6 || pos.GapSquares != k-1 {
				t.Fatalf("n=%d %+v", n, pos)
			}
		}
	}
}

func TestChainPositionBatch(t *testing.T) {
	p, _ := positionProgram(t)
	opts := StreamOptions{EnableInlineDecode: true, CollectChainPositions: true, SkipLegacyMaterialize: true}
	var inputs [][]byte
	var lanes []*Scratch
	for _, text := range []string{"abc", "j bd k", "%61%62x%64", "%%abc%%!ab", "%64", "!%61bc", "b", "!d!d"} {
		inputs = append(inputs, append([]byte(text), bytes.Repeat([]byte("x"), 260)...))
		lanes = append(lanes, positionScratch(t, p))
	}
	ref := p.PureGoView()
	sc := positionScratch(t, ref)
	for i := 0; i < len(inputs); i++ {
		if err := p.ScanStreamBatch(inputs, 0, opts, lanes); err != nil {
			t.Fatal(err)
		}
		for j, s := range lanes {
			if _, err := ref.ScanStream(inputs[j], 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			for tr := TrackRaw; tr <= TrackBase64; tr++ {
				got, ok := s.TrackChainPositions(tr)
				want, active := sc.TrackChainPositions(tr)
				if got != want || ok != active {
					t.Fatalf("lane %d track %d got %+v/%v want %+v/%v", j, tr, got, ok, want, active)
				}
			}
		}
		x := inputs[0]
		copy(inputs, inputs[1:])
		inputs[len(inputs)-1] = x
	}
	if n := testing.AllocsPerRun(50, func() { _ = p.ScanStreamBatch(inputs, 0, opts, lanes) }); n != 0 {
		t.Fatal(n, "allocations")
	}
}

func TestChainPositionLimits(t *testing.T) {
	var s Scratch
	p := &s.rawTrack.positions
	t.Logf("per track %d, scratch %d bytes", unsafe.Sizeof(*p), unsafe.Sizeof(s))
	for _, bad := range [][2]int32{{-1, 3}, {1, 1}, {0, 1}} {
		p.reset(true)
		p.add(0, 2)
		p.add(bad[0], bad[1])
		v, ok := s.TrackChainPositions(TrackRaw)
		if !ok || !v.Incomplete {
			t.Fatal("invalid order", bad, v)
		}
	}
	p.reset(true)
	const n = math.MaxUint16
	const step = math.MaxInt32 / (n + 1)
	for i := int32(1); i <= n; i++ {
		p.add(i*step-1, i*step)
	}
	p.add(n*step-2, n*step)
	v, _ := s.TrackChainPositions(TrackRaw)
	if v.Count != n || v.Incomplete || v.DistanceSum != step*(n-1)*n*(n+1)/6 || v.Disjoint != n {
		t.Fatal(v)
	}
	if variance, ok := v.GapVariance(); !ok || variance != 0 {
		t.Fatal(variance, ok)
	}
	p.add(math.MaxInt32-1, math.MaxInt32)
	v, _ = s.TrackChainPositions(TrackRaw)
	if !v.Incomplete {
		t.Fatal("saturated", v)
	}
	if _, ok := v.MeanDistance(); ok {
		t.Fatal("incomplete result")
	}
	p.reset(true)
	p.add(0, 1)
	p.add(1, math.MaxInt32)
	v, _ = s.TrackChainPositions(TrackRaw)
	if v.GapSquares != (math.MaxInt32-1)*(math.MaxInt32-1) {
		t.Fatal(v)
	}
}

// Use a direct pairwise oracle on small inputs. The scanner never builds
// this list. Adjacent intervals are compatible and ties are merged first.
func FuzzChainPositions(f *testing.F) {
	for _, s := range []string{"abcb abcd", "abbd", "!dab!cd", "d..bc..abc!d", "", "abaabcdababb"} {
		f.Add([]byte(s))
	}
	p, _ := positionProgram(f)
	sc := positionScratch(f, p)
	fallback := p.PureGoView()
	alt := positionScratch(f, fallback)
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 512 {
			return
		}
		data := make([]byte, len(input))
		const alphabet = "!abcd._"
		for i, x := range input {
			if bytes.IndexByte([]byte(alphabet), x) >= 0 {
				data[i] = x
			} else {
				data[i] = alphabet[int(x)%len(alphabet)]
			}
		}
		var want ChainPositions
		var intervals [][2]int32
		var best []uint32
		for i, b := range data {
			if b != 'b' && b != 'd' && !(b == 'c' && i > 0 && data[i-1] == 'b') {
				continue
			}
			a, z := int32(i), int32(i+1)
			if b == 'c' || b == 'b' && i > 0 && data[i-1] == 'a' {
				a--
			}
			if want.Count == 0 {
				want.FirstFrom, want.FirstTo = a, z
			} else {
				h := uint64(z - want.LastTo)
				want.GapSquares += h * h
			}
			k := uint32(1)
			for j, v := range intervals {
				want.DistanceSum += uint64(z - v[1])
				if a >= v[1] {
					k = max(k, 1+best[j])
				}
			}
			intervals = append(intervals, [2]int32{a, z})
			best = append(best, k)
			want.Disjoint = max(want.Disjoint, k)
			want.Count++
			want.LastFrom, want.LastTo = a, z
		}
		opts := StreamOptions{CollectChainPositions: true, CollectMorphology: true}
		for _, x := range []struct {
			p *Program
			s *Scratch
		}{{p, sc}, {fallback, alt}} {
			if _, err := x.p.ScanStream(data, 0, opts, x.s); err != nil {
				t.Fatal(err)
			}
			if got, ok := x.s.TrackChainPositions(TrackRaw); !ok || got != want {
				t.Fatalf("%q: got %+v want %+v", data, got, want)
			}
		}
	})
}

func BenchmarkChainPositions(b *testing.B) {
	p, _ := positionProgram(b)
	sc := positionScratch(b, p)
	for _, tc := range []struct{ name, pattern string }{
		{"plain", "one two six ten "}, {"scattered", "one two five ab "}, {"dense", "abcd"},
	} {
		data := bytes.Repeat([]byte(tc.pattern), 4096/len(tc.pattern))
		for _, run := range []struct {
			name    string
			enabled bool
		}{{"off", false}, {"on", true}} {
			b.Run(tc.name+"/"+run.name, func(b *testing.B) {
				opts := StreamOptions{CollectChainPositions: run.enabled, CollectMorphology: true, SkipLegacyMaterialize: true}
				b.ReportAllocs()
				b.SetBytes(int64(len(data)))
				for i := 0; i < b.N; i++ {
					if _, err := p.ScanStream(data, 0, opts, sc); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
