package ragel

import (
	"bytes"
	"testing"
	"unsafe"
)

// Independent reference. Every separator consumes one slot, including
// adjacent marks and every byte of non-ASCII input.
func checkRawLayout(t testing.TB, raw []byte, got *RawLayout) {
	t.Helper()
	var want RawLayout
	valid := len(raw) > 0 && len(raw) <= 255
	for i, b := range raw {
		if !valid {
			break
		}
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z':
		case b >= '0' && b <= '9':
			want.Digits++
		default:
			if want.Count == 16 {
				valid = false
				break
			}
			want.Offsets[want.Count] = uint8(i)
			want.DigitsBefore[want.Count] = want.Digits
			want.Count++
		}
	}
	if (got != nil) != valid || valid && *got != want {
		t.Fatalf("layout after %d bytes: got %+v want %+v (valid %v)", len(raw), got, want, valid)
	}
}

func TestRawLayoutLimits(t *testing.T) {
	if unsafe.Sizeof(layoutAccum{}) != 40 || (*Scratch)(nil).RawLayout() != nil {
		t.Fatal("unexpected layout state")
	}
	p := contentProgram(t)
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc := newContentScratch(t, prog)
		o := StreamOptions{CollectRawLayout: true}
		for _, x := range [][]byte{[]byte("___a12:3pause|4.500"), nil, bytes.Repeat([]byte("8"), 255), bytes.Repeat([]byte("7"), 256), bytes.Repeat([]byte("~"), 16), bytes.Repeat([]byte("~"), 17), append(bytes.Repeat([]byte("Z"), 254), ':'), []byte("a0b1")} {
			if _, err := prog.ScanStream(x, 0, o, sc); err != nil {
				t.Fatal(err)
			}
			checkRawLayout(t, x, sc.RawLayout())
		}
		x := []byte("a3__b5:888")
		for turn := 0; turn < 4; turn++ {
			if _, err := prog.ScanStream(x, 0, o, sc); err != nil {
				t.Fatal(err)
			}
			checkRawLayout(t, x, sc.RawLayout())
			var err error
			switch turn {
			case 0:
				_, err = prog.ScanStream(x, 0, StreamOptions{}, sc)
			case 1:
				_, err = (*Program)(nil).ScanStream(x, 0, o, sc)
			case 2:
				_, err = prog.ScanAllMatches(x, sc)
			case 3:
				prog.EvalSegmentMatches(nil, 0, 1, 0, sc)
			}
			if err != nil || sc.RawLayout() != nil {
				t.Fatalf("stale layout after operation %d, err %v", turn, err)
			}
		}
	}
}

func TestRawLayoutBatch(t *testing.T) {
	p := contentProgram(t)
	q := p.PureGoView()
	ref := newContentScratch(t, q)
	var inputs [][]byte
	var lanes []*Scratch
	for _, x := range []string{"", "123%20pause%25_7", "pause=a%2Bb&count=321", "中文3%2b%20", "7:pause...pause::7", "t\t\x00\x7f\xff", "sample.\n2", "01234.5", "1:23a%aa", "123", "pause", "a_b"} {
		inputs = append(inputs, []byte(x))
		lanes = append(lanes, newContentScratch(t, p))
	}
	inputs[8] = append(inputs[8], bytes.Repeat([]byte("a"), 220)...)
	inputs[9] = append(inputs[9], bytes.Repeat([]byte("_"), 17)...)
	inputs[10] = append(inputs[10], bytes.Repeat([]byte("a"), 251)...)
	inputs[11] = append(inputs[11], bytes.Repeat([]byte("1"), 252)...)
	for i := 0; i < len(inputs); i++ {
		opt := contentOptions()
		if i%3 == 0 {
			opt.ContentMinBytes = 0
			opt.EnableSyntaxWindow = false
		}
		if i%3 == 1 {
			opt = StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 8}
		}
		opt.CollectRawLayout = true
		if err := p.ScanStreamBatch(inputs, 0, opt, lanes); err != nil {
			t.Fatal(err)
		}
		opt.CollectRawLayout = false
		for j, s := range lanes {
			x := inputs[j]
			checkRawLayout(t, x, s.RawLayout())
			if _, err := q.ScanStream(x, 0, opt, ref); err != nil {
				t.Fatal(err)
			}
			if s.Stats != ref.Stats || !bytes.Equal(s.NormBytes(), ref.NormBytes()) {
				t.Fatal("layout altered legacy statistics or decoded bytes", i, j)
			}
		}
		a := inputs[0]
		copy(inputs, inputs[1:])
		inputs[len(inputs)-1] = a
	}
	opt := contentOptions()
	opt.ContentMinBytes = 0
	opt.CollectRawLayout = true
	if n := testing.AllocsPerRun(50, func() { _ = p.ScanStreamBatch(inputs, 0, opt, lanes) }); n != 0 {
		t.Fatal(n, "allocations")
	}
}

func FuzzRawLayout(f *testing.F) {
	p := contentProgram(f)
	q := p.PureGoView()
	a, b := newContentScratch(f, p), newContentScratch(f, q)
	for _, x := range []string{"", "%41%42%43%2b12", "fn(pause9[6m])", "\xff._9=1:2", ":::0___abé2", "%25%2b+pause7%20"} {
		f.Add([]byte(x))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 512 {
			return
		}
		opt := contentOptions()
		if len(raw)%3 != 0 {
			opt.ContentMinBytes = 0
		}
		opt.EnableSyntaxWindow = len(raw)%2 == 1
		opt.CollectRawLayout = true
		if _, e := p.ScanStream(raw, 0, opt, a); e != nil {
			t.Fatal(e)
		}
		if _, e := q.ScanStream(raw, 0, opt, b); e != nil {
			t.Fatal(e)
		}
		checkRawLayout(t, raw, a.RawLayout())
		checkRawLayout(t, raw, b.RawLayout())
		if a.Stats != b.Stats {
			t.Fatal("different stream statistics")
		}
	})
}
