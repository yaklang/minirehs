package ragel

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func checkRuns(t testing.TB, b []byte, idx RunIndex, extended bool) {
	t.Helper()
	var stops []int
	for i, c := range b {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			stops = append(stops, i)
		}
	}
	want := len(stops) + 1
	if len(b) == 0 || len(b) > 255 || len(stops) > 64 || (!extended && len(stops) > 16) {
		want = 0
	}
	if idx.Len() != want {
		t.Fatalf("bytes %d, separators %d, extended %v: got %d runs, want %d", len(b), len(stops), extended, idx.Len(), want)
	}
	for _, i := range []int{-1, want, want + 1} {
		if a, z, n, ok := idx.Run(i); ok || a != 0 || z != 0 || n != 0 {
			t.Fatalf("out-of-range run %d", i)
		}
	}
	if want == 0 {
		return
	}
	prev := 0
	for j, end := range append(stops, len(b)) {
		digits := 0
		for _, c := range b[prev:end] {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		a, z, n, ok := idx.Run(j)
		if !ok || a != prev || z != end || n != digits {
			t.Fatalf("run %d: got [%d:%d] digits %d, want [%d:%d] digits %d", j, a, z, n, prev, end, digits)
		}
		prev = end + 1
	}
}

func checkTrackRuns(t testing.TB, b []byte, s *Scratch, o StreamOptions) {
	t.Helper()
	dec := o.CollectDecodedLayout && (o.MaxDecodeBytes <= 0 || o.MaxDecodeBytes >= len(b))
	for tr, data := range [][]byte{b, s.NormBytes(), s.B64Bytes()} {
		if tr == 0 && !o.CollectRawLayout || tr != 0 && !dec {
			data = nil
		}
		checkRuns(t, data, s.TrackRuns(TrackKind(tr)), o.ExtendedLayout)
		checkRawLayout(t, data, s.TrackLayout(TrackKind(tr)))
	}
}

func TestTrackRuns(t *testing.T) {
	checkRuns(t, nil, (*Scratch)(nil).TrackRuns(TrackRaw), true)
	p := contentProgram(t)
	inputs := [][]byte{
		nil, []byte("_7pause_"), []byte("88"), bytes.Repeat([]byte("A7%"), 16),
		bytes.Repeat([]byte("%20"), 17), bytes.Repeat([]byte("a3_"), 63),
		bytes.Repeat([]byte("7:1"), 64), bytes.Repeat([]byte("~"), 65),
		append(bytes.Repeat([]byte("1"), 254), '/'), bytes.Repeat([]byte("Q"), 256),
		[]byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("n3:"), 20))),
		bytes.Repeat([]byte("%31%32%20"), 65),
	}
	for _, prog := range []*Program{p, p.PureGoView()} {
		inputs := append([][]byte(nil), inputs...)
		ss := make([]*Scratch, len(inputs))
		for i := range ss {
			ss[i] = newContentScratch(t, prog)
		}
		for j := 0; j < 9; j++ {
			o := contentOptions()
			o.ExtendedLayout = j%3 != 1
			o.CollectRawLayout = j != 5
			o.CollectDecodedLayout = j != 6
			if j == 2 {
				o.MaxDecodeBytes = 8
			}
			if j > 3 {
				o.ContentMinBytes = 0
				o.EnableSyntaxWindow = false
			}
			if err := prog.ScanStreamBatch(inputs, 0, o, ss); err != nil {
				t.Fatal(err)
			}
			for i, s := range ss {
				checkTrackRuns(t, inputs[i], s, o)
				checkRuns(t, nil, s.TrackRuns(255), true)
			}
			if j == 0 && ss[10].TrackRuns(TrackBase64).Len() != 21 {
				t.Fatal("missing extended base64 run index")
			}
			first := inputs[0]
			copy(inputs, inputs[1:])
			inputs[len(inputs)-1] = first
		}
		o := contentOptions()
		o.CollectRawLayout = true
		o.CollectDecodedLayout = true
		o.ExtendedLayout = true
		_ = prog.ScanStreamBatch(inputs, 0, o, ss)
		if got := testing.AllocsPerRun(25, func() { _ = prog.ScanStreamBatch(inputs, 0, o, ss) }); got != 0 {
			t.Fatalf("%v allocations", got)
		}
		for _, s := range ss {
			_, _ = prog.ScanAllMatches(nil, s)
			for tr := TrackRaw; tr <= TrackBase64; tr++ {
				checkRuns(t, nil, s.TrackRuns(tr), true)
			}
		}
	}
}

func FuzzTrackRuns(f *testing.F) {
	p := contentProgram(f)
	backends := []*Program{p, p.PureGoView()}
	s := [2]*Scratch{newContentScratch(f, backends[0]), newContentScratch(f, backends[1])}
	f.Add([]byte("_1234test7__"), uint8(0))
	for _, n := range []int{16, 17, 64, 65, 85, 86} {
		f.Add(bytes.Repeat([]byte("%3B"), n), uint8(1))
	}
	f.Fuzz(func(t *testing.T, b []byte, mode uint8) {
		if len(b) > 1024 {
			return
		}
		o := contentOptions()
		o.ExtendedLayout = mode&1 != 0
		o.CollectRawLayout = mode&2 == 0
		o.CollectDecodedLayout = mode&4 == 0
		if mode&8 != 0 {
			o.MaxDecodeBytes = 109
		}
		if mode&16 != 0 {
			o.ContentMinBytes = 0
		}
		for i, prog := range backends {
			if _, err := prog.ScanStream(b, 0, o, s[i]); err != nil {
				t.Fatal(err)
			}
			checkTrackRuns(t, b, s[i], o)
		}
		if s[0].Stats != s[1].Stats || !bytes.Equal(s[0].NormBytes(), s[1].NormBytes()) || !bytes.Equal(s[0].B64Bytes(), s[1].B64Bytes()) {
			t.Fatal("backend drift")
		}
	})
}
