package ragel

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// Recover each decoded byte from just its two contributing sextets. A
// projection that rounds to quartets or uses a synthetic byte fails here.
func verifyBase64Ranges(t testing.TB, sc *Scratch, input []byte) {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	value := func(c byte) int {
		switch c {
		case '-':
			return 62
		case '_':
			return 63
		}
		k := strings.IndexByte(alphabet, c)
		if k < 0 {
			t.Fatalf("offset points outside alphabet (%d)", c)
		}
		return k
	}
	pos, start := 0, 0
	join, repeated := sc.Base64Boundary()
	var first int
	for i, c := range sc.B64Bytes() {
		a, b, ok := sc.TrackRawRange(TrackBase64, i, i+1)
		if !ok {
			if c != ' ' || i == 0 || start != 0 || i+1 >= len(sc.B64Bytes()) || i != join {
				t.Fatalf("unexpected gap at %d", i)
			}
			first = pos
			for _, pair := range [][2]int{{0, i + 1}, {i, i + 2}, {i - 1, i + 2}} {
				if _, _, ok := sc.TrackRawRange(TrackBase64, pair[0], pair[1]); ok {
					t.Fatal("accepted a synthetic span")
				}
			}
			start = i + 1
			continue
		}
		if b-a != 2 || a < 0 || b > len(input) {
			t.Fatal("invalid sextet bounds", i, a, b)
		}
		if i == start {
			pos = a
		}
		j := i - start
		if a != pos+j*4/3 {
			t.Fatal("non-contiguous source", i, a, pos)
		}
		x := value(input[a])<<6 | value(input[b-1])
		if asciiLowerLUT[byte(x>>(4-2*(j%3)))] != c {
			t.Fatalf("incorrect byte at %d", i)
		}
		lo, hi, ok := sc.TrackRawRange(TrackBase64, start, i+1)
		if !ok || lo != pos || hi != b {
			t.Fatal("span", i, lo, hi, pos, b)
		}
	}
	if start == 0 && (join != 0 || repeated) || start > 0 && repeated != (pos == first && join == len(sc.B64Bytes())-start) {
		t.Fatal("wrong boundary", join, repeated)
	}
}

func TestTrackRawRange(t *testing.T) {
	prevPfx, _ := Base64PriorityPrefix()
	SetBase64PriorityPrefix([3]byte{'e', 'y', 'J'})
	defer SetBase64PriorityPrefix(prevPfx)

	p := syntaxProgram(t)
	defer p.Close()
	first := `{"name":"book"}`
	duplicate := `{"title":"new edition"}`
	next := strings.Repeat("Paper 4. Edition 6. ", 4)
	tok := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	long := strings.Repeat("a b", 170)
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if err = sc.SetSyntax(SyntaxOptions{Languages: SyntaxAll, IncludeBase64: true}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			input, decoded string
			truncated      bool
		}{
			{" : " + tok(first) + " . " + tok(next), first + " " + next, false},
			{" :" + tok(next) + " " + tok(first), first + " " + next, false},
			{tok(first), first, false},
			{base64.StdEncoding.EncodeToString([]byte(duplicate)), duplicate + " " + duplicate, false},
			{tok(duplicate), duplicate + " " + duplicate, false},
			{" : " + base64.StdEncoding.EncodeToString([]byte(next)), next, false},
			{tok(long + "a b"), long, true},
			{tok(long), long, false},
			{" " + tok(first) + " " + tok(long), first + " " + long[:512-len(first)-1], true},
			{"no decode", "", false},
		} {
			raw := []byte(tc.input)
			if _, err := engine.ScanStream(raw, 0, StreamOptions{EnableBase64Peek: true}, sc); err != nil {
				t.Fatal(err)
			}
			if string(sc.B64Bytes()) != strings.ToLower(tc.decoded) {
				t.Fatalf("expected %d bytes, got %d", len(tc.decoded), sc.Stats.B64Len)
			}
			verifyBase64Ranges(t, sc, raw)
			st := sc.TrackSyntax(TrackBase64)
			if (st != nil && st.Status&SyntaxTruncated != 0) != tc.truncated {
				t.Fatal("wrong completeness", len(raw), tc.truncated)
			}
		}
		raw := []byte("a%20b")
		if _, err := engine.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true}, sc); err != nil {
			t.Fatal(err)
		}
		if a, b, ok := sc.TrackRawRange(TrackDecoded, 1, 2); !ok || a != 1 || b != 4 {
			t.Fatal(a, b, ok)
		}
		if a, b, ok := sc.TrackRawRange(TrackRaw, 1, 3); !ok || a != 1 || b != 3 {
			t.Fatal(a, b, ok)
		}
		for _, x := range []struct {
			kind TrackKind
			a, b int
		}{{TrackRaw, -1, 1}, {TrackRaw, 0, 6}, {TrackRaw, 1, 1}, {TrackDecoded, 0, 4}, {TrackBase64, 0, 1}, {99, 0, 1}} {
			if _, _, ok := sc.TrackRawRange(x.kind, x.a, x.b); ok {
				t.Fatal("invalid range", x)
			}
		}
	}
	var empty *Scratch
	if _, _, ok := empty.TrackRawRange(TrackRaw, 0, 1); ok {
		t.Fatal("nil scratch")
	}
}

func FuzzTrackRawRange(f *testing.F) {
	p := syntaxProgram(f)
	defer p.Close()
	f.Add([]byte("a page with 27 lines"), uint16(0), byte(0))
	f.Add([]byte(`{"name":"book"}`), uint16(200), byte(1))
	f.Add(bytes.Repeat([]byte("1. page 2 "), 80), uint16(1018), byte(2))
	f.Fuzz(func(t *testing.T, data []byte, cut uint16, mode byte) {
		if len(data) > 4096 {
			t.Skip()
		}
		switch mode % 4 {
		case 0:
			data = []byte(" . " + base64.StdEncoding.EncodeToString(data))
		case 1:
			data = []byte(base64.RawURLEncoding.EncodeToString(data) + " : " + base64.RawStdEncoding.EncodeToString([]byte("One blue sky and a river.")))
		case 2:
			data = []byte(base64.RawURLEncoding.EncodeToString([]byte(`{"item":9}`)) + " . " + base64.URLEncoding.EncodeToString(data))
		}
		for _, engine := range []*Program{p, p.PureGoView()} {
			sc, err := engine.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			defer sc.Close()
			if _, err = engine.ScanStream(data, 0, StreamOptions{EnableBase64Peek: true, MaxDecodeBytes: int(cut) % 8192}, sc); err != nil {
				t.Fatal(err)
			}
			verifyBase64Ranges(t, sc, data)
		}
	})
}
