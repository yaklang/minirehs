package ragel

import (
	"bytes"
	"math/rand"
	"net/url"
	"strings"
	"testing"
)

func TestPercentPlan(t *testing.T) {
	for _, tc := range []struct {
		cfg       PercentOptions
		src, want string
		ok        bool
	}{
		{PercentOptions{}, "xy+z%2B%20", "xy+z+ ", true},
		{PercentOptions{PlusAsSpace: true}, "xy+z%2b%20", "xy z+ ", true},
		{PercentOptions{PlusAsSpace: true, EscapedPlusAsSpace: true}, "xy+z%2b%20", "xy z  ", true},
		{PercentOptions{EscapedPlusAsSpace: true}, "+%2b", "+ ", true},
		{PercentOptions{PreserveEscapedNUL: true}, "%00\x00%2500", "%00\x00%00", true},
		{PercentOptions{PreserveEscapedNUL: true, Reject: BuildByteSetMask("%")}, "%00", "", false},
		{PercentOptions{Reject: BuildByteSetMask("a")}, "%61", "", false},
		{PercentOptions{Reject: BuildByteSetMask(" "), PlusAsSpace: true}, "+", "", false},
		{PercentOptions{RequireUTF8: true}, "%E4%B8%AD", "中", true},
		{PercentOptions{RequireUTF8: true}, "%E4%B8", "", false},
		{PercentOptions{}, "xy%a", "", false},
		{PercentOptions{AllowMalformed: true}, "xy%a%41%", "xy%aA%", true},
	} {
		p := CompilePercentPlan(tc.cfg)
		buf := []byte(tc.src)
		var m [4]uint64
		got, ok := p.Decode(buf[:0], buf, &m)
		if ok != tc.ok || ok && (string(got) != tc.want || m != BuildByteSetMask(tc.want)) {
			t.Fatalf("src %q got %q %v mask %x want %q %v", tc.src, got, ok, m, tc.want, tc.ok)
		}
		if ok && len(got) > 0 {
			short := make([]byte, 0, len(got)-1)
			if _, ok := p.Decode(short, []byte(tc.src), nil); ok {
				t.Fatal("short buffer succeeded")
			}
		}
	}
}

func TestBorrowPercentView(t *testing.T) {
	prog := buildMorphemeParityProgram(t, false)
	const hex = "0123456789abcdef"
	for _, pr := range []*Program{prog, prog.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, plus := range []bool{false, true} {
			p := CompilePercentPlan(PercentOptions{PlusAsSpace: plus, RequireUTF8: true})
			unescape := url.PathUnescape
			if plus {
				unescape = url.QueryUnescape
			}
			r := rand.New(rand.NewSource(783))
			borrowed := 0
			for i := 0; i < 1800; i++ {
				var raw []byte
				if i%3 == 0 {
					raw = append(raw, strings.Repeat("test", 41)...)
				}
				const alphabet = "abc123zZ_-.+x8 "
				for k := r.Intn(54); k >= 0; k-- {
					if r.Intn(3) == 0 {
						b := byte(r.Intn(128))
						raw = append(raw, '%', hex[b>>4], hex[b&15])
					} else {
						raw = append(raw, alphabet[r.Intn(len(alphabet))])
					}
				}
				want, err := unescape(string(raw))
				if err != nil {
					t.Fatal(err)
				}
				var buf [256]byte
				var mask [4]uint64
				dec, ok := p.Decode(buf[:0], raw, &mask)
				if !ok || string(dec) != want || mask != BuildByteSetMask(want) {
					t.Fatalf("decode mismatch %q / %q", raw, want)
				}
				if _, err := pr.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				if v, ok := p.Borrow(sc); ok {
					borrowed++
					if !bytes.Equal(v, dec) || mask != sc.Stats.NormByteMask {
						t.Fatalf("not equivalent %q: %q vs %q", raw, v, dec)
					}
				}
			}
			if borrowed == 0 {
				t.Fatal("no eligible ordinary URL views")
			}
		}
	}
}
