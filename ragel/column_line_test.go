package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestColumnLinePlan(t *testing.T) {
	r := rand.New(rand.NewSource(199))
	for _, d := range [][4]byte{
		{' ', '\t', '\n', '\r'}, {0, 0, '\n', '\r'}, {' ', ' ', '\n', ' '}, {0, 2, 1, 3},
		{0xff, 0x80, 0xfe, 0x81}, {127, 0, 1, 127}, {0, 0, 0, 0}, {'&', '=', '&', '='},
	} {
		a, b, term, trim := d[0], d[1], d[2], d[3]
		c := CompileColumnPlan(a, b)
		p := c.Lines(term, trim)
		check := func(raw []byte) {
			n := bytes.IndexByte(raw, term)
			var tail []byte
			if n >= 0 {
				tail = raw[n+1:]
			} else {
				n = len(raw)
			}
			wantMark := bytes.IndexByte(raw[:n], a) >= 0
			field, suffix := p.AfterFirst(raw)
			var want []byte
			if at := bytes.IndexByte(raw[:n], a); at >= 0 {
				for at < n && raw[at] == a {
					at++
				}
				end := n
				for end > at && raw[end-1] == trim {
					end--
				}
				want = raw[at:end]
			}
			if !bytes.Equal(field, want) || !bytes.Equal(suffix, tail) || (field == nil) != (want == nil) || (suffix == nil) != (tail == nil) || cap(field) != cap(want) || cap(suffix) != cap(tail) {
				t.Fatalf("%x len=%d changed first field or ownership", d, len(raw))
			}
			for n > 0 && raw[n-1] == trim {
				n--
			}
			trimmed, next, mark := p.Marked(raw)
			if !bytes.Equal(trimmed, raw[:n]) || !bytes.Equal(next, tail) || (next == nil) != (tail == nil) || cap(trimmed) != cap(raw) || cap(next) != cap(tail) || mark != wantMark {
				t.Fatalf("%x len=%d changed marker or ownership", d, len(raw))
			}
			line, rest, first, either := p.Split(raw)
			if !bytes.Equal(line, raw[:n]) || !bytes.Equal(rest, tail) || (rest == nil) != (tail == nil) || cap(line) != cap(raw) || cap(rest) != cap(tail) {
				t.Fatalf("%x length=%d changed boundary or ownership", d, len(raw))
			}
			if first != referenceColumns(raw[:n], a, a) || either != referenceColumns(raw[:n], a, b) {
				t.Fatalf("%x length=%d changed columns", d, len(raw))
			}
		}
		check(nil)
		for i := 0; i < 325; i++ {
			prefix := bytes.Repeat([]byte{'z'}, i)
			for _, suffix := range [][]byte{{a, b, term}, {term, a, b}, {trim, trim, term, a, b}, {term ^ 1, term, a, term}, {a, a, a, b, 'x', a, b, trim, term}} {
				check(append(prefix, suffix...))
			}
		}
		for i := 0; i < 6400; i++ {
			buf := make([]byte, i%251+8)
			r.Read(buf)
			raw := buf[i%8 : i%8+i%251]
			codes := []byte{a, b, term, trim, term ^ 1, a ^ 1, b ^ 1, 'x'}
			for j := 0; j < i%19 && len(raw) > 0; j++ {
				raw[r.Intn(len(raw))] = codes[r.Intn(len(codes))]
			}
			check(raw)
		}
	}
}
