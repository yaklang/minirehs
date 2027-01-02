package ragel

import "testing"

func TestPathLastTagEnd(t *testing.T) {
	spec := pathDecisionSchema()
	spec.Tags['.'] = 2
	spec.Tags['x'] = 4
	spec.TrackTags = 2
	spec.Window = 1
	p, err := CompilePathSchema(spec)
	if err != nil || !p.fusedOrigin {
		t.Fatal(err)
	}
	row, err := fixtureRow(fixtureRowSpec{Methods: []string{"GET"}})
	if err != nil {
		t.Fatal(err)
	}
	var r PathReader
	for _, tc := range []struct {
		s    string
		want int
	}{{"/a./b.xx", 6}, {"/x", 0}, {"/.xx", 2}} {
		wire := "GET " + tc.s + " HTTP/1.1\r\n\r\n"
		for i := 0; i <= len(wire); i++ {
			compareStartPath(t, row, p, wire, i)
		}
		if err := r.Reset(p, 71); err != nil {
			t.Fatal(err)
		}
		var seg PathSegment
		for b := []byte(tc.s); len(b) > 0; {
			n, _, err := r.Next(b, true, &seg)
			if err != nil || n <= 0 {
				t.Fatalf("path progress %d %v", n, err)
			}
			b = b[n:]
		}
		if got := r.Facts().LastTagEnd; got != tc.want {
			t.Fatalf("%q end %d want %d", tc.s, got, tc.want)
		}
	}
}
