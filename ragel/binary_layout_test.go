package ragel

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

// The reference reads contiguous records directly. The compiled subscriber
// sees only the main cursor's scheduled events, including overlapping tags.
func TestBinaryLayoutEvents(t *testing.T) {
	terms, err := CompileLiteralMask([]LiteralBit{{Text: "xyz"}, {Text: "abc"}})
	if err != nil {
		t.Fatal(err)
	}
	spec := BinaryLayoutSpec{
		Limit: 4096, Minimum: 1, Samples: [2]BinaryProbe{{At: 1, Bytes: "!"}, {At: 3, Bytes: "?", Invert: true}},
		At: 55, Exact: "Box",
		Rows: [3]BinaryRecord{
			{Tag: [4]byte{'T', 'T', 'T', 'T'}, Width: 9, Span: 4, Padding: 6},
			{Tag: [4]byte{'T', '2', '3', '4'}, Width: 64, Span: 62, Size: 17},
			{Tag: [4]byte{'T', '2', '3', '5'}, Width: 16, Count: 10, Offset: 12},
		},
		RangeMarker: terms, Labels: [3]*LiteralMask{terms},
	}
	plan, err := CompileBinaryLayout(spec)
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if b.ObserveBinaryLayout(plan) != nil || b.ObserveBinaryLayout(plan) != nil {
		t.Fatal("binding")
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	for _, backend := range []*Program{prog, prog.PureGoView()} {
		rs, err := backend.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		random := rand.New(rand.NewSource(138))
		var got BinaryLayoutFacts
		var ok bool
		var expired RegionFacts
		receive := func(o RegionOutput) { expired = o.Facts(); got, ok = plan.Capture(expired, ViewSpec{}) }
		for k := 0; k < 1600; k++ {
			n := 1 + random.Intn(384)
			if k%53 == 0 {
				n = 4096
			}
			raw := bytes.Repeat([]byte("_"), n)
			if n > 58 && k%3 == 0 {
				copy(raw[55:], "Box")
			}
			if n > 3 && k%4 == 0 {
				raw[1], raw[3] = '!', '?'
			}
			for j := 0; j < 18; j++ {
				pos := random.Intn(n)
				r := spec.Rows[random.Intn(3)]
				copy(raw[pos:], r.Tag[:])
				if r.Span != 0 && pos+r.Width <= n {
					binary.LittleEndian.PutUint16(raw[pos+r.Span:], uint16(random.Intn(171)))
					if k%2 == 1 {
						copy(raw[pos+r.Width:], "xyZ")
					}
				}
			}
			if k%53 == 0 {
				copy(raw[n-14:], "TTTTT")
				binary.LittleEndian.PutUint16(raw[n-9:], 4)
				copy(raw[n-3:], "abc")
			}
			if err := rs.BeginOptionsOutputs(0, StreamOptions{}, RegionLimits{}, receive); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Push(0, raw); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Finish(); err != nil {
				t.Fatal(err)
			}
			want := BinaryLayoutFacts{Width: n, Exact: n >= 58 && string(raw[55:58]) == "Box",
				Samples: [2]bool{n > 1 && raw[1] == '!', n > 3 && raw[3] != '?'}}
			if m, _ := terms.Matches(raw); m != 0 {
				want.Labels = 1
			}
			for idx, r := range spec.Rows {
				var upper uint64
				a := &want.Rows[idx]
				for start := 0; start+r.Width <= n; start++ {
					if !bytes.Equal(raw[start:start+4], r.Tag[:]) {
						continue
					}
					if a.Count == 0 {
						a.First = uint32(start)
					}
					a.Count++
					if uint64(start) < upper {
						a.Overlap = true
					}
					end := start + r.Width
					tail := uint64(end)
					if r.Span != 0 {
						l := int(binary.LittleEndian.Uint16(raw[start+r.Span:]))
						if end+l <= n {
							if marks, _ := terms.Matches(raw[end : end+l]); marks != 0 {
								want.InRange = true
							}
						}
						tail += uint64(l)
					}
					if r.Size != 0 {
						tail += uint64(binary.LittleEndian.Uint32(raw[start+r.Size:]))
					}
					if r.Padding != 0 {
						tail += uint64(binary.LittleEndian.Uint16(raw[start+r.Padding:]))
					}
					if r.Count != 0 {
						a.LastCount = binary.LittleEndian.Uint16(raw[start+r.Count:])
					}
					if r.Offset != 0 {
						a.LastOffset = binary.LittleEndian.Uint32(raw[start+r.Offset:])
					}
					upper = max(upper, tail)
				}
			}
			if !ok || got != want {
				t.Fatalf("case %d: ok=%v got=%+v want=%+v", k, ok, got, want)
			}
			if _, ok := plan.Capture(expired, ViewSpec{}); ok {
				t.Fatal("stale delivery")
			}
		}
	}
	spec.Rows[2].Count = 15
	if _, err := CompileBinaryLayout(spec); err == nil {
		t.Fatal("out-of-range column")
	}
}
