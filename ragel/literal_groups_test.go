package ragel

import "testing"

func TestLiteralGroupsOverlap(t *testing.T) {
	spec := make([][]string, 128)
	spec[0] = []string{"item", "unit"}
	spec[2] = []string{"ITEM", "group"}
	spec[63] = []string{"em"}
	spec[64] = []string{"unit", "item"}
	spec[127] = []string{"group", "it"}
	m, err := CompileLiteralGroups(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec[0][0] = "other"
	for _, tc := range []struct {
		b      string
		lo, hi uint64
	}{
		{"iTeM", 5 | 1<<63, 1 | 1<<63}, {"group", 4, 1 << 63}, {"unit", 1, 1 | 1<<63}, {"other", 0, 0},
	} {
		x, y := m.Matches([]byte(tc.b))
		if x != tc.lo || y != tc.hi || m.ContainsAny([]byte(tc.b)) != (x|y != 0) {
			t.Fatalf("input %q has %x,%x", tc.b, x, y)
		}
	}
	for _, bad := range [][][]string{nil, {{""}}, {make([]string, 4097)}, make([][]string, 129)} {
		if _, err := CompileLiteralGroups(bad); err == nil {
			t.Fatal("invalid dictionary")
		}
	}
}
