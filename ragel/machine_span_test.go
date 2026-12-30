package ragel

import (
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestMachineSpanCuts(t *testing.T) {
	random := rand.New(rand.NewSource(8192))
	for _, view := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		for _, limit := range []int{7, 64, 777} {
			spec := grammarExample()
			spec.Grammar.Triggers[0].Enable = view | ProjectGroups
			spec.Limits.DerivedBytes = limit
			spec.Surface = &SurfaceSpec{Syntax: true, CheckUTF8: true, Quotes: "'\"", Pairs: "()[]", LineOpen: "//", BlockOpen: "/*", BlockClose: "*/", Escape: 92, LineEnd: 10, Infix: 39, Interior: 1 << 1, Minimum: 3}
			for i := range spec.Surface.Totals {
				b := byte(i)
				spec.Surface.Totals[b] = 5
				spec.Surface.Flags[b] = uint16(b) * 197
			}
			spec.Surface.Totals['H'] = 3
			spec.Surface.Trim['v'] = true
			spec.Surface.Counted['P'] = true
			child := testGrammar(t, spec)
			p := MustCompileMachine(MachineSpec{Start: "head", Programs: []FieldProgram{{Role: 1, Plan: child}},
				States: States{"head": {On("0123456789", "", Digit(10)), Otherwise("data", Bound())},
					"data": {On("x|", "", Emit(1)), On("#", "", Pad(1)), Otherwise("", Take(1)), AtEnd(Flush())}}})
			var ok bool
			for i := range p.edges {
				if p.edges[i].span != nil {
					ok = true
					break
				}
			}
			if !ok {
				t.Fatal("no executable span")
			}
			normal := *p
			normal.edges = append([]machineEdge(nil), p.edges...)
			for i := range normal.edges {
				normal.edges[i].span = nil
				normal.edges[i].lexical = false
				normal.edges[i].width = 0
			}
			var a, b MachineCursor
			var got, want []MachineField
			for k := 0; k < 320; k++ {
				body := []byte("tag0123456789aTAGtag|xTAG|#abc//xyz\ntag|0tag|" + strings.Repeat("abcdefABCTag123", k%11) + "|'%a0+tag'W\\u0061Pa")
				alphabet := []byte("abcdefghijklTAGtag0123456789/?!\r\n#x|()[]%\\+ 'H")
				for j := 0; j < k%156; j++ {
					ch := alphabet[random.Intn(len(alphabet))]
					if j%19 == 5 {
						ch = byte(random.Intn(256))
					}
					body = append(body, ch)
				}
				width := len(body)
				switch k % 4 {
				case 0:
					width += 3
				case 1:
					width = random.Intn(width) + 1
				}
				src := append([]byte(strconv.Itoa(width)+":"), body...)
				got = got[:0]
				want = want[:0]
				if a.Reset(p, 9, func(x MachineField) { got = append(got, x) }) != nil || b.Reset(&normal, 9, func(x MachineField) { want = append(want, x) }) != nil {
					t.Fatal("reset")
				}
				for offset := 0; offset < len(src) && !a.Done(); {
					end := min(len(src), offset+1+random.Intn(101))
					n, e := a.Feed(src[offset:end], end == len(src))
					z, f := b.Feed(src[offset:end], end == len(src))
					if n != z || e != f || n == 0 || a.Status() != b.Status() || a.Stats() != b.Stats() || a.Offset() != b.Offset() || a.Done() != b.Done() {
						t.Fatalf("progress view=%d case=%d cut=%d", view, k, end)
					}
					offset += n
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("fields view=%d case=%d limit=%d", view, k, limit)
				}
			}
		}
	}
}
