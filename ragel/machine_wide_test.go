package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func makeFusedColumn(t *testing.T, view Projection, budget, limit int) *MachinePlan {
	t.Helper()
	return makeFusedColumnSurface(t, view, budget, limit, nil)
}

func makeFusedColumnSurface(t *testing.T, view Projection, budget, limit int, configure func(*SurfaceSpec)) *MachinePlan {
	t.Helper()
	word := WordSpec{Stride: 4, Trigrams: [][]uint64{make([]uint64, 16), make([]uint64, 16)}}
	word.Trigrams[0][5] = 14
	word.Trigrams[1][9] = 2
	word.FollowedBy['('>>6] |= 1 << ('(' & 63)
	for i := 0; i < 128; i++ {
		if grammarIdent(byte(i)) {
			word.Code[i] = 1 + byte(i%3)
			word.Tags[i] = byte(i % 8)
		}
	}
	w, err := CompileWordPlan(word)
	if err != nil {
		t.Fatal(err)
	}
	r := testRollupSpec(8)
	r.WideEntropy = true
	r.MaxWidth = limit
	p, err := CompileRollup(r)
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{"[A-Z]+", "a[0-9]*", "P+K"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	a := grammarExample()
	a.Terminal = &TerminalSpec{Forms: forms, Word: w, Rollup: p}
	a.Surface = &SurfaceSpec{Quotes: "'\"", Pairs: "()[]{}", Escape: 92, Infix: 39, Prefixes: "D", CheckUTF8: true, LineOpen: "//", LineEnd: 10, BlockOpen: "/*", BlockClose: "*/", Interior: 2, Minimum: 6, Syntax: true}
	for i := 0; i < 256; i++ {
		b := byte(i)
		a.Surface.Counted[b] = b >= 128 || b == 'G'
		a.Surface.Totals[b] = 6
		if !grammarIdent(b) {
			a.Surface.Totals[b] = b
		}
		a.Surface.Trim[b] = b == 32 || b == 9
		a.Surface.Flags[b] = uint16(i) * 137
	}
	if configure != nil {
		configure(a.Surface)
	}
	a.Islands = &IslandSpec{Sequences: []GroupSequence{{ID: 1, Open: '(', Gap: " \t", MaxGap: 18}}}
	a.Expression = &ExpressionSpec{Group: "()", Argument: ',', Decimal: '.', Exponent: "Ee", HexPrefix: "Xx", Gaps: GapSpace | GapLine | GapComment, Infix: []Operator{{Text: "%", Operation: Remainder, Precedence: 80}, {Text: "==", Operation: Equal, Precedence: 30}}}
	a.Grammar.Triggers = []Trigger{{Always(), ProjectIslands | view}}
	a.Limits.DerivedBytes = budget
	child := testGrammar(t, a)
	p1 := MustCompileMachine(MachineSpec{Start: "v", States: States{"v": {Otherwise("", Take(1)), AtEnd(Emit(1))}}, Programs: []FieldProgram{{Role: 1, Plan: child}}})
	opt := &p1.edges[p1.rows[p1.start].table['a']]
	if opt.span == nil || int(opt.width) != limit ||
		opt.span.universal != (view == 0) || (opt.span.wide != nil) != (view == 0) {
		t.Fatalf("terminal specialization for view=%d, limit=%d", view, limit)
	}
	return p1
}

func TestMachineSpanWideEquivalence(t *testing.T) {
	rng := rand.New(rand.NewSource(21673))
	for _, dec := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		for _, limit := range []int{1, 7, 32, 64} {
			for _, capBytes := range []int{126, 4096} {
				p := makeFusedColumn(t, dec, capBytes, limit)
				slow := *p
				slow.edges = append([]machineEdge(nil), p.edges...)
				for i := range slow.edges {
					e := &slow.edges[i]
					e.span = nil
					e.width = 0
					e.lexical = false
				}
				var left, right MachineCursor
				var got, want MachineField
				for seq := 0; seq < 72; seq++ {
					var data []byte
					switch seq % 8 {
					case 0:
						data = []byte("D%20" + strings.Repeat("abR", 44) + "!aTG==54")
					case 1:
						data = []byte("s" + strings.Repeat("abAB19", 19) + "%2e" + strings.Repeat("xxxxxxxx", 95) + "abc ")
					case 2:
						data = []byte(strings.Repeat("aBCab", 9) + "tag(\"yo\") 3.4==9 / " + strings.Repeat("XYZ", 301))
					case 3:
						data = []byte("STRING" + strings.Repeat("D", limit) + string([]byte{0x89, 0xff}) + strings.Repeat("A98😀.P[]'zz(xt)//b\n", 44))
					case 4:
						data = []byte("xxG" + strings.Repeat("B", limit) + "%4B\\u0204+ % /" + strings.Repeat("aGba(", 35))
					case 5:
						data = []byte(strings.Repeat("abcWe01", 70) + "%f%\\uD800" + strings.Repeat("\\uabc", 34))
					default:
						data = make([]byte, 900+seq)
						rng.Read(data)
					}
					switch seq / 8 % 3 {
					case 1:
						data = data[:min(len(data), max(1, limit+seq%4-1))]
					}
					got, want = MachineField{}, MachineField{}
					if left.Reset(p, 13, func(x MachineField) { got = x }) != nil || right.Reset(&slow, 13, func(x MachineField) { want = x }) != nil {
						t.Fatal("reset")
					}
					for pos := 0; pos < len(data); {
						end := len(data)
						if seq/8%3 == 2 {
							end = min(end, pos+1+rng.Intn(limit+5))
						}
						n, err := left.Feed(data[pos:end], end == len(data))
						m, ref := right.Feed(data[pos:end], end == len(data))
						if err != ref || n == 0 || n != m || left.Stats() != right.Stats() || left.Status() != right.Status() || left.Done() != right.Done() || left.Offset() != right.Offset() {
							t.Fatalf("stream view=%d limit=%d budget=%d fixture=%d cut=%d", dec, limit, capBytes, seq, end)
						}
						pos += n
					}
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("field view=%d limit=%d budget=%d fixture=%d", dec, limit, capBytes, seq)
					}
				}
			}
		}
	}
}
