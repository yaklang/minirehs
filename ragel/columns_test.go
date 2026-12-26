package ragel

import (
	"math/rand"
	"testing"
)

func referenceColumns(b []byte, primary, alternate byte) Columns {
	sep := func(i int) bool { return b[i] == primary || b[i] == alternate }
	i := 0
	for i < len(b) && !sep(i) {
		i++
	}
	head := i
	for i < len(b) && sep(i) {
		i++
	}
	start := i
	for i < len(b) && !sep(i) {
		i++
	}
	end := i
	for i < len(b) && sep(i) {
		i++
	}
	return Columns{head, start, end, i}
}

func TestColumnPlan(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for _, split := range [][2]byte{{' ', '\t'}, {0, 0xff}, {',', ','}, {0x80, 0x81}} {
		a, b := split[0], split[1]
		p := CompileColumnPlan(a, b)
		for n := 0; n <= 96; n++ {
			for j := 0; j < 64; j++ {
				buf := make([]byte, n+j%8)
				x := buf[j%8:]
				for i := range x {
					x[i] = [...]byte{a, b, a ^ 1, b ^ 1, byte(rng.Intn(256))}[rng.Intn(5)]
				}
				s, both := p.Split(x)
				if s != referenceColumns(x, a, a) || both != referenceColumns(x, a, b) {
					t.Fatalf("col %x sep %x got %+v and %+v", x, split, s, both)
				}
			}
		}
	}
}

func TestColumnPlanNoAlloc(t *testing.T) {
	p := CompileColumnPlan(' ', '\t')
	b := []byte("alpha\tone  two\tthree  four")
	if n := testing.AllocsPerRun(500, func() { p.Split(b) }); n != 0 {
		t.Fatalf("Split allocated %v times", n)
	}
}
