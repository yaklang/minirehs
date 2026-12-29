package ragel

import "math/bits"

// Construct reachable pairs over the joint alphabet. Bound the transition
// footprint at 64 KiB. A large product retains the two independent DFAs.
type jointLex struct {
	alpha [256]byte
	next  []uint16
	hits  []uint64
	shift uint
}

func joinLex(ac [2]*LiteralMask) *jointLex {
	if ac[0] == nil || ac[1] == nil {
		return nil
	}
	t := new(jointLex)
	columns := make(map[[2]byte]byte)
	var rep []byte
	for i := 0; i < 256; i++ {
		k := [2]byte{ac[0].alpha[i], ac[1].alpha[i]}
		c, ok := columns[k]
		if !ok {
			c = byte(len(rep))
			columns[k] = c
			rep = append(rep, byte(i))
		}
		t.alpha[i] = c
	}
	t.shift = uint(bits.Len(uint(len(rep) - 1)))
	width := 1 << t.shift
	type state [2]uint16
	queue := []state{{}}
	known := map[state]uint16{{}: 0}
	t.hits = []uint64{0}
	for n := 0; n < len(queue); n++ {
		q := queue[n]
		t.next = append(t.next, make([]uint16, width)...)
		for c, b := range rep {
			a, u, _ := ac[0].Step(q[0], b)
			d, v, _ := ac[1].Step(q[1], b)
			dest := state{a, d}
			idx, ok := known[dest]
			if !ok {
				if (len(queue)+1)*width > 32768 || len(queue) >= 1024 {
					return nil
				}
				idx = uint16(len(queue) * width)
				known[dest] = idx
				queue = append(queue, dest)
				t.hits = append(t.hits, u|v)
			}
			if u|v != 0 {
				idx |= 32768
			}
			t.next[n*width+c] = idx
		}
	}
	return t
}
