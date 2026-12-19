package ragel

import "testing"

func TestACLookbehind(t *testing.T) {
	var items []acItem
	add := func(key, predecessors string) {
		e := acOutEntry{targetIdx: uint16(len(items)), litLen: uint16(len(key))}
		if predecessors != "" {
			e.isGlushkov, e.hasPreClass = true, true
			for _, b := range []byte(predecessors) {
				e.preClass[b>>6] |= 1 << (b & 63)
			}
		}
		items = append(items, acItem{[]byte(key), e})
	}
	// Shared triggers, overlapping suffixes, and ordinary outputs on
	// both a proper prefix and a longer continuation.
	add("go", "A")
	add("go", "!")
	add("goo", "!")
	add("good", "!")
	add("ogo", "a")
	add("g", "")
	add("xgop", "")
	add("b", "")
	add("ax", "")
	add("!", "")
	add("\xad", "")
	add("bg", "!")
	add("bg", "")
	ref, fast := buildACDFA(items, false), buildACDFA(items, true)
	if fast.numStates <= ref.numStates || fast.numStates > ref.numStates+acExtraRows {
		t.Fatalf("expected bounded copies, states %d -> %d", ref.numStates, fast.numStates)
	}
	step := func(a *acDFA, state uint16, b byte) uint16 {
		return a.trans16[(int(state&0x7fff)*a.stride)+int(a.alphaMap[b])]
	}
	for input, want := range map[string]bool{
		"bgo": false, "xgo": false, "xgop": true, "bgoo": false, "bgood": false,
		"!go": true, "aGO": true, "aogo": true, "语go": true, "go": true,
		"xbG": true, "xg": true, "bg!good": true, "bgoogo": false,
	} {
		var state uint16
		for i := 0; i < len(input); i++ {
			state = step(&fast, state, input[i])
		}
		if got := state&0x8000 != 0; got != want {
			t.Errorf("%q dispatch = %t, want %t", input, got, want)
		}
	}

	// The unmodified AC supplies literal suffixes only. Check the actual
	// predecessor in the byte stream, independently of compressed classes,
	// inherited failure links and any copied DFA rows.
	var path [6]byte
	var walk func(int, uint16, uint16)
	walk = func(n int, a, b uint16) {
		if n == len(path) {
			return
		}
		for _, c := range []byte("A!bgoxd") {
			path[n] = c
			r, f := step(&ref, a, c), step(&fast, b, c)
			u, v := r&0x7fff, f&0x7fff
			if ref.outStart[u] != fast.outStart[v] || ref.outEnd[u] != fast.outEnd[v] {
				t.Fatalf("changed output list for %q", path[:n+1])
			}
			if f&0x8000 == 0 {
				for i := ref.outStart[u]; i < ref.outEnd[u]; i++ {
					e := &ref.outFlat[i]
					if !e.isGlushkov || !e.hasPreClass {
						t.Fatalf("lost unconditional output for %q", path[:n+1])
					}
					if j := n - int(e.litLen); j >= 0 {
						prev := path[j]
						if e.preClass[prev>>6]&(1<<(prev&63)) != 0 {
							t.Fatalf("lost trigger %d for %q", e.targetIdx, path[:n+1])
						}
					}
				}
			}
			walk(n+1, r, f)
		}
	}
	walk(0, 0, 0)

	// A budget failure must not partially rewrite the machine.
	for i := 0; i <= acExtraRows; i++ {
		add(string([]byte{byte(i), 'z'}), "!")
	}
	ref, fast = buildACDFA(items, false), buildACDFA(items, true)
	if fast.numStates != ref.numStates || len(fast.trans16) != len(ref.trans16) {
		t.Fatal("unexpected row count after budget fallback")
	}
	for i, v := range ref.trans16 {
		if fast.trans16[i] != v {
			t.Fatalf("partial rewrite at transition %d", i)
		}
	}
}

// Use fixed expected rows and outputs, independently of the lookbehind
// compiler. Both "she" and "he" inherit shorter terminal suffixes.
func TestACFailureRows(t *testing.T) {
	var items []acItem
	for i, key := range []string{"she", "he", "e", "hers", "HER", "HE"} {
		items = append(items, acItem{[]byte(key), acOutEntry{litLen: uint16(len(key)), targetIdx: uint16(i)}})
	}
	a := buildACDFA(items, false)
	if a.stride != 5 || len(a.trans16) != a.numStates*a.stride {
		t.Fatalf("got %d columns and %d cells for %d states", a.stride, len(a.trans16), a.numStates)
	}
	// BFS order is root, e, h, s, he, sh, her, she, hers.
	state := uint16(0)
	for _, step := range []struct {
		b    byte
		want uint16
		outs []uint16
	}{
		{'S', 3, nil}, {'h', 5, nil}, {'e', 7, []uint16{0, 1, 5, 2}},
		{'r', 6, []uint16{4}}, {'s', 8, []uint16{3}},
		{'H', 5, nil}, {'E', 7, []uint16{0, 1, 5, 2}},
		{'e', 1, []uint16{2}}, {0, 0, nil}, {'h', 2, nil}, {'e', 4, []uint16{1, 5, 2}},
	} {
		v := a.trans16[(int(state)*a.stride)+int(a.alphaMap[step.b])]
		if v&0x7fff != step.want || (v&0x8000 != 0) != (len(step.outs) > 0) {
			t.Fatalf("state %d, byte %q: transition %#x, want %d with outputs %v", state, step.b, v, step.want, step.outs)
		}
		state = step.want
		out := a.outFlat[a.outStart[state]:a.outEnd[state]]
		if len(out) != len(step.outs) {
			t.Fatalf("state %d: %d outputs, want %v", state, len(out), step.outs)
		}
		for i, id := range step.outs {
			if out[i].targetIdx != id {
				t.Fatalf("state %d, output %d: got %d want %d", state, i, out[i].targetIdx, id)
			}
		}
	}
}

func TestACRowWidthBoundary(t *testing.T) {
	for _, n := range []int{32767, 32768} {
		// One extra root edge forces an odd row width in both formats.
		key := make([]byte, n-2)
		a := buildACDFA([]acItem{
			{key, acOutEntry{litLen: uint16(len(key))}},
			{[]byte{1}, acOutEntry{litLen: 1}},
		}, true)
		if a.stride != 3 || len(a.trans16)+len(a.trans32) != 3*n {
			t.Fatalf("expected %d states with three columns, got stride=%d cells=%d", n, a.stride, len(a.trans16)+len(a.trans32))
		}
		if a.numStates != n || a.use32 != (n == 32768) {
			t.Fatalf("%d states: got %d, wide=%v", n, a.numStates, a.use32)
		}
		// The final state loops through its longest proper suffix and
		// must report the same output again on the next byte.
		for _, from := range []int{n - 2, n - 1} {
			i := (from * a.stride) + int(a.alphaMap[0])
			if a.use32 {
				if a.trans32[i] != uint32(n-1)|0x80000000 {
					t.Fatalf("wide transition from %d: %#x", from, a.trans32[i])
				}
			} else if a.trans16[i] != uint16(n-1)|0x8000 {
				t.Fatalf("narrow transition from %d: %#x", from, a.trans16[i])
			}
		}
	}
}
