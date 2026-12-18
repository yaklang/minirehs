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
		return a.trans16[(int(state&0x7fff)<<a.alphaShift)|int(a.alphaMap[b])]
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
