package ragel

import (
	"bytes"
	"math/rand"
	"reflect"
	"testing"
)

func TestRangeDirectoryEdges(t *testing.T) {
	var p partitionActionsPlan
	p.scale, p.prefix, p.extended, p.width, p.continued, p.utf8 = 3, 61, 125, 3, '%', true
	p.escapes['%'], p.escapes[92] = true, true
	var d, other rangeDirectory
	rng := rand.New(rand.NewSource(17))
	var reader intervalReader
	reader.limits = &p
	plan := &FlowActionPlan{}
	plan.loop.decodeCap = 731
	for batch := 0; batch < 32; batch++ {
		input := make([]byte, 1337)
		if _, err := rng.Read(input); err != nil {
			t.Fatal(err)
		}
		seq := []byte(`a%b3b++c4[]e\\\\\\\\'':;|&::÷中%78+x=%30a{a $\{ \",\"`)
		for i := range input {
			if batch%4 != 0 {
				input[i] = seq[int(input[i])%len(seq)]
			}
		}
		if batch == 1 {
			copy(input, bytes.Repeat([]byte{92, 34, 44, 92, 34, '1'}, 200))
		}
		if batch == 2 {
			copy(input, bytes.Repeat([]byte{0x80}, 512))
		}
		d.reset()
		for i, b := range input {
			if i == 600 {
				other.inherit(&d)
				d, other = other, d
			}
			d.put(&p, b, i)
		}
		for j := 0; j < 440; j++ {
			start := rng.Intn(400)
			n := rng.Intn(936) + 1
			limited := j&1 != 0
			a := flowActionReader{plan: plan}
			d.decisions(&a, &p, start, n, limited)
			var want flowDecodePolicy
			var short shortDecisions
			if limited && n > p.prefix {
				want.probe = p.prefix
				want.target = 1 + (p.prefix-1)/p.scale
			}
			for k, b := range input[start : start+min(n, plan.loop.decodeCap)] {
				want.put(&reader, b, k+1)
				short.push(b, k+1)
			}
			convert := func(x flowDecodePolicy) bool { return x.hasHex && !x.space }
			end := min(n, want.limit(plan.loop.decodeCap))
			bits := func(x shortDecisions) [4]bool { a, b, c, d := x.flags(end); return [4]bool{a, b, c, d} }
			if a.decode.short != want.short || convert(a.decode) != convert(want) || bits(a.short) != bits(short) {
				t.Fatalf("batch %d start %d width %d limit %d got %v/%t want %v/%t", batch, start, n, end, bits(a.short), convert(a.decode), bits(short), convert(want))
			}
			cut := n
			for cut > 0 && input[start+cut]&0xc0 == 0x80 {
				cut--
			}
			if cut >= p.width-1 {
				for i := 1; i < p.width; i++ {
					if input[start+cut-i] == p.continued {
						cut -= i
						break
					}
				}
			}
			if got := d.prefixLength(&p, start, n); got != cut {
				t.Fatal(batch, start, n, cut, got)
			}
		}
	}
}

func TestRangeDispatchSharesSpelling(t *testing.T) {
	_, prog, opt, flag := newActionProbe(t, 4096)
	base, err := CompileFlowActions(prog, FlowActionSpec{MaxBytes: 4096, Lookahead: 16, Options: opt})
	if err != nil {
		t.Fatal(err)
	}
	view := base.boundVariant()
	raw := bytes.Repeat([]byte("green %67reen+test \\word-123abc\n"), 101)
	original := bytes.Clone(raw)
	parent := flowActionReader{raw: raw, directory: new(rangeDirectory)}
	for i, b := range raw {
		parent.directory.put(nil, b, i)
	}
	var child, whole flowActionReader
	for _, start := range []int{0, 1, 2, 31, 63, 64, 65, 137, 501} {
		for _, n := range []int{1, 11, 15, 47, 48, 63, 64, 91, 511, 512, 513, 1024, 1765, 2401} {
			child.commitRange(&parent, view, nil, 0, start, start+n, false)
			whole.reset(base)
			for _, b := range raw[start : start+n] {
				whole.put(b)
			}
			whole.close(false, n)
			first, second := FlowActions{&child}, FlowActions{&whole}
			x, y := first.Results(), second.Results()
			if child.cursor != n || !child.borrowed || &child.raw[0] != &raw[start] || child.origin != start ||
				!reflect.DeepEqual(first.Statistics(), second.Statistics()) || x.Flag(TrackRaw, flag) != y.Flag(TrackRaw, flag) || x.Flag(TrackDecoded, flag) != y.Flag(TrackDecoded, flag) {
				t.Fatalf("start %d width %d", start, n)
			}
		}
	}
	child.reset(nil)
	if !bytes.Equal(raw, original) {
		t.Fatal("borrowed range altered its parent")
	}
}
