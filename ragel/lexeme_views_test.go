package ragel

import "testing"

func TestLexemeNormalizedOrigin(t *testing.T) {
	p := labelPlan(t)
	program, _ := CompileLexemeProjection(p, 14)
	raw := []byte("Tea+%42ook+Le%61f+TEA")
	norm := []byte("tea book leaf tea")
	sc := &Scratch{normBuf: norm,
		normRawFrom: []int32{0, 1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20},
		normRawTo:   []int32{1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21}}
	sc.Stats.BytesTotal, sc.Stats.NormLen, sc.Stats.HasDecoded = len(raw), len(norm), true
	const base = 800
	var work LexemeWork
	var buf LexemeBuffer
	field, ok := program.BeginNormalized(raw, base, sc, &buf, &work)
	if !ok {
		t.Fatal("binding")
	}
	for i := 0; i < len(norm); {
		length, classes, h := field.Word(base + i)
		n, c, k := p.Prefix(norm[i:])
		if length != n || classes != c || h != k {
			t.Fatal("changed normalized decision")
		}
		i += n
		i += field.Horizontal(base + i)
	}
	if work.MappedWords != 2 || work.LogicalOnly != 2 || work.Words != 2 || work.Spaces != 0 {
		t.Fatalf("source map %+v", work)
	}
	c := field.Cursor(raw, base)
	var got LexemeFacts
	for _, off := range []int{0, 4, 11, 18} {
		n := c.Word(&got, base+off, base+off, len(raw)-off)
		if off == 4 || off == 11 {
			if n != 0 {
				t.Fatal("shared escaped spelling")
			}
			continue
		}
		want := p.StartFacts()
		if n != want.Extend(raw[off:]) || want != got {
			t.Fatalf("lost original case at %d", off)
		}
	}
	if _, ok = program.BeginNormalized(raw[1:], base, sc, &buf, nil); ok {
		t.Fatal("accepted partial source")
	}
}

func TestLexemeSymbolOrigin(t *testing.T) {
	p := labelPlan(t)
	program, _ := CompileLexemeProjection(p, 14)
	class, err := CompileSymbolMap(SymbolValue{Class: 1}, SymbolValue{Class: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileSymbolPlan(class, SymbolOptions{PercentUTF8: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{"Tea", "T%65a", "Te%61", "Te_a", "Tea_"} {
		raw := []byte(spelling + "!")
		const base = 42
		var buf LexemeBuffer
		var work LexemeWork
		field := program.Begin(raw, base, RunIndex{}, &buf, &work)
		reader := plan.Read(raw)
		word := field.StartSymbolWord(base)
		for {
			s := reader.Peek()
			if s.Byte != '_' && !word.Step(s) {
				break
			}
			reader.Next()
		}
		c, h := word.Finish(base + reader.Peek().Start)
		_, expected, hash := p.Prefix([]byte("Tea"))
		if c != expected || h != hash || reader.Peek().Byte != '!' || (work.Words == 1) != (spelling == "Tea") {
			t.Fatalf("%s %+v", spelling, work)
		}
	}
}
