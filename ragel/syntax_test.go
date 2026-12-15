package ragel

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"unsafe"
)

func syntaxProgram(t testing.TB) *Program {
	t.Helper()
	b := NewBuilder()
	prefix := b.Flag("prefix")
	b.RuleFlag(prefix, b.LitI("select"))
	// A Go action forces a handoff, including when it ends inside a word.
	h := b.Slot("handoffs")
	b.OnMatch(b.LitI("AS"), func(c *ActionCtx) { c.AddSlot(h, 1) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func checkSyntax(t testing.TB, p *Program, cfg SyntaxOptions, b []byte, split int) {
	t.Helper()
	var eventCount, maxEnd uint32
	s, err := NewSyntaxState(cfg, func(e SyntaxEvent) {
		if e.From >= e.To || e.Language&cfg.Languages == 0 || e.Role >= SyntaxRoles {
			t.Fatalf("invalid event: %+v", e)
		}
		eventCount++
		maxEnd = max(maxEnd, e.To)
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Push(b)
	want := *s.Finish()
	if want.Events != eventCount || want.Processed < maxEnd {
		t.Fatal("event count or range")
	}
	for _, p := range []*SyntaxPositions{&want.Positions, &want.SQL.Positions, &want.SQL.Anchors, &want.Markup.Tags, &want.CSS.Positions, &want.JSON.KeyPositions, &want.JavaScript.Anchors} {
		if p.Covered > want.Processed || p.Last > want.Processed || p.First > p.Last || p.MaxGap > want.Processed || p.MeanDistance() > float64(want.Processed) || p.GapSquares > uint64(want.Processed)*uint64(want.Processed) {
			t.Fatalf("invalid positional summary: %+v in %d bytes", p, want.Processed)
		}
	}
	s.Reset()
	s.Push(b[:split])
	s.Push(nil)
	s.Push(b[split:])
	if got := s.Finish(); *got != want || s.Finish() != got {
		t.Fatalf("chunk boundary %d changed the summary", split)
	}
	if int(want.Processed) > len(b) || want.Positions.Count != want.Tokens || want.Positions.Covered > want.Processed || want.Events < uint32(want.Retained) {
		t.Fatalf("invalid bounds: %+v", want)
	}
	for _, ev := range want.Evidence[:want.Retained] {
		if ev.From >= ev.To || ev.To > want.Processed {
			t.Fatalf("invalid evidence %+v within %d", ev, want.Processed)
		}
	}
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true, EnableWindowEntropy: true, EnableSyntaxWindow: true, EnableSketch12: true, CollectChainPositions: true, MaxDecodeBytes: 2 * DefaultMaxDecodeBytes, SkipLegacyMaterialize: true}
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if _, err = engine.ScanStream(b, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		before := sc.Stats
		norm := bytes.Clone(sc.NormBytes())
		if sc.TrackSyntax(TrackRaw) != nil {
			t.Fatal("syntax enabled by default")
		}
		if err = sc.SetSyntax(cfg); err != nil {
			t.Fatal(err)
		}
		if _, err = engine.ScanStream(b, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if sc.Stats != before || !bytes.Equal(sc.NormBytes(), norm) {
			t.Fatal("changed legacy statistics or decoded bytes")
		}
		if v := sc.TrackSyntax(TrackRaw); v == nil || *v != want {
			t.Fatalf("raw mismatch on %d bytes: got %+v, want %+v", len(b), v, want)
		}
		dec := sc.TrackSyntax(TrackDecoded)
		if before.HasDecoded {
			s.Reset()
			s.Push(norm)
			if v := s.Finish(); dec == nil || *dec != *v {
				t.Fatalf("decoded mismatch: got %+v want %+v", dec, v)
			}
		} else if dec != nil {
			t.Fatal("nonexistent decoded track")
		}
		if err = sc.SetSyntax(SyntaxOptions{}); err != nil || sc.TrackSyntax(TrackRaw) != nil {
			t.Fatal("disable", err)
		}
	}
}

func TestSyntaxParity(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, v := range []string{"", " ", "name at last", "SELECT col AS title FROM records WHERE valid=1 AND status='ready'", "_key97=1300%2Bitem%2Fname", strings.Repeat("abc,123; ", 85), strings.Repeat("!<>?", 180), strings.Repeat("a%20as%20b%20", 320), strings.Repeat("abcdefghIjklM", 500)} {
		b := []byte(v)
		for _, n := range []int{0, 3, 32, 67, 513} {
			checkSyntax(t, p, SyntaxOptions{Languages: SyntaxAll, MaxTokens: n, MaxBytes: n}, b, min(n, len(b)))
		}
	}
	t.Logf("state=%d summary=%d lexer=%d scratch=%d", unsafe.Sizeof(SyntaxState{}), unsafe.Sizeof(SyntaxSummary{}), unsafe.Sizeof(syntaxLexer{}), unsafe.Sizeof(Scratch{}))
}

func TestSyntaxSQLBoundaries(t *testing.T) {
	cfg := SyntaxOptions{Languages: SyntaxSQL}
	text := []byte("SELECT sum(p.cost) FROM parts p WHERE p.count>=2 AND p.note='it''s fine' /* report */")
	for i := 0; i <= len(text); i++ {
		ev := 0
		s, err := NewSyntaxState(cfg, func(e SyntaxEvent) {
			if e.From >= e.To || int(e.To) > len(text) {
				t.Fatalf("invalid offset %+v", e)
			}
			ev++
		})
		if err != nil {
			t.Fatal(err)
		}
		s.Push(text[:i])
		s.Push(text[i:])
		result := s.Finish()
		sql := result.SQL
		if sql.Calls != 1 || sql.Comments != 1 || sql.Comparisons != 2 || sql.BooleanLinks != 1 || sql.Clauses != 3 || sql.LinkedClauses != 2 || sql.QualifiedNames != 3 || result.Languages != SyntaxSQL || sql.Status != SyntaxComplete || ev != int(result.Events) {
			t.Fatalf("boundary %d: %+v", i, sql)
		}
	}
	for _, tc := range []struct {
		text                string
		flags               SyntaxStatus
		token, bytes, depth int
	}{
		{"select title from", SyntaxPartial, 0, 0, 0},
		{"select key from items where name='a", SyntaxPartial, 0, 0, 0},
		{"select id from items", SyntaxByteLimit, 0, 6, 0},
		{"select title from data", SyntaxTokenLimit, 3, 0, 0},
		{"select (((nested)))", SyntaxDepthLimit, 0, 0, 2},
	} {
		q, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, MaxTokens: tc.token, MaxBytes: tc.bytes, MaxDepth: tc.depth}, nil)
		q.Push([]byte(tc.text))
		v := q.Finish()
		if v.Status&tc.flags == 0 {
			t.Fatalf("%q: %+v", tc.text, v.SQL)
		}
	}
}

func TestSyntaxPositionBounds(t *testing.T) {
	// Sparse positions over the largest allowed field. Validate both
	// sums independently of the online sorted-pair recurrence.
	var p SyntaxPositions
	var weighted int64
	n := int64(MaxSyntaxTokens)
	for i := int64(0); i < n; i++ {
		x := int64(MaxSyntaxBytes) * (i + 1) / n
		p.add(uint32(x-1), uint32(x))
		weighted += (2*i + 1 - n) * x
	}
	if p.PairDistance != uint64(weighted) || p.Count != MaxSyntaxTokens || p.GapSquares > uint64(MaxSyntaxBytes)*MaxSyntaxBytes || p.Last != MaxSyntaxBytes {
		t.Fatal(p, weighted)
	}
	if _, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, MaxBytes: math.MaxInt}, nil); err == nil {
		t.Fatal("accepted unbounded bytes")
	}
}

func FuzzSyntaxParity(f *testing.F) {
	p := syntaxProgram(f)
	defer p.Close()
	f.Add([]byte(`avg(rate(reads{tag=~"2.."}[25ms])) by (zone)`), uint16(52), uint8(45))
	for _, sql := range []string{
		"SELECT avg(price) AS amount, sum(x.units) FROM orders x GROUP BY x.category",
		"SELECT sum(total) OVER (ORDER BY occurred), count(*) FROM entries",
		"SELECT x.*, y.id FROM x LEFT JOIN y ON x.id=y.key",
		"WITH a AS (SELECT 1) SELECT CAST(x AS DECIMAL(10,2)) FROM a",
		"CREATE TABLE items (id int, name varchar(32)); INSERT INTO items (id) VALUES (5)",
	} {
		f.Add([]byte(sql), uint16(len(sql)+7), uint8(200))
	}
	for _, x := range []string{`<p title="a" style="color: teal">Tea &amp; milk</p>`, `{"k":["\u00f1",0.4E+3]}`, `.panel { color: rgb(1,2,3) }`, "const x = `a ${v.get('b')} c`;", `<!-- a --><script>if (x<y) note.say("ok");</script>`, `<n><!-- --><![CDATA[x]]></n>`, `<?xml version="1.0"?><Q k="value"/>`} {
		f.Add([]byte(x), uint16(len(x)+1), uint8(210))
	}
	for _, x := range []string{"", "a AS Name, total > 0", "select (b, c) from t", `'it''s' and "c" /*ok*/`, "word%20as%20part", strings.Repeat("a0;", 40)} {
		f.Add([]byte(x), uint16(0), uint8(0))
	}
	f.Fuzz(func(t *testing.T, b []byte, n uint16, m uint8) {
		if len(b) > 4096 {
			t.Skip()
		}
		checkSyntax(t, p, SyntaxOptions{Languages: SyntaxAll, MaxBytes: int(n), MaxTokens: int(m)}, b, int(n)%(len(b)+1))
	})
}
