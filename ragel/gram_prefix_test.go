package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func TestOrderedPrefixStopsOnlyTheKeyColumn(t *testing.T) {
	p, err := CompileGramStride(GramStrideSpec{Min: 3, Max: 5, PrefixStep: 2, PrefixBytes: 8, TailStarts: 5, BucketBits: 12, Salts: [2]uint64{123, 42}, FoldASCII: true})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := fixtureFlow(FlowSchema{MaxFields: 1, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, GramStride: p}}})
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte("xxY+%41z\xff"), 9)
	var cur FlowCursor
	var sink orderedKeySink
	keys, expected := make([]uint16, p.Capacity()), make([]uint16, p.Capacity())
	for _, width := range []int{1, 2, 3, 7, 11, 19, 51, len(raw)} {
		n, st := p.Project(raw[:width], expected)
		if st != 0 {
			t.Fatal(st)
		}
		for split := 0; split <= len(raw); split++ {
			sink = orderedKeySink{keys: keys}
			if err := cur.Reset(plan, entryPlain, 0, &sink); err != nil {
				t.Fatal(err)
			}
			if cur.ExpectOrderedPrefix(len(raw), 0) == nil || cur.ExpectOrderedPrefix(len(raw), len(raw)+1) == nil {
				t.Fatal("accepted invalid width")
			}
			if err := cur.ExpectOrderedPrefix(len(raw), width); err != nil {
				t.Fatal(err)
			}
			if cur.ExpectOrderedPrefix(len(raw), width) == nil {
				t.Fatal("duplicate subscription")
			}
			if _, err := cur.Feed(raw[:split], false); err != nil {
				t.Fatal(err)
			}
			if _, err := cur.Feed(raw[split:], true); err != nil {
				t.Fatal(err)
			}
			if !sink.ok || sink.status != 0 || cur.Work().Consumed != len(raw) || !slices.Equal(keys[:sink.n], expected[:n]) {
				t.Fatalf("width %d at %d: status=%d keys=%d", width, split, sink.status, sink.n)
			}
		}
	}
	sink = orderedKeySink{keys: keys}
	if err := cur.Reset(plan, entryPlain, 0, &sink); err != nil {
		t.Fatal(err)
	}
	if err := cur.ExpectOrderedPrefix(len(raw)+1, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := cur.Feed(raw, true); err != nil {
		t.Fatal(err)
	}
	if sink.ok || cur.Status()&Invalid == 0 {
		t.Fatal("truncated field committed its prefix")
	}
}

func TestGramSequenceBareComponentIsolation(t *testing.T) {
	p, err := CompileGramStride(GramStrideSpec{Min: 2, Max: 3, PrefixStep: 1, TailStarts: 20, BucketBits: 14})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("one+two&key=a%32b&name=&tail")
	cursor := newFormProjection(t).Read(data)
	parts := testFormComponents(t)
	var column GramSequence
	var proj FormProjection
	if err := cursor.Project(parts, 123, &proj, nil); err != nil {
		t.Fatal(err)
	}
	if err := proj.SubscribeLastComponentKeys(p, len(data), &column); err != nil {
		t.Fatal(err)
	}
	var pair FormPair
	count := 0
	for cursor.Next(&pair, nil) {
		k, v := proj.Fields()
		desired := k
		if v.Role != 0 {
			desired = v
		}
		var got, want [80]uint16
		n, st, ok := column.Read(desired.Role, desired.RawStart, desired.RawEnd, got[:])
		m, ws := p.Project(data[desired.RawStart-123:desired.RawEnd-123], want[:])
		if !ok || st != 0 || ws != 0 || !slices.Equal(got[:n], want[:m]) {
			t.Fatalf("item %d", count)
		}
		if v.Role != 0 {
			if _, _, ok := column.Read(k.Role, k.RawStart, k.RawEnd, got[:]); ok {
				t.Fatal("obsolete key origin")
			}
		}
		count++
	}
	if count != 4 {
		t.Fatal(count)
	}
}

func TestOrderedKeySubstitution(t *testing.T) {
	p, err := CompileGramStride(GramStrideSpec{Min: 3, Max: 5, PrefixStep: 1, TailStarts: 13, BucketBits: 14, Salts: [2]uint64{123, 323}, FoldASCII: true})
	if err != nil {
		t.Fatal(err)
	}
	subst := map[byte]byte{'z': 'A', 'A': '*', '*': 'z'}
	q := p.WithSubstitutions(subst)
	clear(subst)
	raw := []byte("zA**zAbc**")
	base := []byte("A*zzA*bczz")
	var want, got, orig [78]uint16
	n, a := p.Project(base, want[:])
	count, b := q.Project(raw, got[:])
	_, c := p.Project(raw, orig[:])
	if a|b|c != 0 || n != count || !slices.Equal(want[:n], got[:count]) || orig == got {
		t.Fatal("substitution composed in the wrong order or modified original")
	}
}
