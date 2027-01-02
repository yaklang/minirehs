package morpheme

import (
	"strings"
	"testing"
)

func TestMemberTableIdentity(t *testing.T) {
	var s MemberTable
	key, val := []byte("mode"), []byte("true")
	s.Bind(17, key, AtomKeywordCandidate, val, true)
	key[0], val[0] = 'a', 'x'
	for _, tc := range []struct {
		scope       int
		name, value string
		kind        AtomKind
		want        ValueRelation
		decoded     bool
	}{
		{17, "mode", "true", AtomKeywordCandidate, ValRelEqual, true},
		{17, "mode", "false", AtomKeywordCandidate, ValRelNotEqual, true},
		{17, "mode", "true", AtomStringLiteralCandidate, ValRelNotEqual, true},
		{18, "mode", "false", AtomKeywordCandidate, ValRelUnknown, false},
		{17, "Mode", "false", AtomKeywordCandidate, ValRelUnknown, false},
		{17, "mode", strings.Repeat("x", MaxVerifySpanBytes+1), AtomStringLiteralCandidate, ValRelUnknown, false},
		{17, strings.Repeat("k", MaxVerifySpanBytes+1), "value", AtomStringLiteralCandidate, ValRelUnknown, false},
	} {
		v, d := s.Bind(tc.scope, []byte(tc.name), tc.kind, []byte(tc.value), false)
		if v != tc.want || d != tc.decoded {
			t.Errorf("%+v got %v %t", tc, v, d)
		}
	}
	for i := 0; i <= MaxSymbolSlots; i++ {
		s.Bind(120+i, []byte("mode"), AtomInteger, []byte("2"), false)
	}
	if v, _ := s.Bind(120+MaxSymbolSlots, []byte("mode"), AtomInteger, []byte("1"), false); v != ValRelUnknown {
		t.Error("invented identity after capacity")
	}
}

// A quoted scalar is an identity, not a new identifier production.
func TestMemberBytesBySplit(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		value       string
		name, exact bool
	}{
		{"Main_2", true, true}, {"list-id", false, true}, {"-17", false, true},
		{"1st", false, true}, {"one two", false, false}, {"a.b", false, false},
		{"éclair", false, false}, {"", false, false}, {"_a_B", true, true},
		{strings.Repeat("a", MaxVerifySpanBytes), true, true},
		{strings.Repeat("a", MaxVerifySpanBytes+1), false, false},
		{strings.Repeat("a", 65), false, false},
	} {
		b := []byte(`{"role":"` + tc.value + `","next":0}`)
		for i := 0; i <= len(b); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(b[:i])
			w.FeedChunk(b[i:])
			w.Finish()
			_, _, words, ok := w.CompleteSymbolicField()
			if !ok || len(words) != 3 || !words[2].Is("next") {
				t.Fatalf("slot %q split %d", tc.value, i)
			}
			data, n := words[1].ScalarBytes()
			if words[1].IsName() != tc.name || (n != 0) != tc.exact || tc.exact && string(data[:n]) != tc.value {
				t.Fatalf("value %q split %d n %d name %v", tc.value, i, n, words[1].IsName())
			}
		}
	}
}

func TestMemberVisualConflictIsNotAnIdentity(t *testing.T) {
	var s ShortSpelling
	for _, c := range "pаge" {
		s.Add(c)
	} // Cyrillic small a
	if string(s.Mixed()) != "page" {
		t.Fatal("missing comparison form")
	}
	var m MemberTable
	bind := func(scope int, key, alt, val string) MemberComparison {
		return m.Compare(scope, []byte(key), []byte(alt), AtomInteger, []byte(val), alt != "")
	}
	if a := bind(1, "page", "", "1"); a.VisualConflict {
		t.Fatal(a)
	}
	if a := bind(2, "pаge", "page", "2"); a.VisualConflict {
		t.Fatal(a)
	}
	if a := bind(1, "pаge", "page", "2"); !a.VisualConflict || a.Relation != ValRelUnknown || !a.Decoded {
		t.Fatal(a)
	}
	if a := bind(1, "pаge", "page", "3"); a.VisualConflict || a.Relation != ValRelNotEqual {
		t.Fatal(a)
	}
	if a := bind(2, "page", "", "2"); a.VisualConflict || a.Relation != ValRelUnknown {
		t.Fatal(a)
	}
	if a := bind(1, "page", "", "3"); a.VisualConflict || a.Relation != ValRelNotEqual {
		t.Fatal(a)
	}
	if a := bind(3, "", "page", "1"); a.VisualConflict {
		t.Fatal(a)
	}
	if a := bind(3, "", "page", "3"); a.VisualConflict || a.Relation != ValRelUnknown {
		t.Fatal(a)
	}
	for _, v := range []string{"о", "о9", "ассе", "plain", "x.o", "pаge" + strings.Repeat("o", MaxVerifySpanBytes)} {
		s = ShortSpelling{}
		for _, c := range v {
			s.Add(c)
		}
		if len(s.Mixed()) > 0 {
			t.Errorf("invented form %q", v)
		}
	}
}

func TestMemberKnownKindAndUnknownValue(t *testing.T) {
	var m MemberTable
	k := []byte("reading")
	const str, num = AtomStringLiteralCandidate, AtomInteger
	first := m.CompareType(3, k, str, true)
	if first.Relation != ValRelUnknown {
		t.Fatal(first)
	}
	if d := m.Compare(3, nil, k, num, []byte("45"), false); d.VisualConflict {
		t.Fatal("type-only key reused as visual evidence")
	}
	if d := m.CompareType(3, k, str, false); d.Relation != ValRelUnknown {
		t.Fatal(d)
	}
	if d := m.CompareType(3, k, num, false); d.Relation != ValRelNotEqual || !d.Decoded || d.VisualConflict {
		t.Fatal(d)
	}
	if d := m.CompareType(4, k, num, false); d.Relation != ValRelUnknown {
		t.Fatal(d)
	}
	for _, tc := range []struct {
		value    string
		relation ValueRelation
	}{{"x", ValRelUnknown}, {"x", ValRelEqual}, {"y", ValRelNotEqual}} {
		if d := m.Compare(3, k, nil, str, []byte(tc.value), false); d.Relation != tc.relation || d.Decoded {
			t.Fatal(d)
		}
	}
	if d := m.CompareType(3, k, num, false); d.Relation != ValRelNotEqual || d.Decoded {
		t.Fatal(d)
	}
	if d := m.CompareType(3, k, str, false); d.Relation != ValRelUnknown {
		t.Fatal(d)
	}
	if r, _ := m.Bind(3, k, str, []byte("x"), false); r != ValRelEqual {
		t.Fatal(r)
	}
}

func TestMemberCompleteBindingPreferredOverPartial(t *testing.T) {
	var table MemberTable
	key := []byte("index")
	for i := 0; i < MaxSymbolSlots; i++ {
		table.CompareType(i, key, AtomStringLiteralCandidate, false)
	}
	table.Bind(72, key, AtomInteger, []byte("3"), false)
	if rel, _ := table.Bind(72, key, AtomInteger, []byte("4"), false); rel != ValRelNotEqual {
		t.Fatal(rel)
	}
}
