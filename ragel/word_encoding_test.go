package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func TestMathTextView(t *testing.T) {
	plain := []byte("p.𝔄.one")
	called := 0
	reserve := func(n int) []byte { called++; return make([]byte, 0, n) }
	a, pos, n := FoldMathText(plain, nil, nil, true, reserve)
	if called != 0 || n != 0 || pos != nil || &a[0] != &plain[0] {
		t.Fatal("single marker materialized")
	}
	raw := []byte("p.𝔄.𝟗.x💡")
	a, pos, n = FoldMathText(raw, nil, nil, true, reserve)
	if got := string(a); got != "p.A.9.x💡" || called != 1 || n != 2 || !slices.Equal(pos, []int32{0, 1, 2, 6, 7, 11, 12, 13, 14, 15, 16, 17}) {
		t.Fatalf("mapping %v %d count %d", pos, n, called)
	}
	if testing.AllocsPerRun(30, func() {
		v, m, c := FoldMathText(raw, a[:0], pos[:0], true, nil)
		if c != n || !bytes.Equal(v, a) || !slices.Equal(pos, m) {
			t.Fatal("reuse")
		}
	}) != 0 {
		t.Fatal("steady state")
	}
}

func TestWordEncoding(t *testing.T) {
	p, err := CompileShiftedWords(ShiftedWordsSpec{Sample: 10, First: 'A', Low: 'C', High: 'H', MaxRun: 64, Initial: "?", Reject: "|"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Detect([]byte("a+ABcd+AD8-"), false) || !p.Detect([]byte("a+ABcd+AD8-"), true) || !p.Detect([]byte("a+AD8-"), false) {
		t.Fatal("prefix ownership")
	}
	for _, q := range []struct {
		b       string
		n       int
		strict  bool
		want    string
		changed bool
		status  GrammarStatus
	}{
		{"text+AD8-", 8, true, "text?", true, 0}, {"+AD8-", 64, false, "?", true, 0}, {"+-", 8, false, "+", true, 0},
		{"+-", 8, true, "+-", false, 0}, {"+AA-", 8, false, "+AA-", false, Invalid},
		{"abc", 2, true, "ab", false, Overflow}, {"+AD8", 16, true, "+AD8", false, 0},
	} {
		var buf [128]byte
		got, c, s := p.Decode([]byte(q.b), q.n, q.strict, buf[:0])
		if string(got) != q.want || q.changed != c || s != q.status {
			t.Fatalf("%q: %q %v %v", q.b, got, c, s)
		}
	}
	if _, err = CompileShiftedWords(ShiftedWordsSpec{}); err == nil {
		t.Fatal("zero plan accepted")
	}
	little := []byte{'a', 0, 'b', 0, 'c', 0}
	if DetectWordOrder(little, 0) != LittleWords || DetectWordOrder(little, BigWords) != BigWords || DetectWordOrder([]byte{0xff, 0xfe}, BigWords) != LittleWords {
		t.Fatal("byte order")
	}
	for _, lim := range []int{1, 2, 3, 4, 5} {
		got, st := AppendUTF16(nil, []byte{0xd8, 0x3d, 0xdc, 0xa1}, true, lim)
		if lim < 4 && (len(got) != 0 || st != Overflow) || lim >= 4 && (string(got) != "💡" || st != 0) {
			t.Fatalf("pair cut %d", lim)
		}
	}
}

func TestWordProjectionRole(t *testing.T) {
	p, err := CompileShiftedWords(ShiftedWordsSpec{Sample: 64, MaxRun: 64, First: 'A', Low: 'C', High: 'H', Initial: "?"})
	if err != nil {
		t.Fatal(err)
	}
	a, c, s := p.Printable([]byte("a+ACE-+AB+AD8-"), 24, nil)
	if string(a) != "a! AB?" || !c || s != 0 {
		t.Fatalf("printable %q %v %v", a, c, s)
	}
	a, c, s = p.Decode([]byte("+ACE-"), 24, true, nil)
	if string(a) != "+ACE-" || c || s != Invalid {
		t.Fatalf("implicit %q %v %v", a, c, s)
	}
}
