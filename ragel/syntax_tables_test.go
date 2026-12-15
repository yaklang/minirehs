package ragel

import (
	"strings"
	"testing"
)

func TestSyntaxByteClasses(t *testing.T) {
	for i, got := range syntaxBytes {
		b := byte(i)
		want := syntaxByte{fold: b, hex: 16, sequence: sequenceByte(b)}
		if b >= 'A' && b <= 'Z' {
			want.fold = b + ('a' - 'A')
		}
		if d := strings.IndexByte("0123456789abcdef", want.fold); d != -1 {
			want.hex = byte(d)
		}
		switch {
		case want.fold >= 'a' && want.fold <= 'z':
			want.kind, want.gramWord = byteLetter, want.fold
			if b == want.fold {
				want.hint = hintLowerCase
			}
		case b >= '0' && b <= '9':
			want.kind, want.gramWord = byteDigit, '0'
		case b == '_' || b >= 128:
			want.kind, want.gramWord = byteName, b
			if b >= 128 {
				want.hint = hintNonASCII
			}
		default:
			want.gramToken = b < 9 || b == 10 || b == 13 || b > 32
		}
		if got != want {
			t.Fatalf("byte %02x: got %+v, want %+v", b, got, want)
		}
	}
}

func TestSyntaxKeywordLookup(t *testing.T) {
	// Compare both recognized words and unknown words occupying the same
	// slots. A hash match alone must never produce a keyword.
	check := func(k uint64) {
		t.Helper()
		if got, want := lookupKeyword(k), keywordFromMaps(k); got != want {
			t.Fatalf("key %x: got %+v, want %+v", k, got, want)
		}
	}
	for _, m := range []map[uint64]byte{sqlWords, sqlRoles, jsKinds} {
		for k := range m {
			check(k)
		}
	}
	var covered [len(keywordTable)]bool
	for k := uint64(0); k < 8192; k++ {
		check(k)
		check(lexNumber | k)
		check(lexWord | k)
		if keywordFromMaps(k) == (keywordClass{}) {
			covered[keywordIndex(k)] = true
		}
	}
	for i, s := range keywordTable {
		if s.key != 0 && !covered[i] {
			t.Fatalf("missing negative lookup for slot %d", i)
		}
	}
}

func TestAlternativePrefixDispatch(t *testing.T) {
	// Cross the stream handoff and word boundaries with decoders that
	// start at byte zero, fork late, stay pending and fail, respectively.
	text := strings.Repeat("name9_", 85) + "A%20B+word%252B" + `\u00e9&amp;` +
		strings.Repeat("a", 509) + "%X; for (const v of items) { use(v) }"
	for _, field := range []FieldEncoding{FieldIdentity, FieldPercent, FieldJSONString} {
		o := alternateTestOptions()
		o.Field, o.FieldGrams = field, true
		s, err := NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.SetTokenReducer(alternateTestReduce)
		b := []byte(text)
		var want [FieldHTMLReferences + 1]FieldView
		for j := range want {
			want[j] = alternateReference(t, b, o, FieldEncoding(j))
		}
		for _, step := range []int{1, 63, 511, 512, len(b)} {
			s.Reset()
			for j := 0; j < len(b); j += step {
				s.Push(b[j:min(j+step, len(b))])
			}
			s.Finish()
			for j, ref := range want {
				v, ok := s.FieldView(FieldEncoding(j))
				if !ok {
					t.Fatalf("field %d step %d missing view %d", field, step, j)
				}
				verifyAlternate(t, v, ref)
			}
		}
	}
}
