package morpheme

import (
	"strings"
	"testing"
)

func TestCompleteScalarRows(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		in   string
		want ScalarRows
	}{
		{"sku,qty\nblue,17\nred,8", ScalarRows{Rows: 3, Columns: 2, Numbered: true, Separator: OpComma}},
		{"\ufeffa;b\n3;7", ScalarRows{Rows: 2, Columns: 2, Numbered: true, Separator: OpSemi}},
		{"\"key\",\"tag\"\r\n\"x\",\"y\"", ScalarRows{Rows: 2, Columns: 2, Quoted: true, Separator: OpComma}},
		{"\"key\",\"count\"\n\"x\",\"5\"", ScalarRows{Rows: 2, Columns: 2, Quoted: true, Numbered: true, Separator: OpComma}},
		{"\ufeff[1, 5, 8]", ScalarRows{Rows: 1, Columns: 3, Numbered: true, Separator: OpComma, Bracketed: true}},
	} {
		b := []byte(tc.in)
		for j := 0; j <= len(b); j++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(b[:j])
			w.FeedChunk(b[j:])
			w.Finish()
			if v, ok := w.CompleteScalarRows(b); !ok || v != tc.want {
				t.Fatalf("%q at %d: %+v, ok=%t", tc.in, j, v, ok)
			}
		}
	}
	for _, s := range []string{"", "key,tag\nred,3\nname", "key;num\nred,7", "key,num\na,2\nb,ok", "id,qty\nx,=X1", "id;qty\nx;7;", "a,b\nx,-1", "a,b\nx,+4", "a,b\nx,@q", "a,b\nx,2/* */", "a,b\nx,2\n", "a,b\rX,3", "a,b\r\n\r\nx,4", "a,b\nX,2\nNext:msg", "[1,2)", "[1,２]", "[1,2]#", "[1,+2]", "[0,2e3]", "[1,2,]", "a,b\n\"x\",\"=a\"", "x,y\n\"u\",\"5 \"", "five\none", "\ufeffa,b\nu\ufeff,5", "a,b\nx,13\x00", "a,b\n" + strings.Repeat("1,2\n", 100) + "1,2"} {
		b := []byte(s)
		w.Scan(b, DefaultConfig())
		if v, ok := w.CompleteScalarRows(b); ok {
			t.Errorf("proved %q: %+v", s, v)
		}
	}
	b := []byte("k,n\na,2")
	w.Reset(DefaultConfig())
	w.FeedChunk(b[:4])
	w.InsertTransportBoundary()
	w.FeedChunk(b[4:])
	w.Finish()
	if _, ok := w.CompleteScalarRows(b); ok {
		t.Fatal("joined fields")
	}
}
