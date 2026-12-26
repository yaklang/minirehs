package ragel

import (
	"bytes"
	"encoding/base64"
	"testing"
	"unicode/utf8"
)

func TestBase64HeadContinuation(t *testing.T) {
	p, err := CompileTransferPlan(TransferSpec{MaxBase64: 512, Reject: [4]uint64{1}})
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("Helsinki 上海 dates \t autumn")
	for n := 1; n <= len(src); n++ {
		for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			b := []byte(e.EncodeToString(src[:n]))
			h := Base64Lookahead(b)
			var buf [128]byte
			m, status := p.ContinueBase64(&h, buf[:])
			if status != 0 || !bytes.Equal(src[:n], buf[:m]) || !p.UTF8Prefix(&h) {
				t.Fatalf("%d bytes: %d %d", n, m, status)
			}
			if _, status = p.ContinueBase64(&h, buf[:n-1]); status != Overflow {
				t.Fatal("budget")
			}
			if h.Digits()+h.Padding() != len(b) || p.Groups(&h, 2) != (n >= 6) {
				t.Fatal("wrong window")
			}
		}
	}
	// Committed short predicates survive a bad third group.
	h := Base64Lookahead([]byte("VGltZXMgcw!!"))
	if !p.Groups(&h, 2) || p.Groups(&h, 3) || p.UTF8Prefix(&h) {
		t.Fatal("later group changed an earlier fact")
	}
	for _, text := range [][]byte{{0xe0, 0x80}, {0xed, 0xaf}, {0xc0, 0xaf}, {0xfc, 0x81}, {0x80}, {0}} {
		b := []byte(base64.RawStdEncoding.EncodeToString(text))
		h = Base64Lookahead(b)
		if p.UTF8Prefix(&h) {
			t.Fatal("malformed or excluded prefix")
		}
	}
	// The permissive spelling retains noncanonical trailing bits
	// independently of the strict transfer reader.
	data := []byte("YWJjZR==")
	h = Base64Lookahead(data)
	var dst [32]byte
	n, s := p.ContinueBase64(&h, dst[:])
	if s != 0 || string(dst[:n]) != "abce" || !utf8.Valid(dst[:n]) || p.Base64(data).Decode(dst[:]).Status != Invalid {
		t.Fatal("alphabet policy crossed tracks")
	}
}
