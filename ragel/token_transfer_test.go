package ragel

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"testing"
)

func sampleTransfers(t *testing.T) *TransferPlan {
	t.Helper()
	p, err := CompileTransferPlan(TransferSpec{KeyFirst: "abc", KeyRest: "abc_123", MaxName: 4, MinAssigned: 3, MaxBase64: 128, MaxPercent: 80, HexLead: "az", Reject: [4]uint64{1}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTransferTokenOrigin(t *testing.T) {
	p := sampleTransfers(t)
	for _, tc := range []struct {
		src   string
		kind  TransferKind
		start int
	}{
		{"a=YmF0Y2g=", Base64Transfer, 2}, {"abc3=YmF0Y2g", Base64Transfer, 5}, {"abc=two%20words", PercentTransfer, 4},
		{"a+b=two%20words", NoTransfer, 0}, {"a=two+%20words", NoTransfer, 0}, {"a=AAAA", NoTransfer, 0},
		{"abc31=label%2f", PercentTransfer, 0}, {"AB=label%2f", PercentTransfer, 0}, {"a=b=", NoTransfer, 0}, {"%", PercentTransfer, 0},
	} {
		raw := []byte(tc.src)
		m := BuildByteSetMask(tc.src)
		for _, mask := range []*[4]uint64{nil, &m} {
			v := p.Field(raw, mask)
			i, j := v.Span()
			if v.Kind() != tc.kind || i != tc.start || tc.kind != NoTransfer && (j != len(raw) || !p.MayField(raw, mask) || !bytes.Equal(v.Bytes(), raw[i:])) {
				t.Fatalf("source %q kind=%d [%d,%d)", tc.src, v.Kind(), i, j)
			}
		}
	}
	for _, bad := range []TransferSpec{{MaxName: -1}, {MaxName: 2}, {KeyRest: "a%"}, {KeyFirst: "="}, {KeyFirst: "+"}} {
		if _, err := CompileTransferPlan(bad); err == nil {
			t.Fatal("invalid transfer declaration")
		}
	}
}

func TestRadixChunksAndBudgets(t *testing.T) {
	p := sampleTransfers(t)
	check := func(kind TransferKind, raw []byte, want []byte, valid bool) {
		t.Helper()
		var r RadixReader
		for i := 0; i <= len(raw); i++ {
			buf := make([]byte, len(raw)+3)
			r.Reset(kind)
			n, a := r.Feed(raw[:i], buf, false)
			k, b := r.Feed(raw[i:], buf[n:], true)
			if valid {
				if a.Status&Partial == 0 || b.Status != 0 || n+k != b.Written || !bytes.Equal(want, buf[:n+k]) || b.Mask != BuildByteSetMask(string(want)) {
					t.Fatalf("kind=%d n=%d cut=%d status=%v/%v", kind, len(raw), i, a.Status, b.Status)
				}
			} else if b.Status&Invalid == 0 {
				t.Fatalf("accepted %q cut %d", raw, i)
			}
			if _, x := r.Feed(nil, buf, true); x.Status != Invalid {
				t.Fatal("second final")
			}
		}
		var v TransferToken
		if kind == HexTransfer {
			v = p.Hex(raw)
		} else {
			v = p.Base64(raw)
		}
		if v.Kind() == NoTransfer {
			if valid && len(want) >= 3 {
				t.Fatal("missing transfer")
			}
			return
		}
		var dst [160]byte
		f := v.Decode(dst[:])
		if valid != (f.Status == 0) || valid && (!bytes.Equal(want, dst[:f.Written]) || f.Mask != BuildByteSetMask(string(want))) {
			t.Fatalf("whole kind=%d %q %v", kind, raw, f)
		}
		if valid {
			for n := 0; n < len(want); n++ {
				f = v.Decode(dst[:n])
				if f.Status != Overflow || f.Written != n {
					t.Fatalf("size=%d status=%v n=%d", n, f.Status, f.Written)
				}
			}
		}
	}
	for _, s := range []string{"", "a", "ab", "abc", "annual report", "z/ab\xfb\xff\xfe", "aaz\x01"} {
		data := []byte(s)
		for _, x := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			check(Base64Transfer, []byte(x.EncodeToString(data)), data, true)
		}
		check(HexTransfer, []byte(hex.EncodeToString(data)), data, true)
	}
	for _, s := range []string{"=", "Yg=", "AAB", "b", "YQ==Yg", "q-+_", "YWJjCDE==", "YWJj\n", "YWJjY==", "YWJjYQ=F", "YWJj+_-_", "YWJjZx==", "YWJjYWB="} {
		check(Base64Transfer, []byte(s), nil, false)
	}
	for _, s := range []string{"F", "61X0", "7a3", "6-"} {
		check(HexTransfer, []byte(s), nil, false)
	}
}

func TestRadixRoundtrip(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	var src, enc, got [208]byte
	p, _ := CompileTransferPlan(TransferSpec{MaxBase64: len(enc)})
	for i := 0; i < 640; i++ {
		b := src[:3+rng.Intn(127)]
		rng.Read(b)
		for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			e.Encode(enc[:], b)
			v := p.Base64(enc[:e.EncodedLen(len(b))])
			f := v.Decode(got[:])
			if f.Status != 0 || !bytes.Equal(got[:f.Written], b) {
				t.Fatalf("size=%d status=%v", len(b), f.Status)
			}
		}
	}
	if a := testing.AllocsPerRun(100, func() {
		var dst [128]byte
		v := p.Base64([]byte("ZGVjZW1iZXI="))
		if v.Decode(dst[:]).Written != 8 {
			t.Fatal("projection")
		}
	}); a != 0 {
		t.Fatal(a)
	}
}
