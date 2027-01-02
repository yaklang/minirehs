package ragel

import (
	"math/rand"
	"testing"
)

func TestTransferPrefixProduct(t *testing.T) {
	q, err := CompileASCIIClassifier([]string{"blue", "(?i:apple)", "[123]"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range [][4]uint64{{}, {0xffffffff, 1 << 63, ^uint64(0), ^uint64(0)}, {0x29eab0, 0xf388c9, 0x787e88, 0x2357689}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}} {
		p, err := CompileTransferPlan(TransferSpec{MaxBase64: 344, HexLead: "@milk", Reject: r})
		if err != nil {
			t.Fatal(err)
		}
		flags := TransferPrefix{Hex: 8, Base64: 16, Preview: 32}
		a, err := p.CompilePrefix(flags, 1024)
		if err != nil {
			t.Fatal(i, err)
		}
		if len(a.next) > 2 {
			if _, err = p.CompilePrefix(flags, 1); err == nil {
				t.Fatal("ignored state budget")
			}
		}
		m, err := JoinASCIIClassifiers(q, a, 1024)
		if err != nil {
			t.Fatal(i, err)
		}
		if _, err = JoinASCIIClassifiers(q, a, 1); err == nil {
			t.Fatal("ignored product budget")
		}
		t.Logf("case %d, prefix %d, product %d, table bytes %d", i, len(a.next), len(m.next), len(m.next)*(512+8))
		check := func(b []byte) {
			want, _ := q.PrefixClasses(b)
			if len(b) >= 2 && p.Hex(b[:2]).Kind() != NoTransfer {
				want |= flags.Hex
			}
			if len(b) >= 4 && p.Base64(b[:4]).Kind() != NoTransfer {
				want |= flags.Base64
			}
			if len(b) >= 8 {
				h := Base64Lookahead(b[:8])
				if p.Groups(&h, 2) {
					want |= flags.Preview
				}
			}
			got, _ := m.PrefixClasses(b)
			if want != got {
				t.Fatalf("policy %d size %d expected %x, got %x", i, len(b), want, got)
			}
		}
		for _, s := range []string{"blue", "apple", "tea", "1", "c3VtbWVy", "YXBwbGVz", "YnJlYWQ=", "YQ==", "1_3-+/ab", "blue%20sky"} {
			for end := 0; end <= len(s); end++ {
				check([]byte(s[:end]))
			}
		}
		var buf [13]byte
		for x := range 65536 {
			buf[0], buf[1] = byte(x), byte(x>>8)
			check(buf[:2])
		}
		z := rand.New(rand.NewSource(39))
		const alpha = "abcdefghijklmnoqrstuvwxyzABCDEFGHIKLMNOPQRSTUVWXYZ0123456789+/-_=+"
		for range 30000 {
			for j := range buf {
				buf[j] = alpha[z.Intn(len(alpha))]
			}
			check(buf[:z.Intn(14)])
		}
	}
}
