package ragel

import (
	"net/netip"
	"testing"
)

func TestNumericSpanValue(t *testing.T) {
	p := SpanValues{PackedAddress: true, NumberLabels: 1, LabelBreaks: [4]uint64{1<<'.' | 1<<'-'}}
	// Compare against the standard numeric parser, including a dotted tail,
	// overlap at the compression point, and invalid group counts.
	values := []string{"::", "::1", "::2", "ab::", "a:b:c:d:e:f:1:2", "0:1:0:3:0:4:0:5", "::ffff:192.0.2.1", "2001:db8::c000:201", "1:2:3:4:5:6:192.0.2.1", "2001:db8::", "1::2::3", ":::", "0:1:2:3:4:5:6::7", "a:", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7:8::", "::ffff:192.0.2.256", "::ffff:192.000.2.1", "[", "::ffff:0:0:0", "1234"}
	var h spanHost
	check := func(text string, want netip.Addr) {
		for _, src := range []string{text, "[" + text + "]:0090"} {
			h = spanHost{}
			var r AddressReader
			for i := range src {
				h.step(&p, &r, src[i], i+1)
				old := r
				_ = h.complete(r)
				if old != r {
					t.Fatal("checkpoint consumed state")
				}
			}
			v := h.complete(r)
			if v.Valid6 != want.Is6() || v.Valid6 && (netip.AddrFrom16(v.IPv6) != want || v.PaddedPort != (src != text)) {
				t.Errorf("%q: %+v, expected %s", src, v, want)
			}
		}
	}
	for _, text := range values {
		want, _ := netip.ParseAddr(text)
		check(text, want)
	}
	// A group has one to four hex digits. Go 1.22 netip accepts some
	// longer zero-padded groups, so pin both sides of this boundary.
	check("0a00::", netip.MustParseAddr("a00::"))
	check("00a00::", netip.Addr{})
	check("::00000", netip.Addr{})
	for _, src := range []string{"[::1]:", "[::2]x", "[::3", "[1::1]:65536", "[::1]:123456", "[::1]:0", "[]"} {
		h = spanHost{}
		var r AddressReader
		for i := range src {
			h.step(&p, &r, src[i], i+1)
		}
		if h.complete(r).Valid6 {
			t.Errorf("accepted %q", src)
		}
	}
}
func TestSpanComponentTerminals(t *testing.T) {
	word, err := CompileASCIIClassifier([]string{"[^:]+[.]test"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p := SpanValues{Classes: word, PackedAddress: true, NumberLabels: 1, LabelBreaks: [4]uint64{1<<'.' | 1<<'-'}}
	p.Split[1] = 1
	p.Terminate[0] = 1 << '#'
	for _, tc := range []struct {
		text         string
		pair, labels bool
	}{
		{"a.192-0-2-9.test#@", true, true},
		{"192.0.2.9.test#x@", false, true},
		{"192.256.2.9.test#", false, false},
		{"192.0.2.test", false, false},
		{"192.0.2.9.invalid#@", true, false},
	} {
		q := spanValues{state: spanNumber{form: 1}}
		v := SpanValue{Count: 1}
		for i := range tc.text {
			q.put(&p, &v, tc.text[i])
		}
		q.finish(&v, len(tc.text))
		a := v.Parts[0].Address
		if v.FollowedBySplit != tc.pair || a.HasLabels != tc.labels || a.HasLabels && a.LabelValue != 0xc0000209 {
			t.Errorf("%q: %#v", tc.text, a)
		}
	}
}
