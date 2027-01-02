package ragel

import (
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

func referenceAddress(p *HostPlan, data []byte) AddressShape {
	h := p.Inspect(data)
	var facts AddressShape
	if h.Qualified && !h.Rooted && h.Colon < 0 && len(data) >= 3 && len(data) <= 253 {
		facts |= AddressQualified
		for _, b := range data {
			if isAlphaASCII(b) {
				facts |= AddressLetters
				break
			}
		}
		if isAlphaASCII(data[len(data)-1]) {
			facts |= AddressAlphaEnd
		}
	}
	if addr, err := netip.ParseAddr(string(data)); err == nil && addr.Zone() == "" {
		if addr.Is4() {
			facts |= AddressIPv4
		} else {
			facts |= AddressIPv6
		}
		if addr.IsUnspecified() {
			facts |= AddressUnspecified
		}
	}
	return facts
}

func TestAddressTokenCheckpoints(t *testing.T) {
	p, err := CompileHostPlan(HostSpec{})
	if err != nil {
		t.Fatal(err)
	}
	check := func(b []byte) {
		t.Helper()
		want := referenceAddress(p, b)
		got := InspectAddress(b)
		if got != want {
			t.Fatalf("token %q shape %x want %x", b, got, want)
		}
	}
	for _, token := range []string{"", "a", "a.b", "a.0a", "a.b-", ".a.z", "-a.b", "a..b", "a.b.", "a.b:2", "0.0.0.0", "1.2.3.4", "1.002.3.4", "255.255.255.255", "1.2.256.255", "::", ":::", "1::", "::2", "2001:db8::12", "0:0:0:0:0:0:0:0", "1:2:3:4:5:6:7:8", "::ffff:192.0.2.123", "::0.0.0.0", "2001:db8::%lo", "1:2:3:4:5:6:192.0.2.1", "[::1]", "a.\xff", "192.0.2.1:8", strings.Repeat("a", 64) + ".b", strings.Repeat("x.", 126) + "a", strings.Repeat("x.", 127) + "a"} {
		b := []byte(token)
		check(b)
		var r AddressReader
		for i := 0; i <= len(b); i++ {
			if i != 0 {
				r.Feed(b[i-1 : i])
			}
			if r.Facts() != referenceAddress(p, b[:i]) {
				t.Fatal("prefix", i, token)
			}
			copy := r
			copy.Feed(b[i:])
			if copy.Facts() != InspectAddress(b) {
				t.Fatal("suffix", i, token)
			}
		}
	}
	rng := rand.New(rand.NewSource(27))
	for n := 0; n < 6000; n++ {
		var b [16]byte
		rng.Read(b[:])
		for j := 0; j < n%16; j++ {
			b[j] = 0
		}
		for _, s := range []string{netip.AddrFrom16(b).String(), netip.AddrFrom16(b).StringExpanded(), netip.AddrFrom4([4]byte(b[:4])).String()} {
			word := []byte(s)
			check(word)
			chars := "9:.0%zf-A\x00\xce"
			word[rng.Intn(len(word))] = chars[rng.Intn(len(chars))]
			check(word)
		}
	}
	if a := testing.AllocsPerRun(1000, func() {
		if InspectAddress([]byte("2001:db8::2")) != AddressIPv6 {
			panic("address")
		}
	}); a != 0 {
		t.Fatalf("allocs %g", a)
	}
}
