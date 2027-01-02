package ragel

import "testing"

func TestIPv4Numbers(t *testing.T) {
	for _, c := range []struct {
		spelling        string
		packed          uint32
		status          GrammarStatus
		fits, zero, hex bool
	}{
		{"1.2.3.4", 0x01020304, 0, true, false, false},
		{"1.515", 0x01000203, 0, true, false, false},
		{"1.2.0X0304", 0x01020304, 0, true, false, true},
		{"0017.0.1.0", 0x0f000100, 0, true, true, false},
		{"0018", 18, 0, true, true, false},
		{"000000000000020", 16, 0, true, true, false},
		{"042.010.08.00", 0x22080800, 0, true, true, false},
		{"256.1", 1, 0, false, false, false},
		{"4294967295", 0xffffffff, 0, true, false, false},
		{"4294967296", 0xffffffff, Overflow, false, false, false},
		{"0xffffffffffffffffff", 0xffffffff, Overflow, false, false, true},
		{"037777777777", 0xffffffff, 0, true, true, false},
		{"000000000000000000000000009", 9, 0, true, true, false},
	} {
		b := []byte(c.spelling)
		got := ParseIPv4Numbers(b)
		x, ok := got.Packed()
		if x != c.packed || ok != c.fits || got.Status != c.status || got.LeadingZero != c.zero || got.Hex != c.hex {
			t.Fatalf("%s %+v: %x %v", c.spelling, got, x, ok)
		}
		for i := 0; i <= len(b); i++ {
			var r IPv4NumberReader
			r.Feed(b[:i])
			_ = r.Facts()
			r.Feed(b[i:])
			if f := r.Facts(); f != got {
				t.Fatal(c.spelling, i, f)
			}
		}
	}
	for _, s := range []string{"", "2.", "1..2", ".123", "1.2.3.4.5", "0x", "0xg", "1.0X.3", "1.2.3.256x", "-1", "+2", "30:3"} {
		got := ParseIPv4Numbers([]byte(s))
		if _, ok := got.Packed(); ok || got.Status&Invalid == 0 {
			t.Fatal(s, got)
		}
	}
}
