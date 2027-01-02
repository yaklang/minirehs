package morpheme

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
)

func TestDecimalIdentityBySplit(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct{ source, want string }{
		{"0.0", "0"}, {"-0.000e+81", "0"}, {"0e-99", "0"}, {"-0", "0"},
		{"90.000", "90"}, {"-9.00e+01", "-90"}, {"-0.012", "-12e-3"},
		{"0.1000", "1e-1"}, {"10e-2", "1e-1"}, {"1000E-3", "1"},
		{"75.9E+0002", "7590"}, {"1e32", "1e32"}, {"1.00e32", "1e32"},
		{"1e-9999", "1e-9999"}, {"1e9999", "1e9999"},
		{"9007199254740993.0", "9007199254740993"},
		{"9007199254740992.0", "9007199254740992"},
		{"0.000000000001", "1e-12"}, {"0.0000000000001", ""},
		{"18446744073709551616e0", ""}, {"1e10000", ""}, {"3e-", ""},
		{"+90.00", ""}, {"02.00", ""}, {"-00.7e7", ""}, {".1e0", ""},
		{"2.e1", ""}, {"2e", ""}, {"0x10", ""}, {"1.2.3", ""},
	} {
		b := []byte(tc.source)
		for i := 0; i <= len(b); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(b[:i])
			w.FeedChunk(b[i:])
			w.Finish()
			a := w.PrimaryAtoms()
			var got string
			if len(a) == 1 {
				k, n := a[0].DecimalIdentity()
				got = string(k[:n])
			}
			if got != tc.want {
				t.Fatalf("%s split %d got %q want %q", tc.source, i, got, tc.want)
			}
		}
	}
}

func TestDecimalIdentityCanonical(t *testing.T) {
	seen := make(map[string]string)
	for _, c := range []uint64{0, 1, 10, 15, 150, 5030, 9007199254740992, 9007199254740993, ^uint64(0)} {
		for exp := -25; exp <= 35; exp++ {
			for _, sign := range []bool{false, true} {
				src := fmt.Sprintf("%de%d", c, exp)
				if sign {
					src = "-" + src
				}
				want, ok := new(big.Rat).SetString(src)
				key, n := DecimalIdentity(c, int16(exp), sign)
				id := string(key[:n])
				value, valid := new(big.Rat).SetString(id)
				if !ok || !valid || value.Cmp(want) != 0 {
					t.Fatalf("changed %s into %s", src, id)
				}
				r := want.RatString()
				if old, ok := seen[r]; ok && old != id {
					t.Fatalf("two keys for %s: %s and %s", r, id, old)
				}
				seen[r] = id
			}
		}
	}
	if s := seen["1"+strings.Repeat("0", 31)]; len(s) != MaxVerifySpanBytes {
		t.Fatalf("lost inline boundary %q", s)
	}
	if n := testing.AllocsPerRun(1000, func() { _, _ = DecimalIdentity(^uint64(0), -30000, true) }); n != 0 {
		t.Fatalf("allocs per decimal %v", n)
	}
}

func TestExactDecimalRelations(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		src  string
		want EvalTruth
	}{
		{"0.1 + 0.2 = 0.3", TruthConstantTrue},
		{"(0.3 - 0.1) * 10 = 2", TruthConstantTrue},
		{"1.20e1 / 5 = 2.4", TruthConstantTrue},
		{"1.2 / 0.0", TruthInvalid},
		{"0.1e1 = 1", TruthConstantTrue},
		{"9007199254740993 = 9007199254740992.0", TruthConstantFalse},
		{"9007199254740993.0 > 9007199254740992", TruthConstantTrue},
		{"1e-309 < 2e-309", TruthConstantTrue},
		{"-1e-309 > -2e-309", TruthConstantTrue},
		{"0.1 + 0.2 < 0.299", TruthConstantFalse},
		{"1.0 + NULL = 1", TruthNull},
		{"1.0 / 3 = 0.333333333333", TruthOverflow},
		{"1.0000000000001 = 1", TruthOverflow},
		{"1e310 = 10e309", TruthOverflow},
		{"-0.0 = 0e-99", TruthConstantTrue},
	} {
		w.Scan([]byte(tc.src), DefaultConfig())
		c := w.EffectiveComposites()
		if len(c) == 0 {
			t.Errorf("no relation %s", tc.src)
			continue
		}
		if got := c[len(c)-1].Truth; got != tc.want {
			t.Errorf("%s got %v want %v", tc.src, got, tc.want)
		}
	}
}

func TestDecimalArithmeticAgainstRationals(t *testing.T) {
	asRat := func(d decimalValue) *big.Rat {
		s := fmt.Sprintf("%de%d", d.magnitude, d.power)
		if d.negative {
			s = "-" + s
		}
		q, ok := new(big.Rat).SetString(s)
		if !ok {
			t.Fatal(s)
		}
		return q
	}
	var values []decimalValue
	for _, n := range []uint64{0, 1, 3, 4, 5, 11, 16, 25, 256, 9999, 1<<53 + 1, 1 << 63, ^uint64(0)} {
		for _, p := range []int32{-23, -9, -1, 0, 1, 24} {
			for _, neg := range []bool{false, true} {
				values = append(values, decimalValue{n, p, neg}.reduced())
			}
		}
	}
	for i, x := range values {
		l := asRat(x)
		for j := i % 9; j < len(values); j += 9 {
			y := values[j]
			r := asRat(y)
			if cmp := compareDecimal(x, y); cmp != l.Cmp(r) {
				t.Fatalf("%v cmp %v got %v", x, y, cmp)
			}
			for _, op := range []OperatorCode{OpAdd, OpSub, OpMul, OpDiv} {
				d, ok := decimalArithmetic(x, op, y)
				if !ok {
					continue
				}
				var expected big.Rat
				switch op {
				case OpAdd:
					expected.Add(l, r)
				case OpSub:
					expected.Sub(l, r)
				case OpMul:
					expected.Mul(l, r)
				case OpDiv:
					expected.Quo(l, r)
				}
				if asRat(d).Cmp(&expected) != 0 {
					t.Fatalf("%v op=%v %v got %v want %v", x, op, y, d, expected.String())
				}
			}
		}
	}
}
