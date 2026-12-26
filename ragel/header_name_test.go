package ragel

import (
	"bytes"
	"hash/fnv"
	"math/rand"
	"strings"
	"testing"
)

func TestHeaderNameProjection(t *testing.T) {
	var alphabet [256]byte
	for _, v := range []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789") {
		c := v
		if c >= 'A' && c <= 'Z' {
			c |= 32
		}
		alphabet[v] = c
	}
	plan := CompileFoldedTokenPlan(':', alphabet, "N:")
	check := func(wire []byte, k int) {
		store := make([]byte, k)
		for _, hash := range []bool{false, true} {
			f := plan.Header(wire, store, hash)
			n := bytes.IndexByte(wire, ':')
			if n != f.Delimiter {
				t.Fatalf("delimiter %d got %d", n, f.Delimiter)
			}
			if n <= 0 {
				if f.Raw != nil || f.Valid || f.Lower != nil || f.Hash != 0 {
					t.Fatal("invalid field yielded a name")
				}
				continue
			}
			v := true
			for _, b := range wire[:n] {
				v = v && alphabet[b] != 0
			}
			key := bytes.Trim(wire[:n], " \t\r\n")
			lower := bytes.ToLower(key)
			if len(key) <= k {
				lower = bytes.Clone(key)
				for i, b := range lower {
					if b >= 'A' && b <= 'Z' {
						lower[i] |= 32
					}
				}
			}
			var sum uint64
			if hash {
				h := fnv.New64a()
				h.Write([]byte("N:" + strings.ToLower(string(key))))
				sum = h.Sum64()
			}
			if f.Valid != v || !bytes.Equal(f.Raw, key) || !bytes.Equal(f.Lower, lower) || f.Hash != sum {
				t.Fatalf("size %d wire %q got %+v want %q/%q %v %x", k, wire, f, key, lower, v, sum)
			}
		}
	}
	for _, n := range []int{0, 1, 47, 48, 49, 512} {
		b := strings.Repeat("A", n)
		for i := 0; i < 256; i++ {
			check([]byte(b+string([]byte{byte(i)})+": value"), 48)
		}
		for _, s := range []string{"", ":", " \t:", "Z:\x00", " Äa:", "B \t \t:", "a-b:c:d", "bad SIG: x", "  abc  DEf  : ", "X-Test: A"} {
			check([]byte(s), n)
		}
	}
	r := rand.New(rand.NewSource(62))
	for i := 0; i < 20000; i++ {
		raw := make([]byte, r.Intn(128)+1)
		r.Read(raw)
		raw[r.Intn(len(raw))] = ':'
		check(raw, r.Intn(64))
	}
	var buf [48]byte
	normal := []byte("x-unlisted: normal")
	if a := testing.AllocsPerRun(100, func() { _ = plan.Header(normal, buf[:], true) }); a != 0 {
		t.Fatal(a)
	}
}
