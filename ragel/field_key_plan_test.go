package ragel

import (
	"bytes"
	"hash/fnv"
	"math/rand"
	"strings"
	"testing"
)

func TestFieldKeyPlan(t *testing.T) {
	names := []string{"a", "A+", "b-test", "b-test-2", "B-TEST-20", "b-Test!", "b-test-Z", "c_def", "#", "@", "`", "[", "{"}
	for _, n := range []int{7, 8, 15, 16, 23, 24, 30, 31} {
		names = append(names, strings.Repeat("V", n))
	}
	p, err := CompileFieldKeyPlan(':', names)
	if err != nil {
		t.Fatal(err)
	}
	check := func(data []byte) {
		var id uint16
		var n int
		if i := bytes.IndexByte(data, ':'); i > 0 {
			for j, name := range names {
				if len(name) != i {
					continue
				}
				ok := true
				for k, c := range data[:i] {
					if c != name[k] && !(c|32 >= 'a' && c|32 <= 'z' && c|32 == name[k]|32) {
						ok = false
						break
					}
				}
				if ok {
					id = uint16(j + 1)
					n = i + 1
					break
				}
			}
		}
		if got, end := p.Prefix(data); got != id || end != n {
			t.Fatalf("field len=%d got %d/%d, want %d/%d", len(data), got, end, id, n)
		}
	}
	for _, name := range names {
		buf := []byte(strings.ToUpper(name) + ": rest\r\n" + strings.Repeat("b", 34))
		for i := 0; i <= len(buf); i++ {
			check(buf[:i])
		}
		for i := 0; i <= len(name); i++ {
			orig := buf[i]
			for c := 0; c <= 255; c++ {
				buf[i] = byte(c)
				check(buf)
				check(buf[:len(name)+1])
			}
			buf[i] = orig
		}
	}
	r := rand.New(rand.NewSource(43))
	buf := make([]byte, 100)
	for i := 0; i < 2000; i++ {
		r.Read(buf)
		check(buf[r.Intn(8) : 8+r.Intn(90)])
	}
	if n := testing.AllocsPerRun(500, func() { p.Prefix(buf) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func TestFieldKeyPlanConfiguration(t *testing.T) {
	for _, keys := range [][]string{nil, {""}, {"a:A"}, {"b", "B"}, {"ü"}, {strings.Repeat("a", 32)}, make([]string, 257)} {
		if _, err := CompileFieldKeyPlan(':', keys); err == nil {
			t.Fatal("accepted invalid key set")
		}
	}
}

func TestFoldedTokenPlan(t *testing.T) {
	var alphabet [256]byte
	for i := byte('a'); i <= 'z'; i++ {
		alphabet[i] = i
		alphabet[i-32] = i
	}
	alphabet[':'] = 'x'
	alphabet['-'] = '-'
	alphabet[0xff] = 'a'
	p := CompileFoldedTokenPlan(':', alphabet, "prefix:")
	for _, n := range []int{0, 1, 2, 3, 7, 15, 16, 24, 31, 32, 47, 48, 49, 100} {
		for _, raw := range []string{"", ":", "Z", "Z:", "Blue-Gray: x", "other-Value: text", "a B:", "a\x00b:", "A\xffb:", strings.Repeat("A", n) + ":", strings.Repeat("a", n+1) + ":", strings.Repeat("A", max(0, n-1)) + ":"} {
			buf := []byte(raw)
			key, _, ok := bytes.Cut(buf, []byte(":"))
			expect := make([]byte, len(key))
			ok = ok && len(key) > 0 && len(key) <= n
			for j, c := range key {
				expect[j] = alphabet[c]
				ok = ok && expect[j] != 0
			}
			dst := make([]byte, n)
			size, hash := p.Prefix(buf, dst)
			if !ok {
				if size != 0 || hash != 0 {
					t.Errorf("unexpected token for len %d, buffer %d", len(buf), n)
				}
				continue
			}
			h := fnv.New64a()
			h.Write([]byte("prefix:"))
			h.Write(expect)
			if size != len(key)+1 || hash != h.Sum64() || !bytes.Equal(dst[:size-1], expect) {
				t.Fatalf("incorrect projection for len %d, buffer %d", len(buf), n)
			}
		}
	}
}
