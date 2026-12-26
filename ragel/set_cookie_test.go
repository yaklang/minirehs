package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func TestSetCookieStreaming(t *testing.T) {
	p, err := CompileSetCookiePlan(SetCookieSpec{Attributes: []string{"path", "secure", "expires", "httponly"}})
	if err != nil {
		t.Fatal(err)
	}
	read := func(b []byte, split int) []SetCookiePart {
		r := p.Reader()
		var parts []SetCookiePart
		var x SetCookiePart
		for i, w := range [][]byte{b[:split], b[split:]} {
			for {
				n, ok := r.Next(w, i == 1, &x)
				if n < 0 || n > len(w) || (!ok && n != len(w)) {
					t.Fatal("invalid progress", n, len(w))
				}
				w = w[n:]
				if !ok {
					break
				}
				parts = append(parts, x)
				if len(parts) > len(b)+1 {
					t.Fatal("reader did not finish")
				}
			}
		}
		if n, ok := r.Next(nil, true, &x); n != 0 || ok {
			t.Fatal("unexpected extra field")
		}
		return parts
	}
	b := []byte("  path = \"a+b%3B=c\" ; Path=/; EXPIRES=Tue, 02 Mar 2032 12:00:00 GMT; Secure;HttpOnly;path=/a; Extension=quiet")
	parts := read(b, 0)
	if len(parts) != 7 {
		t.Fatal(parts)
	}
	if x := parts[0]; !x.Primary || x.Attribute != 0 || !x.Quoted || !x.Plus || !x.Percent || string(b[x.Start:x.NameEnd]) != "path" || string(b[x.ValueStart:x.End]) != "\"a+b%3B=c\"" {
		t.Fatal(x)
	}
	if x := parts[2]; !x.Comma || string(b[x.ValueStart:x.End]) != "Tue, 02 Mar 2032 12:00:00 GMT" {
		t.Fatal(x)
	}
	for i, mask := range []uint64{0, 1, 4, 2, 8, 1, 0} {
		x := parts[i]
		if x.Attribute != mask || x.Duplicate != (i == 5) || x.BadName || x.Control || x.Unbalanced || (x.Equal < 0) != (i == 3 || i == 4) {
			t.Fatal(i, x)
		}
	}
	for _, raw := range [][]byte{b, nil, []byte("=x; ;"), []byte("bare;path=\\;plain= ;empty=;"), []byte("k=1, y=z; Secure; SECURE;bad name=\"v; path=\x00x; \xff=x; \t"), []byte("a=中; Path= 空 格; path=/;")} {
		want := read(raw, 0)
		for split := 0; split <= len(raw); split++ {
			if got := read(raw, split); !reflect.DeepEqual(got, want) {
				t.Fatalf("split %d %+v != %+v", split, got, want)
			}
		}
		r := p.Reader()
		var got []SetCookiePart
		var part SetCookiePart
		for i := range raw {
			n, ok := r.Next(raw[i:i+1], false, &part)
			if n != 1 {
				t.Fatal(n)
			}
			if ok {
				got = append(got, part)
			}
		}
		if _, ok := r.Next(nil, true, &part); ok {
			got = append(got, part)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatal(got, want)
		}
	}
	malformed := read([]byte(" =x; a b=z;none=\"a; x=\x00;secure;secure;"), 2)
	if !malformed[0].BadName || !malformed[1].BadName || !malformed[2].Unbalanced || !malformed[3].Control || !malformed[5].Duplicate || !malformed[6].BadName {
		t.Fatal(malformed)
	}
	if a := testing.AllocsPerRun(100, func() {
		r := p.Reader()
		var x SetCookiePart
		rest := b
		for {
			n, more := r.Next(rest, true, &x)
			if !more {
				break
			}
			rest = rest[n:]
		}
	}); a != 0 {
		t.Fatal(a)
	}
}

func TestSetCookieDeclarations(t *testing.T) {
	for _, names := range [][]string{{"secure", "Secure"}, {"a b"}, {"é"}, {""}, {strings.Repeat("x", 129)}, make([]string, 65)} {
		if _, err := CompileSetCookiePlan(SetCookieSpec{Attributes: names}); err == nil {
			t.Fatal(names)
		}
	}
	p, err := CompileSetCookiePlan(SetCookieSpec{})
	if err != nil {
		t.Fatal(err)
	}
	r := p.Reader()
	var x SetCookiePart
	if n, ok := r.Next([]byte("a=;"), true, &x); !ok || n != 3 || x.ValueStart != x.End || x.Equal != 1 {
		t.Fatal(x)
	}
	if n, ok := r.Next(nil, true, &x); !ok || n != 0 || x.Start != 3 || x.Primary || !x.BadName {
		t.Fatal(x)
	}
}
