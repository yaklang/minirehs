package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestFieldBindingsIndependentReferences(t *testing.T) {
	r := rand.New(rand.NewSource(27))
	keys := []string{"", "a", "a\x00", "a\x00\x00", "a\x00z", "\x00", "\x80", "\xff", "A", "ab", "abé", "abc", "\x00ab", "界"}
	for i := 0; i < 256; i++ {
		keys = append(keys, strings.Repeat("a", 96)+string(byte(i))+string(byte(i%41)))
	}
	b := StartFieldBindings(0)
	if b.Bind("first", "value") != Overflow {
		t.Fatal("zero budget")
	}
	for round := 0; round < 18; round++ {
		b.Reset(len(keys))
		r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
		values := map[string]string{}
		mixed := map[string]bool{}
		for i := 0; i < len(keys)*3; i++ {
			k, v := keys[i%len(keys)], keys[r.Intn(len(keys))]
			if i%5 == 0 {
				v = ""
			}
			verify := func(name, val string) {
				f, d, s := b.Compare(name, val)
				want, ok := values[name]
				if s != 0 || f != ok || d != (ok && (mixed[name] || want != val)) {
					t.Fatalf("round %d step %d, found=%v different=%v status=%v", round, i, f, d, s)
				}
			}
			verify(k, v)
			if b.Bind(k, v) != 0 {
				t.Fatal("unexpected overflow")
			}
			if prev, ok := values[k]; ok {
				mixed[k] = mixed[k] || prev != v
			} else {
				values[k] = v
			}
			verify(k, v)
			verify(k+"?", v)
			for j := 0; j < 3; j++ {
				key := keys[r.Intn(len(keys))]
				verify(key, values[key])
			}
		}
		if b.Bind("other", "v") != Overflow {
			t.Fatal("budget")
		}
		if f, _, s := b.Compare(keys[0], "v"); !f || s != Overflow {
			t.Fatal("lost committed values")
		}
		if f, _, s := b.Compare("other", "v"); f || s != Overflow {
			t.Fatal("unexpected binding")
		}
		b.Reset(1)
		if f, d, s := b.Compare(keys[0], "v"); f || d || s != 0 {
			t.Fatal("stale")
		}
		for _, e := range b.short {
			if e != (fieldBinding{}) {
				t.Fatal("uncleared inline entry")
			}
		}
		for _, e := range b.extra[:cap(b.extra)] {
			if e != (fieldBinding{}) {
				t.Fatal("uncleared spill entry")
			}
		}
	}
}

func TestInlineFieldBindings(t *testing.T) {
	keys := [...]string{"abc", "a", "root", "α", "A", "name", "abcx", "a\x00"}
	if n := testing.AllocsPerRun(200, func() {
		b := StartFieldBindings(len(keys))
		for _, k := range keys {
			b.Bind(k, "value")
		}
		for _, k := range keys {
			if f, d, s := b.Compare(k, "value"); !f || d || s != 0 {
				t.Fatal("lookup")
			}
		}
		b.Bind("a", "other")
		if _, d, s := b.Compare("a", "value"); !d || s != 0 {
			t.Fatal("different value")
		}
		b.Reset(0)
	}); n != 0 {
		t.Fatal(n)
	}
}

func TestCommittedFieldOrder(t *testing.T) {
	b := StartFieldBindings(1)
	fields := []struct {
		k, v string
		role BindingRole
	}{
		{"a", "first", CompareBinding}, {"a", "x", PublishBinding}, {"b", "x", PublishBinding},
		{"a", "y", SkipBinding}, {"a", "x", CompareBinding}, {"a", "z", CompareBinding}, {"a", "x", CompareBinding},
	}
	read := func(i int) (string, string, BindingRole) { f := fields[i]; return f.k, f.v, f.role }
	if at, s := b.FirstDifference(len(fields), read); at != 5 || s != Overflow {
		t.Fatal(at, s)
	}
	b.Reset(2)
	if at, s := b.FirstDifference(5, read); at != -1 || s != 0 {
		t.Fatal(at, s)
	}
	if at, s := b.FirstDifference(10, nil); at != -1 || s != Invalid {
		t.Fatal(at, s)
	}
}
