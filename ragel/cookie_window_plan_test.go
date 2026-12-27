package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func TestCookieWindowCuts(t *testing.T) {
	forms, e := CompileASCIIClassifier([]string{"(?i:abc)", "Bee", "[Qq]", "%7[Bb]%22", "%7[Bb]%22na", "[ ]", "b"}, 64)
	if e != nil {
		t.Fatal(e)
	}
	windows, e := CompileFieldWindows(FieldWindow{13, 4, forms, 32}, FieldWindow{0, 8, forms, 20}, FieldWindow{0, 8, forms, 20}, FieldWindow{8, 4, forms, 48})
	if e != nil {
		t.Fatal(e)
	}
	schema := cookieTestSchema(t)
	schema.ExtraForms = nil
	schema.Fields.MaxValueBytes = 80
	schema.Fields.MaxFormBytes = 80
	g, e := CompileCookieSchema(schema)
	if e != nil {
		t.Fatal(e)
	}
	g, e = g.WithValueWindows(windows)
	if e != nil {
		t.Fatal(e)
	}
	g, e = g.WithValueContains(1<<57, "red", "amber")
	if e != nil {
		t.Fatal(e)
	}
	g, e = g.WithObjectForms(forms)
	if e != nil {
		t.Fatal(e)
	}
	oracle := func(s string) uint64 {
		b := []byte(s)
		bits := schema.Fields.Forms.Classify(b)
		if strings.Contains(strings.ToLower(s), "red") || strings.Contains(strings.ToLower(s), "amber") {
			bits |= 1 << 57
		}
		var flags uint64
		for _, j := range windows.jobs {
			if j.Start >= len(b) {
				continue
			}
			x, _ := j.Classifier.PrefixClasses(b[j.Start:min(j.Start+j.Width, len(b))])
			flags |= x << j.Shift
		}
		if flags != windows.Classify(b) {
			t.Fatal("class mismatch")
		}
		pred, mask := g.ProjectSpelling(b)
		if pred != bits|flags || mask != BuildByteSetMask(s) {
			t.Fatal("spelling mismatch", s)
		}
		return bits | flags
	}
	check := func(s string, cuts bool) {
		raw := []byte("k=" + s + "; second=Queen")
		cur := g.Read(raw)
		var got []CookieEvent
		for {
			var event CookieEvent
			if !cur.Next(&event, nil, false) {
				break
			}
			got = append(got, event)
			if event.Value.FormsKnown && event.Value.Forms != oracle(string(raw[event.Equal+1:event.End])) {
				t.Fatalf("form mismatch %q %+v", s, event)
			}
		}
		if !cuts {
			return
		}
		for n := 0; n <= len(raw); n++ {
			r := g.Reader(nil)
			var want []CookieEvent
			for i, part := range [][]byte{raw[:n], raw[n:]} {
				for {
					var event CookieEvent
					read, ok := r.Next(part, i == 1, false, &event)
					part = part[read:]
					if !ok {
						break
					}
					want = append(want, event)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("split %q %d %+v %+v", s, n, got, want)
			}
		}
	}
	for _, s := range []string{"", " ", "ABc", "Bee", "Q", " next", "%7B%22names", "abc........ ", "QABC1234Bee01abC", "K0%0~", "Aé"} {
		check(s, true)
	}
	rng := rand.New(rand.NewSource(91))
	const alphabet = "123456789AbceqBQE \t"
	for i := 0; i < 2000; i++ {
		b := make([]byte, rng.Intn(85))
		for k := range b {
			b[k] = alphabet[rng.Intn(len(alphabet))]
		}
		check(string(b), false)
	}
	if _, e := CompileFieldWindows(FieldWindow{1, 5, forms, 32}, FieldWindow{3, 9, forms, 32}); e == nil {
		t.Fatal("overlap")
	}
	if _, e := CompileFieldWindows(FieldWindow{1, 4, forms, 62}); e == nil {
		t.Fatal("overflow")
	}
}
