package ragel

import "testing"

// Key-only spelling shares the token cursor. A delayed colon commits
// the subscribed key without subscribing every string or number.
func TestKeySpellingFollowsCommit(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"(?i:name)", "count", ""}, 64)
	if err != nil {
		t.Fatal(err)
	}
	words, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "n", Match: WordPrefix, FoldASCII: true, Class: 8}}, Forms: forms})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := CompileSpelling("key/", words)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []JSONContainerSpec{{KeySpelling: keys, TokenSpelling: keys}, {KeySpelling: keys, Records: JSONQuotedRecord}} {
		if _, err := CompileJSONContainer(bad); err == nil {
			t.Fatal("ambiguous spelling")
		}
	}
	plan, err := CompileJSONContainer(JSONContainerSpec{KeySpelling: keys, SingleQuotes: true, BareKeys: true, Paths: true, BoundariesOnly: true, MaxKeyBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		doc  string
		keys []string
	}{
		{"{\"Name\"  :[34,\"count\",true,null],\"\":\"name\",\"count\":false}", []string{"Name", "", "count"}},
		{"{bare:\"x\",'count':2,\"a\\u0072t\" : \"x\"}", []string{"bare", "count", "a\\u0072t"}},
		{"{\"n\\\"ame\":\"北\",\"長い名前\":null}", []string{"n\\\"ame", "長い名前"}},
		{"{\"a\":1 \"Name\":\"x\"}", []string{"a", "Name"}},
		{"{\"uncommitted\"", nil},
	} {
		buf := []byte(tc.doc)
		for cut := -1; cut <= len(buf); cut++ {
			n := 0
			var e JSONEvent
			check := func(r *JSONContainerReader) {
				f := r.TokenSpelling()
				if e.Kind != JSONKey {
					if f.Present {
						t.Fatalf("cut %d unexpected spelling for %d", cut, e.Kind)
					}
					if (e.Kind == JSONStringValue || e.Kind == JSONScalarValue) && r.token.plan != nil {
						t.Fatalf("value subscription in key-only plan")
					}
					return
				}
				if n >= len(tc.keys) || f != keys.ReadString(tc.keys[n]) {
					t.Fatalf("cut %d key %d in %q got %+v", cut, n, tc.doc, f)
				}
				n++
			}
			if cut < 0 {
				c := plan.Read(buf, 0)
				for c.Next(&e) {
					check(&c.JSONContainerReader)
				}
			} else {
				var r JSONContainerReader
				if err := r.Reset(plan, 0); err != nil {
					t.Fatal(err)
				}
				for j, piece := range [][]byte{buf[:cut], buf[cut:]} {
					for {
						used, ok, err := r.Next(piece, j == 1, &e)
						if err != nil || used > len(piece) {
							t.Fatal("invalid progress", err)
						}
						piece = piece[used:]
						if !ok {
							if len(piece) > 0 {
								t.Fatal("stall")
							}
							break
						}
						check(&r)
					}
				}
			}
			if n != len(tc.keys) {
				t.Fatalf("cut %d got %d of %d keys", cut, n, len(tc.keys))
			}
		}
	}
}
