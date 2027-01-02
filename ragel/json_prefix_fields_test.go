package ragel

import "testing"

func TestJSONPrefixFields(t *testing.T) {
	keys, err := CompileASCIIClassifier([]string{"city", "name", "code", "name|alias"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		text, city, name string
		typed, failed    bool
	}{
		{`{"city":"Town","name":"X","code":2}`, "Town", "X", true, false},
		{`{"city":"X","city":"Y","extra":{"name":"other"},"alias":"A"}`, "X", "", false, false},
		{`{"detail":[{"city":"Old"},"foo\"bar"],"city":"New","code":[1,2]}`, "New", "", true, false},
		{`{"city":"a\"b", "name":"B"}`, `a\"b`, "B", false, false},
		{`{"city":"C", "name":"incomplete`, "C", "", false, true},
		{`{"city":"C", bad}`, "C", "", false, true},
		{`{"code":null, "code":"z", "city":false}`, "", "", true, false},
		{`{"City":"Z","na\u006de":"str"}`, "", "", false, false},
		{"{\x00,\"city\" : \"UT\",, \"name\":\"Blue\"}", "UT", "Blue", false, false},
	} {
		b := []byte(c.text)
		var ref [4]JSONSelectedField
		for i := -1; i <= len(b); i++ {
			r := keys.SelectJSONPrefix()
			var fields [4]JSONSelectedField
			var st GrammarStatus
			if i < 0 {
				st = r.Feed(b, true, fields[:])
				ref = fields
			} else {
				if m := r.Feed(b[:i], false, fields[:]); m&(Pending|Partial) != Pending|Partial {
					t.Fatal(m)
				}
				st = r.Feed(b[i:], true, fields[:])
			}
			if st&Invalid != 0 != c.failed || fields != ref {
				t.Fatalf("cut %d status=%v fields=%v for %s", i, st, fields, b)
			}
			for k, want := range []string{c.city, c.name} {
				f := fields[k]
				if f.String && string(b[f.Start:f.End]) != want || !f.String && want != "" {
					t.Errorf("%s field %d %v", b, k, f)
				}
			}
			if f := fields[2]; f.Present != c.typed || f.String {
				t.Fatal(f)
			}
			if r.Feed(nil, true, fields[:]) != Invalid {
				t.Fatal("double final")
			}
		}
	}
	r := keys.SelectJSONPrefix()
	if s := r.Feed([]byte(`{"name":"x"}`), true, nil); s&Overflow == 0 {
		t.Fatal("short sink")
	}
}
