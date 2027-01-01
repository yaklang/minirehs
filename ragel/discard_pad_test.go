package ragel

import (
	"testing"
)

func TestDiscardPadSingleAndChunked(t *testing.T) {
	const (
		roleBody Role  = 1
		roleKey  Role  = 2
		roleVal  Role  = 3
		objScope uint8 = 1
	)
	states := States{
		"start": []Edge{
			On(" ", "", Pad(roleBody)),
			On("{", "maybe-obj", Pad(roleBody)),
			Otherwise("body", Take(roleBody)),
			AtEnd(Flush()),
		},
		"maybe-obj": []Edge{
			On(" ", "", Pad(roleBody)),
			On("\"", "key", DiscardPad(), Enter(objScope, "done", "body")),
			On("}", "done", DiscardPad()),
			Otherwise("body", Take(roleBody)),
			AtEnd(Flush()),
		},
		"body": []Edge{
			Otherwise("", Take(roleBody)),
			AtEnd(Flush()),
		},
		"key": []Edge{
			On("\"", "colon", Emit(roleKey)),
			Otherwise("", Take(roleKey)),
			AtEnd(Report(Partial)),
		},
		"colon": []Edge{
			On(":", "val"),
			Otherwise("body", Take(roleBody)),
		},
		"val": []Edge{
			On("}", "", Emit(roleVal), Leave(objScope, "done")),
			Otherwise("", Take(roleVal)),
			AtEnd(Flush()),
		},
		"done": []Edge{
			On(" ", ""),
			Otherwise("body", Take(roleBody)),
			AtEnd(),
		},
	}
	mp := MustCompileMachine(MachineSpec{
		Start:  "start",
		States: states,
	})
	type gotField struct {
		role Role
		text string
	}
	run := func(raw string, chunk int) ([]gotField, GrammarStatus) {
		var c MachineCursor
		var out []gotField
		if err := c.Reset(mp, 0, func(f MachineField) {
			out = append(out, gotField{role: f.Role, text: raw[f.RawStart:f.RawEnd]})
		}); err != nil {
			t.Fatal(err)
		}
		b := []byte(raw)
		for i := 0; i < len(b); i += chunk {
			end := i + chunk
			if end > len(b) {
				end = len(b)
			}
			if _, err := c.Feed(b[i:end], end == len(b)); err != nil {
				t.Fatal(err)
			}
		}
		if len(b) == 0 {
			if _, err := c.Feed(nil, true); err != nil {
				t.Fatal(err)
			}
		}
		return out, c.Status()
	}

	cases := []struct {
		raw  string
		want []gotField
	}{
		{`{"k":1}`, []gotField{{roleKey, "k"}, {roleVal, "1"}}},
		{`  {  "abc":xyz}`, []gotField{{roleKey, "abc"}, {roleVal, "xyz"}}},
		{`{}`, nil},
		{`{{7*7}}`, []gotField{{roleBody, "{{7*7}}"}}},
		{`  {hello`, []gotField{{roleBody, "  {hello"}}},
		{`plain text`, []gotField{{roleBody, "plain text"}}},
	}
	for _, tc := range cases {
		for _, chunk := range []int{len(tc.raw) + 1, 1, 2} {
			got, st := run(tc.raw, chunk)
			if st != 0 {
				t.Fatalf("raw=%q chunk=%d status=%#x", tc.raw, chunk, st)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("raw=%q chunk=%d got=%v want=%v", tc.raw, chunk, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("raw=%q chunk=%d [%d] got=%v want=%v", tc.raw, chunk, i, got[i], tc.want[i])
				}
			}
		}
	}
}
