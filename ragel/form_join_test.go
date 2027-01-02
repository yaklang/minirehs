package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func TestJoinedProjection(t *testing.T) {
	_, prog, opts, green := newActionProbe(t, 256)
	x := testFormComponents(t)
	act, err := CompileFlowActions(prog, FlowActionSpec{MaxBytes: 256, Lookahead: 8, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	table := map[byte]byte{'+': ' '}
	spec := FormJoinSpec{Grammar: x.Plan, Actions: act, Role: 31, Part: 3, Kind: 1, OnExact: true, OnContains: true, Substitutions: table}
	p, err := CompileFormJoin(spec)
	if err != nil {
		t.Fatal(err)
	}
	table['+'] = '!'
	// The source declaration is case-sensitive for exact names.
	names, err := CompileNamePlan(NameSpec{Contains: []string{"test"}, Exact: []string{"type"}, Special: " %"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := CompileFormPlan(FormSpec{Names: names})
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{"type=green+book", "Type=blue", "plain=green", "type", "test=", "ab%cd=green%26x=y", "a+b=one+two", "", "test=ok"}
	for _, n := range []int{63, 64, 65, 300} {
		cases = append(cases, strings.Repeat("v", n)+"=green", strings.Repeat("w", n)+"test=blue", "plain=n", "test=green")
	}
	input := strings.Join(cases, "&")
	var w FormJoin
	var r FormReader
	for _, size := range []int{1, 3, 7, 64, 257, len(input)} {
		if err := r.Reset(f, 39, x, nil); err != nil {
			t.Fatal(err)
		}
		if r.Join(p, &w) != nil || r.Join(p, &w) == nil {
			t.Fatal("incorrect subscription lifecycle")
		}
		base, at, n, committed, width := 39, 0, 0, 0, 0
		for at < len(input) {
			chunk := []byte(input[at:min(at+size, len(input))])
			var evt FormEvent
			used, ok, err := r.Next(chunk, at+len(chunk) == len(input), &evt)
			if err != nil || used < 1 || used > len(chunk) {
				t.Fatalf("step %d: consumed %d, err %v", size, used, err)
			}
			clear(chunk)
			at += used
			o, active := w.Output()
			if !ok {
				if active {
					t.Fatal("stale view")
				}
				continue
			}
			target := cases[n]
			key, _, paired := strings.Cut(target, "=")
			selected := paired && (key == "type" || strings.Contains(key, "test") || strings.ContainsAny(key, "%+"))
			if selected != active {
				t.Fatalf("step %d pair %d wanted %t got %t observed %+v target %+v chosen %v started %v", size, n, selected, active, evt.Name, f.names.Inspect([]byte(key)), w.chosen, w.started)
			}
			if active {
				committed++
				width += len(target)
				facts := o.Facts()
				a, yes := o.Actions()
				if !yes || facts.Role != 31 || o.Identity().Ordinal != n || facts.RawStart != base || facts.RawEnd != base+len(target) || evt.Key.RawStart != base || evt.Value.RawStart != base+len(key)+1 {
					t.Fatalf("step %d pair %d wrong identity or span", size, n)
				}
				if len(target) > 256 {
					if a.Status()&Overflow == 0 {
						t.Fatal("lost overflow")
					}
				} else {
					acts := a.Results()
					expect := strings.ReplaceAll(target, "+", " ")
					if a.Status() != 0 || !bytes.Equal(a.state.raw, []byte(expect)) || acts.Flag(TrackRaw, green) != strings.Contains(target, "green") || a.Statistics().BytesTotal != len(target) {
						t.Fatalf("step %d pair %d lost action or view", size, n)
					}
				}
			}
			base += len(target) + 1
			n++
		}
		if stats := w.Stats(); n != len(cases) || stats.Fields != committed || stats.FieldBytes != width || stats.ActionDropped == 0 {
			t.Fatalf("step %d: %d fields, %+v", size, n, stats)
		}
	}
}
