package ragel

import (
	"strings"
	"testing"
)

func TestFormValueSubscription(t *testing.T) {
	_, prog, opts, green := newActionProbe(t, 256)
	a, err := CompileFlowActions(prog, FlowActionSpec{MaxBytes: 256, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	sub := map[byte]byte{'+': ' '}
	plan, err := CompileFormOperand(FormOperandSpec{Actions: a, Part: 3, Role: 8, Kind: 1, Substitutions: sub})
	if err != nil {
		t.Fatal(err)
	}
	sub['+'] = 'x'
	frame, err := CompileFormPlan(FormSpec{})
	if err != nil {
		t.Fatal(err)
	}
	schema, err := CompileSchema(Schema{Surface: &SurfaceSpec{CheckUTF8: true}, Words: []Word{{ID: 1, Text: "green", Match: WordBoundary}}, Grammar: Grammar{Triggers: []Trigger{{InRole(42), ProjectPercent}}}})
	if err != nil {
		t.Fatal(err)
	}
	fields := FormComponents{Plan: schema, Key: 41, Value: 42}
	inputs := []string{"key=green", "key=blue+green", "bare", "key=", "a=one=two++", "a=%2Bplus+end", "a=green%20blue", "a=green", "z=green"}
	value := strings.Join(inputs, "&")
	var r FormReader
	var w FormOperand
	for _, step := range []int{1, 2, 3, 7, len(value)} {
		if err := r.Reset(frame, 12, fields, nil); err != nil {
			t.Fatal(err)
		}
		if r.SubscribeOperand(plan, &w, 0) == nil || r.SubscribeOperand(plan, &w, 8) != nil || r.SubscribeOperand(plan, &w, 8) == nil {
			t.Fatal("invalid lifecycle")
		}
		at, row, n, shared, count, changed := 0, 0, 0, 0, 0, 0
		for at < len(value) {
			chunk := []byte(value[at:min(at+step, len(value))])
			var item FormEvent
			used, ok, e := r.Next(chunk, at+len(chunk) == len(value), &item)
			clear(chunk)
			if e != nil || used == 0 {
				t.Fatal("no progress", used, e)
			}
			at += used
			out, ready := w.Output()
			if !ok {
				if ready {
					t.Fatal("early value")
				}
				continue
			}
			i := row
			row++
			_, raw, present := strings.Cut(inputs[i], "=")
			if ready != (present && i < 8) {
				t.Fatalf("step %d row %d ready %t", step, i, ready)
			}
			if !ready {
				continue
			}
			f := out.Facts()
			a, bound := out.Actions()
			var wantStatus GrammarStatus
			if raw == "" {
				wantStatus = Partial
			}
			if !bound || a.Status() != wantStatus || out.Identity().Ordinal != i || f.RawStart != item.Value.RawStart || f.RawEnd != item.Value.RawEnd || f.Role != 8 || f.Raw.Bytes != len(raw) {
				t.Fatal("operand identity", i, bound, a.Status(), f.RawStart, item.Value.RawStart)
			}
			facts := a.Results()
			st := a.Statistics()
			if st.BytesTotal != len(raw) || st.Spaces != strings.Count(raw, "+") || facts.Flag(TrackRaw, green) != strings.Contains(raw, "green") || f.Raw.ContainsByte('+') || item.Value.Raw.ContainsByte('+') != strings.Contains(raw, "+") {
				t.Fatal("transformed and component spellings crossed", i, st.BytesTotal, st.Spaces)
			}
			if strings.Contains(raw, "%2B") && !item.Value.Derived.ContainsByte('+') {
				t.Fatal("component percent evidence lost")
			}
			if idx := strings.IndexByte(raw, '+'); idx >= 0 {
				shared += idx
			} else {
				shared += len(raw)
			}
			n += len(raw)
			count++
			changed += strings.Count(raw, "+")
		}
		s := w.Stats()
		if row != len(inputs) || s.ActionStarts != count || s.ActionBytes != n || s.Shared != shared || s.Transformed != n-shared || s.Substitutions != changed {
			t.Fatalf("step=%d rows=%d stats=%+v", step, row, s)
		}
	}
}

func TestFormValuePlanErrors(t *testing.T) {
	if _, err := CompileFormOperand(FormOperandSpec{}); err == nil {
		t.Fatal("empty program accepted")
	}
	var cur FormCursor
	if cur.SubscribeOperand(nil, nil, 1) == nil {
		t.Fatal("unopened cursor accepted")
	}
}
