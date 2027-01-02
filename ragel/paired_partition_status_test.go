package ragel

import "testing"

type pairedStatusSink struct {
	count             int
	status, transform GrammarStatus
	raw, derived      int
}

func (z *pairedStatusSink) CommitField(o FlowOutput) {
	a, ok := o.Actions()
	if !ok {
		return
	}
	f := o.Facts()
	z.count++
	z.status, z.transform = a.Status(), f.Derived.Transform
	z.raw, z.derived = f.Raw.Bytes, f.Derived.Bytes
}

// A deferred action reader can finish its first field without ever
// opening a partition cursor. An invalid transform must be delivered,
// then a new field on the same workspace must not inherit that status.
func TestPairedFirstActionFailure(t *testing.T) {
	for _, tc := range []struct {
		budget  int
		field   string
		derived int
		failure GrammarStatus
	}{
		{4096, "a%4", 3, Invalid | Recovered},
		{4096, "a%", 2, Invalid | Recovered},
		{4096, "a%Q1", 4, Invalid | Recovered},
		{1, "%41bc", 1, Overflow | Truncated},
	} {
		p := pairedTestPlan(t, ProjectForm, tc.budget, 12, 73)
		for _, single := range []bool{false, true} {
			var c FlowCursor
			for _, clean := range []bool{false, true, false} {
				text, want, derived := tc.field, tc.failure, tc.derived
				if clean {
					text, want, derived = "%41", 0, 1
				}
				var sink pairedStatusSink
				if err := c.Reset(p, 1, 0, &sink); err != nil {
					t.Fatal(err)
				}
				src := []byte("k@" + text)
				for n := 0; n < len(src); {
					end := len(src)
					if single {
						end = n + 1
					}
					if used, err := c.Feed(src[n:end], end == len(src)); err != nil || used != end-n {
						t.Fatal(n, err)
					}
					n = end
				}
				if sink.count != 1 || sink.status != want || sink.transform != want || sink.raw != len(text) || sink.derived != derived {
					t.Fatalf("budget=%d bytewise=%v want=%d got=%+v", tc.budget, single, want, sink)
				}
			}
		}
	}
}
