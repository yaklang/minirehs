package morpheme

import "testing"

func TestCoreVectorParity(t *testing.T) {
	w := NewWorkspace()
	var zero [24]float32
	for _, tc := range []struct {
		mode  InputMode
		value string
	}{
		{ModePayload, ""},
		{ModePayload, "notes (unit + amount) / 2"},
		{ModeQuery, "unit%20%2B%20amount+%3D+total"},
		{ModeForm, "field%5Bcost%5D=24&item=123"},
		{ModeJSON, "{\"字段\":\"\\u0061 + b\", \"n\":0.45}"},
	} {
		cfg := DefaultConfig()
		cfg.Mode = tc.mode
		raw := []byte(tc.value)
		for _, content := range []bool{false, true} {
			w.Reset(cfg)
			mid := len(raw) / 2
			w.FeedChunk(raw[:mid])
			w.FeedChunk(raw[mid:])
			full, core := w.ProjectVector, w.ProjectCoreVector
			if content {
				full, core = w.ProjectContentVector, w.ProjectContentCoreVector
			}
			got := core() // finish the stream implicitly, as in the full API
			want := full()
			if [104]float32(got[:104]) != [104]float32(want[:104]) || [24]float32(got[104:]) != zero {
				t.Fatalf("mode %v content=%t: core projection differs", tc.mode, content)
			}
			if core() != got || full() != want {
				t.Fatalf("mode %v content=%t: changed by repeated projection", tc.mode, content)
			}
		}
	}
}

func BenchmarkCoreVector(b *testing.B) {
	w := NewWorkspace()
	w.Scan([]byte("annual_report(item.price * units, adjustment / 2)"), DefaultConfig())
	for _, tc := range []struct {
		name    string
		project func() Semantic128
	}{{"Full", w.ProjectVector}, {"Core", w.ProjectCoreVector}, {"FullContent", w.ProjectContentVector}, {"CoreContent", w.ProjectContentCoreVector}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = tc.project()
			}
		})
	}
}
