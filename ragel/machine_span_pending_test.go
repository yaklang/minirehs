package ragel

import (
	"bytes"
	"slices"
	"testing"
)

// A short run beyond keep freezes the sampler. A subsequent long span can
// reach EOF, hit the pending limit, encounter a row change or force a
// reduction. Compare against individual commits at each such boundary.
func TestOpenTrackPendingSurface(t *testing.T) {
	for _, syntax := range []bool{true, false} {
		g, a := surfaceFixture(t, syntax, 24, 9, 64)
		got, ref := new(surfaceHarness), new(surfaceHarness)
		prefix := []byte("ZZZZZZZZZZ0")
		mid := bytes.Repeat([]byte("AB3\nπ[];\x60\x60\x60+/*'*/\x80"), 15)
		// An excluded long run can cross a chunk boundary without adding a gap.
		mid = append(mid, bytes.Repeat([]byte{'\n'}, 35)...)
		mid = append(mid, []byte("['z']\xe2")...)
		for _, tc := range []struct {
			name    string
			limit   int
			tail    string
			barrier int
		}{
			{"unreduced", 4096, "\x82\xac", -1},
			{"reduced", 4096, "\x82\xacqqqqqqqqqqqqqqqqqqq:", -1},
			{"barrier", 4096, "\x82\xac", 53},
			{"limit", 74, "end", -1},
			{"budget-edge", 26, "end", -1},
			{"short", 25, "end", -1},
		} {
			a.selection.MaxPending = tc.limit
			got.reset(t, g, a)
			ref.reset(t, g, a)
			got.row.universal = true
			got.row.table['!'] = 0
			ref.field.activateSelection()
			refChunk := func(chunk []byte) {
				for _, b := range chunk {
					ref.stream.acceptByte(b)
					ref.stream.stats.RawBytes++
				}
			}
			check := func() {
				t.Helper()
				x, y := got.field.selection, ref.field.selection
				if !got.field.selActive || got.stream.field.FieldFacts != ref.stream.field.FieldFacts || got.stream.raw.surfaceCursor != ref.stream.raw.surfaceCursor || got.stream.stats != ref.stream.stats || got.col.nextPhysical != ref.col.nextPhysical ||
					x.runs.at != y.runs.at || x.runs.start != y.runs.start || x.runs.last != y.runs.last || x.runs.counts != y.runs.counts || x.runs.deleted != y.runs.deleted || !slices.Equal(x.runs.gaps, y.runs.gaps) ||
					x.holding != y.holding || x.reduced != y.reduced || !bytes.Equal(x.pending, y.pending) || got.field.actions.status != ref.field.actions.status || got.field.actions.dropped != ref.field.actions.dropped || !bytes.Equal(got.field.actions.raw, ref.field.actions.raw) {
					t.Fatalf("%s syntax=%v frontier at %d", tc.name, syntax, ref.stream.stats.RawBytes)
				}
			}
			got.feed(prefix)
			refChunk(prefix)
			check()
			if !got.field.selection.holding || len(got.field.selection.pending) != 2 {
				t.Fatal("fixture did not enter deferred selection")
			}
			part := bytes.Clone(mid)
			if tc.barrier >= 0 {
				got.row.universal = false
				got.row.table['!'] = 1
				part[tc.barrier] = '!'
			}
			// First compare every cursor at the exact overflow edge.
			// After overflow only the source width and drop counter are live.
			tail := []byte(tc.tail)
			if tc.limit-2 < len(part) {
				stop := tc.limit - 2 + 1
				tail = append(part[stop:], tail...)
				part = part[:stop]
			}
			want := min(len(part), tc.limit-2)
			if tc.barrier >= 0 {
				want = tc.barrier
			}
			if g.surfaceNative != nil && want >= 24 {
				s := &got.stream
				n, _ := s.surfaceOnlySpan(&got.row, 0, part, part[0], s.field.RawEnd)
				if n != want {
					t.Fatalf("%s syntax=%v native commit=%d want=%d", tc.name, syntax, n, want)
				}
				refChunk(part[:n])
				check()
				part = part[n:]
			}
			got.feed(part)
			refChunk(part)
			check()
			got.feed(tail)
			refChunk(tail)
			if tc.limit < len(mid) {
				if got.field.actions.status != Overflow || got.field.actions.dropped != len(mid)+2+len(tc.tail) ||
					got.field.selection.runs.at != ref.field.selection.runs.at || got.stream.field.FieldFacts != ref.stream.field.FieldFacts ||
					got.stream.raw.surfaceCursor != ref.stream.raw.surfaceCursor || got.stream.stats != ref.stream.stats || got.col.nextPhysical != ref.col.nextPhysical {
					t.Fatalf("%s syntax=%v overflow continuation", tc.name, syntax)
				}
			} else {
				check()
			}
			got.stream.commitView()
			ref.stream.commitView()
			if got.finish() != ref.finish() || !bytes.Equal(got.field.actions.raw, ref.field.actions.raw) || got.field.actions.status != ref.field.actions.status || got.field.actions.dropped != ref.field.actions.dropped {
				t.Fatalf("%s syntax=%v action commit", tc.name, syntax)
			}
		}
	}
}

func TestOpenTrackPendingReuse(t *testing.T) {
	g, a := surfaceFixture(t, true, 48, 9, 64)
	h := new(surfaceHarness)
	input := append([]byte("ZZZZZZZZZZ0"), bytes.Repeat([]byte("ab;1[]\x60\x60\x60/;\n"), 180)...)
	n := testing.AllocsPerRun(20, func() {
		h.reset(t, g, a)
		h.feed(input)
		if !h.field.selection.holding || h.stream.field.Raw.Bytes != len(input) {
			t.Fatal("pending selection")
		}
		h.stream.commitView()
		if h.finish().SourceWidth != len(input) || h.field.actions.status != 0 {
			t.Fatal("sampled commit")
		}
	})
	if n != 0 {
		t.Fatalf("pending allocations %v", n)
	}
}
