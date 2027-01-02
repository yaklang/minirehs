package ragel

import (
	"slices"
	"strings"
	"testing"
)

// A literal prefix can be released before a later substitution changes
// the neighbors that the next queue sees. Keep the callbacks, trim state,
// histogram and every source interval identical across the handoff.
func TestStableSpanDecodeResume(t *testing.T) {
	b := NewBuilder()
	calls := b.Slot("calls")
	type event struct {
		track                TrackKind
		start, end, from, to int
	}
	var events []event
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		c.AddSlot(calls, 1)
		events = append(events, event{c.Track(), c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd()})
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q := p.PureGoView()
	got, want := newContentScratch(t, p), newContentScratch(t, q)
	opt := contentOptions()
	for offset := 0; offset < 16; offset++ {
		for _, size := range []int{0, decodeStageBufCap * 2} {
			prefix := "%20" + strings.Repeat("a", size+offset) + "Park  \t!%3Cnote"
			field := []byte(prefix + " continued%3E 雪café! %20 \t" +
				strings.Repeat("Maple%20Lane  ", 99) + "%2521%252521  %20\n")
			for _, limit := range []int{len(prefix), len(prefix) + 15, len(field)} {
				opt.MaxDecodeBytes = limit
				for _, min := range []int{1, 0} {
					opt.ContentMinBytes = min
					events = nil
					ctx, err := p.ScanStream(field, 0, opt, got)
					if err != nil {
						t.Fatal(err)
					}
					native := events
					events = nil
					ref, err := q.ScanStream(field, 0, opt, want)
					if err != nil {
						t.Fatal(err)
					}
					if ctx != ref || !slices.Equal(native, events) {
						t.Fatalf("changed callbacks at offset %d, size %d, limit %d", offset, size, limit)
					}
					checkNativeSpan(t, got, want, calls, len(field), limit)
					checkContent(t, field, got, want, opt)
				}
			}
		}
	}
}
