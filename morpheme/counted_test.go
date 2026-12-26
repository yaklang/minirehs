package morpheme

import (
	"net/url"
	"strings"
	"testing"
)

func TestCompleteCountedRecord(t *testing.T) {
	const value = `M:2:{v:4:"name";v:3:"red";v:5:"child";T:5:"Shade":1:{v:4:"name";v:4:"blue";}}`
	w := NewWorkspace()
	for _, tt := range []struct {
		mode InputMode
		s    string
	}{
		{ModePayload, value},
		{ModeQuery, url.QueryEscape(value)},
		{ModeForm, url.QueryEscape(value)},
		{ModeJSON, strings.ReplaceAll(value, `"`, `\u0022`)},
	} {
		raw := []byte(tt.s)
		cfg := DefaultConfig()
		cfg.Mode = tt.mode
		cfg.DeclaredOnly = tt.mode != ModePayload
		scan := func() {
			w.Reset(cfg)
			for i := range raw {
				w.FeedChunk(raw[i : i+1])
			}
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			c, ok := w.CompleteCountedRecord()
			pairs := c.Pairs()
			if !ok || c.Root.Tag != 'M' || len(pairs) != 3 || !pairs[0].Key.Text.Is("name") || !pairs[0].Value.Text.Is("red") ||
				pairs[1].Value.Tag != 'T' || !pairs[1].Value.TypeName.Is("Shade") || pairs[2].Owner == pairs[0].Owner ||
				!pairs[2].Key.Text.Is("name") || !pairs[2].Value.Text.Is("blue") {
				t.Fatalf("mode %v status %v count %d", tt.mode, w.Status, len(pairs))
			}
			q := pairs[2].Value.Text
			if strings.Count(tt.s[q.RawStart:q.RawEnd], "blue") != 1 {
				t.Fatal("lost raw coordinates")
			}
		}
		scan()
		if n := testing.AllocsPerRun(32, scan); n != 0 {
			t.Fatalf("allocations %g", n)
		}
	}
	for _, s := range []string{
		strings.Replace(value, "M:2", "M:02", 1), strings.Replace(value, "M:2", "M:1", 1),
		strings.Replace(value, "M:2", "M:+2", 1), strings.Replace(value, "M:2", "M:0x2", 1),
		strings.Replace(value, "5:", "6:", 1), strings.Replace(value, "blue", "green", 1), strings.Replace(value, "blue", "bl\u200bue", 1),
		strings.Replace(value, `"red"`, `'red'`, 1), strings.Replace(value, "child", "other name", 1),
		strings.Replace(value, "T:5", "T: 5", 1), strings.Replace(value, "child", "ｃhild", 1),
		value + " ", value[1:], value[:len(value)-1], value + value,
		`M:2:{v:1:"a";v:1:"b";v:1:"a";v:1:"c";}`, `M:1:{v:1:"k";M:2:{}}`,
	} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.CompleteCountedRecord(); ok {
			t.Errorf("accepted %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte(value[:21]))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(value[21:]))
	w.Finish()
	if _, ok := w.CompleteCountedRecord(); ok {
		t.Fatal("joined separate fields")
	}
}
