package morpheme

import (
	"net/url"
	"strings"
	"testing"
)

func exactPath(p MemberPath) bool {
	return p.Len() == 3 && p.Is(0, "view") && p.Is(1, "title") && p.Is(2, "label") && !p.Is(-1, "label") && !p.Is(3, "label")
}
func TestMemberWriteEquivalence(t *testing.T) {
	w := NewWorkspace()
	for _, x := range []struct {
		s              string
		mode           InputMode
		prefix, suffix string
		compat         bool
	}{
		{"view.title.label=1", ModePayload, "", "", false},
		{"view[title][label]=yes", ModePayload, "a=2&", "&b=3", false},
		{"view['title'].label=yes", ModePayload, "", "", false},
		{"view[\"title\"][label]=enabled", ModePayload, "", "", false},
		{"ｖｉｅｗ．ｔｉｔｌｅ．ｌａｂｅｌ＝４", ModePayload, "", "", true},
		{"view.𝐭𝐢𝐭𝐥𝐞.label=one", ModePayload, "", "", true},
		{"view[tiｔle].label=3", ModeJSON, "", "", true},
		{"view\\u005btitle\\u005d.label=2", ModeJSON, "", "", false},
		{url.QueryEscape("view[title][label]=1"), ModeForm, "a%3D2%26", "%26b%3D3", false},
		{url.QueryEscape("view［title］.label=one"), ModeQuery, "", "", true},
		{"view[title][label]=1", ModePayload, "?", "", false},
		{"view[title][label]=1", ModePayload, "#", "", false},
		{"view[title][label]=1", ModePayload, "?a=2#", "", false},
		{"view[title][label]=1", ModePayload, "?", "#x.y=2", false},
		{`{"view":{"title":{"label":true}}}`, ModePayload, "", "", false},
		{`{"view": {"title": {"label":"ready"}}}`, ModePayload, "", "", false},
		{"｛＂ｖｉｅｗ＂：｛＂ｔｉｔｌｅ＂：｛＂ｌａｂｅｌ＂：ｔｒｕｅ｝｝｝", ModePayload, "", "", true},
	} {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = x.mode, x.mode != ModePayload
		data := []byte(x.prefix + x.s + x.suffix)
		var result MemberWrite
		var ok bool
		feed := func() {
			w.Reset(cfg)
			for j := range data {
				w.FeedChunk(data[j : j+1])
			}
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			result, ok = w.MatchMemberWrite(exactPath)
		}
		feed()
		if !ok || int(result.RawStart) != len(x.prefix) || int(result.RawEnd) != len(data)-len(x.suffix) || (result.Transform&TransformUnicodeCompat != 0) != x.compat {
			t.Errorf("mode %v %q produced %+v status %v", x.mode, x.s, result, w.Status)
			continue
		}
		if a := testing.AllocsPerRun(10, feed); a != 0 {
			t.Fatalf("allocations %v", a)
		}
	}
}
func TestMemberWriteCompleteness(t *testing.T) {
	w := NewWorkspace()
	const yes = "view.title.label=1"
	for _, s := range []string{
		"view.title.label", "view.title.label==1", "view.title.label=1+1", "view.title.label=1&", "a=1&&" + yes, yes + "&bad[", yes + "&x=y tail",
		"view .title.label=2", "view..title.label=2", "view[title).label=2", "view['title].label=2", "view[title,label]=2",
		"view[title][label]=y # note", "view[title][label]=y#note", "?view.title.label=1#a.b=2#c.d=3",
		"view.ti\u200btle.label=yes", "view%2Etitle.label=1", "view.title.label=01", "view(title).label=1",
		"view/* */.title.label=1", "view.title[other]=x", "view.title.label[]=4", "view.title.label=bad\x00", yes + "\n",
		"view.title.label=1&x=" + strings.Repeat("a", MaxVerifySpanBytes+1),
		`{"view":{"title":{"label":1},"z":2}}`, `{"view":{"title":{"label":false}}`, `{"view":{"title":{"label":true}}}tail`,
		`{"view":{"title":{"label":0}},"other":""}`, `{"view":{"title":{"label":3,}}}`,
	} {
		w.Scan([]byte(s), DefaultConfig())
		if _, found := w.MatchMemberWrite(exactPath); found {
			t.Errorf("accepted %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("view.title"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(".label=1"))
	w.Finish()
	if _, found := w.MatchMemberWrite(exactPath); found {
		t.Error("crossed transport boundary")
	}
	c := DefaultConfig()
	c.Budget.MaxInputBytes = uint32(len(yes))
	w.Scan([]byte(yes+"&b=1"), c)
	if _, found := w.MatchMemberWrite(exactPath); found || !w.Status.HasOverflow() {
		t.Error("published partial write")
	}
}

// Decoding elsewhere in the field must not change the selected evidence.
func TestMemberWriteProvenance(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		field, span string
		want        TransformMask
	}{
		{"view[title].label%3D1", "view[title].label%3D1", TransformURLPercent},
		{"view.tiｔle.label=1", "view.tiｔle.label=1", TransformUnicodeCompat},
		{"a%3D2%26view.title.label=1", "view.title.label=1", 0},
		{"view.title.label=1%26x%3D2", "view.title.label=1", 0},
		{"a=2%26view%5Btitle%5D.label=1&b=3", "view%5Btitle%5D.label=1", TransformURLPercent},
	} {
		cfg := DefaultConfig()
		cfg.Mode = ModeQuery
		cfg.DeclaredOnly = true
		w.Reset(cfg)
		w.FeedChunk([]byte(tc.field))
		w.InsertTransportBoundary()
		w.Finish()
		result, ok := w.MatchMemberWrite(exactPath)
		if !ok || tc.field[result.RawStart:result.RawEnd] != tc.span || result.Transform != tc.want {
			t.Errorf("%q produced %+v", tc.field, result)
		}
	}
}
