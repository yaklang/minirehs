package ragel

import (
	"strings"
	"testing"
)

// Compare the complete ordered event stream, not just retained examples.
// Every split includes unfinished strings and possible child boundaries.
func checkSyntaxChunks(t *testing.T, cfg SyntaxOptions, input string) SyntaxSummary {
	t.Helper()
	raw := []byte(input)
	var want SyntaxSummary
	var wantEvents, events []SyntaxEvent
	s, err := NewSyntaxState(cfg, func(e SyntaxEvent) {
		if e.From >= e.To || int(e.To) > len(raw) || e.Language&cfg.Languages == 0 {
			t.Fatalf("bad event %+v for %d bytes", e, len(raw))
		}
		events = append(events, e)
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= len(raw); i++ {
		events = events[:0]
		s.Reset()
		s.Push(raw[:i])
		s.Push(raw[i:])
		got := s.Finish()
		if i == 0 {
			want = *got
			wantEvents = append(wantEvents, events...)
		}
		if want != *got || len(events) != len(wantEvents) || got.Events != uint32(len(events)) {
			t.Fatalf("split %d changed summary", i)
		}
		for j, e := range events {
			if e != wantEvents[j] || e.To > got.Processed {
				t.Fatalf("split %d event %d %+v", i, j, e)
			}
		}
	}
	return want
}

func TestSyntaxNestedRelations(t *testing.T) {
	cfg := SyntaxOptions{Languages: SyntaxSQL}
	v := checkSyntaxChunks(t, cfg, "SELECT max(a.price) FROM items WHERE id=(round(1)) AND account=choose(1,2)")
	if v.SQL.Comparisons != 2 || v.SQL.BooleanLinks != 1 || v.SQL.Calls != 3 || v.SQL.Arguments != 4 || v.SQL.Groups != 4 || v.SQL.Statements != 1 {
		t.Fatalf("%+v", v.SQL)
	}
	v = checkSyntaxChunks(t, cfg, "x > 0; name AND other")
	if v.SQL.BooleanLinks != 0 || v.Languages != 0 {
		t.Fatalf("joined across statements: %+v", v.SQL)
	}
	v = checkSyntaxChunks(t, cfg, "SELEct 'report''s title'")
	if v.Languages != SyntaxSQL || v.SQL.Literals != 1 || v.SQL.Status&SyntaxAmbiguous == 0 {
		t.Fatal(v.SQL)
	}
	v = checkSyntaxChunks(t, cfg, "title contains a longer_identifier")
	if v.Languages != 0 || v.SQL.Keywords != 0 {
		t.Fatal(v.SQL)
	}
}

func TestSyntaxMarkupEmbedded(t *testing.T) {
	input := "<!-- heading --><DIV class='row' style=\"color: navy\" onclick='view.open(3)'>Tea &amp; Milk<br>" +
		"<script>if (a < b) panel.render(\"label\");</ScRiPt><style>.pane { border: 1px; opacity: calc(3/4) }</style></div>"
	cfg := SyntaxOptions{Languages: SyntaxHTML | SyntaxJavaScript | SyntaxCSS}
	v := checkSyntaxChunks(t, cfg, input)
	m, j, c := v.Markup, v.JavaScript, v.CSS
	if m.Status != SyntaxComplete || m.Opened != 3 || m.Closed != 3 || m.Empty != 1 || m.Attributes != 3 || m.Quoted != 3 || m.Entities != 1 || m.Comments != 1 || m.Scripts != 1 || m.Styles != 1 || m.ScriptAttrs != 1 || m.StyleAttrs != 1 || m.Depth != 2 || m.Elements != 4 {
		t.Fatalf("%+v", m)
	}
	if v.Languages != cfg.Languages || j.Embedded != 2 || j.EmbeddedRelations != 2 || j.Calls != 2 || j.Members != 2 || j.Arguments != 2 || j.Groups != 1 {
		t.Fatalf("%v %+v", v.Languages, j)
	}
	if c.Embedded != 2 || c.Attributes != 1 || c.Rules != 1 || c.Declarations != 3 || c.Functions != 1 || c.Recoveries != 0 {
		t.Fatalf("%+v", c)
	}
	v = checkSyntaxChunks(t, cfg, `<script type="application/json">{"description":"echo.format()"}</script><div title="view.open(3)">x</div>`)
	if v.Languages != SyntaxHTML || v.Markup.DataScripts != 1 || v.JavaScript.Calls != 0 {
		t.Fatalf("data or text promoted to script: %+v", v.JavaScript)
	}
	v = checkSyntaxChunks(t, cfg, `<script>label = "</section>"; panel.open();</script>`)
	if v.JavaScript.Calls != 1 || v.Markup.Recoveries != 0 || v.Markup.Elements != 1 {
		t.Fatal(v.Markup, v.JavaScript)
	}
}

func TestSyntaxScriptStrings(t *testing.T) {
	cfg := SyntaxOptions{Languages: SyntaxJavaScript}
	v := checkSyntaxChunks(t, cfg, "const note = `hi ${user.format(1, 'x')}!`; /* final */")
	j := v.JavaScript
	if j.Status != SyntaxComplete || j.Templates != 1 || j.Substitutions != 1 || j.Calls != 1 || j.Members != 1 || j.Arguments != 2 || j.Comments != 1 || j.Statements != 1 {
		t.Fatalf("%+v", j)
	}
	for _, input := range []string{`app.render('open`, "`unfinished ${item.title", "app.open([1, 2", "obj."} {
		if q := checkSyntaxChunks(t, cfg, input); q.JavaScript.Status&SyntaxPartial == 0 {
			t.Fatalf("missing partial state %q %+v", input, q.JavaScript)
		}
	}
	v = checkSyntaxChunks(t, cfg, "release 1.2.3")
	if v.JavaScript.Members != 0 || v.Languages != 0 {
		t.Fatal(v.JavaScript)
	}
}

func TestSyntaxXMLLocalOnly(t *testing.T) {
	cfg := SyntaxOptions{Languages: SyntaxXML}
	v := checkSyntaxChunks(t, cfg, `<?xml version="1.0"?><!DOCTYPE text [<!ENTITY k "literal">]><text lang="en"><item>A &k; B</item><br/></text>`)
	m := v.Markup
	if m.Elements != 3 || m.Entities != 1 || m.Declarations != 2 || m.Recoveries != 0 || m.TextBytes != 2 || m.Status != SyntaxComplete {
		t.Fatalf("%+v", m)
	}
	v = checkSyntaxChunks(t, cfg, "<Item><part></Item>")
	if v.Markup.Recoveries != 1 || v.Markup.Status&(SyntaxError|SyntaxPartial) != SyntaxError|SyntaxPartial {
		t.Fatal(v.Markup)
	}
	v = checkSyntaxChunks(t, cfg, "<Item></item>")
	if v.Markup.Elements != 0 || v.Markup.Recoveries == 0 {
		t.Fatal("case folding changed XML matching", v.Markup)
	}
}

func TestSyntaxIndependentLimits(t *testing.T) {
	cfg := SyntaxOptions{MaxDepth: 2, Languages: SyntaxAll}
	v := checkSyntaxChunks(t, cfg, strings.Repeat("(", 5)+" <style>div { color: blue }</style> ending")
	if v.Status&SyntaxDepthLimit == 0 || v.JavaScript.Status&SyntaxDepthLimit == 0 || v.SQL.Status&SyntaxDepthLimit == 0 || v.CSS.Declarations != 1 || v.Positions.Last != v.Processed {
		t.Fatalf("leaked budget: %+v", v)
	}
	v = checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxHTML | SyntaxCSS, MaxBytes: 22}, `<p style="padding: 10px">text</p>`)
	if v.Status&SyntaxByteLimit == 0 || v.Markup.Valued != 0 || v.CSS.Declarations != 0 {
		t.Fatal(v.Markup, v.CSS)
	}
	v = checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxHTML, MaxDepth: 2}, "<p><em><b>deep</b></em></p>")
	if v.Markup.Status&SyntaxDepthLimit == 0 || v.Markup.Depth != 2 || v.Markup.Elements != 0 {
		t.Fatal(v.Markup)
	}
}

func TestSyntaxPositionMoments(t *testing.T) {
	var p SyntaxPositions
	for _, e := range []uint32{1, 3, 9} {
		p.add(e-1, e)
	}
	if p.MeanDistance() != 16.0/3 || p.GapVariance() != 4 || p.Covered != 3 || p.MaxGap != 6 {
		t.Fatal(p)
	}
}

func TestSyntaxDeclarationContext(t *testing.T) {
	for _, tc := range []struct {
		text   string
		mask   SyntaxLanguage
		active bool
	}{
		{"item: Quantity;", SyntaxAll, false},
		{"item: Quantity;", SyntaxCSS, true},
		{"color: green;", SyntaxAll, true},
		{"height: 1px;", SyntaxAll, true},
		{"x-widget: enabled;", SyntaxAll, true},
		{"a: 1; b: 2;", SyntaxAll, true},
	} {
		got := checkSyntaxChunks(t, SyntaxOptions{Languages: tc.mask}, tc.text)
		if (got.Languages&SyntaxCSS != 0) != tc.active || !tc.active && got.Alternatives&SyntaxCSS == 0 || got.CSS.Declarations == 0 {
			t.Errorf("text=%q mask=%x languages=%x alternatives=%x declarations=%d", tc.text, tc.mask, got.Languages, got.Alternatives, got.CSS.Declarations)
		}
	}
}
