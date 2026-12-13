package ragel

import (
	"encoding/json"
	"testing"
)

func TestSyntaxJSONMatching(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, tc := range []struct {
		doc                                                       string
		objects, arrays, keys, strings, scalars, escapes, unicode uint16
	}{
		{`{"note":"plain","data":[{"name":"\u0041fter","q":"a\nb"}],"n":-2.70e-4}`, 2, 1, 5, 3, 1, 2, 1},
		{`[1,0,-0,0.0,1e3,2.4E+4,null,false,true]`, 0, 1, 0, 0, 9, 0, 0},
		{`{"key":{"a":["","\\","\"","\/","\uD83D\uDE03"]},"key":{}}`, 3, 1, 3, 5, 0, 5, 2},
		{`{ "a": "please display <span>text</span> here", "b": "" }`, 1, 0, 2, 2, 0, 0, 0},
	} {
		if !json.Valid([]byte(tc.doc)) {
			t.Fatal("invalid fixture")
		}
		v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxAll}, tc.doc)
		j := v.JSON
		if j.Status != SyntaxComplete || v.Languages&SyntaxJSON == 0 || j.Objects != tc.objects || j.Arrays != tc.arrays || j.Keys != tc.keys || j.Pairs != tc.keys || j.Strings != tc.strings || j.Scalars != tc.scalars || j.Escapes != tc.escapes || j.UnicodeEscapes != tc.unicode {
			t.Fatalf("%s: %+v", tc.doc, j)
		}
		input := []byte(tc.doc)
		checkSyntax(t, p, SyntaxOptions{Languages: SyntaxAll}, input, len(input)/2)
	}
}
func TestSyntaxJSONRecovery(t *testing.T) {
	for _, raw := range []string{`{"a":["open`, `[null,,2]`, `{"a" 1}`, `{"s":"\q"}`, `{"s":"\u00yy"}`, `{"a":}`, `{"a":1,}`, `[3e]`, `[false true]`, `[0.2.]`, `[.3]`, `[09]`, `[01e3]`, `[0E+]`, `{"a":-}`, `{"k":[1}`} {
		if json.Valid([]byte(raw)) {
			t.Fatal("valid fixture")
		}
		v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxJSON}, raw)
		if v.JSON.Status&(SyntaxPartial|SyntaxError) == 0 || v.JSON.Status&SyntaxComplete != 0 {
			t.Fatalf("%s: %+v", raw, v.JSON)
		}
	}
	v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxAll}, `<script type="application/ld+json">{"label":"abc","n":[1,2]}</script>`)
	if v.Languages&SyntaxJSON == 0 || v.JSON.Pairs != 2 || v.JavaScript.Embedded != 0 {
		t.Fatal(v.JSON, v.Markup, v.JavaScript)
	}
	v = checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxJSON}, `701`)
	if v.Languages != 0 || v.JSON.Status&SyntaxAmbiguous == 0 {
		t.Fatal("a standalone identifier or number needs a container")
	}
}
func TestSyntaxMarkupFragments(t *testing.T) {
	for _, x := range []struct {
		doc     string
		kind    SyntaxLanguage
		role    SyntaxRole
		partial bool
	}{
		{"&amp;", SyntaxHTML, RoleEntity, false}, {"&amp", SyntaxHTML, RoleEntity, true}, {"<!DOCTYPE html", SyntaxHTML, RoleDoctype, true},
		{`<r><![CDATA[x=y &amp; <b>]]></r>`, SyntaxXML, RoleCDATA, false},
	} {
		v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxHTML | SyntaxXML}, x.doc)
		if v.Languages != x.kind || v.Roles[x.role] != 1 || (v.Markup.Status&SyntaxPartial != 0) != x.partial {
			t.Fatal(x.doc, v.Markup)
		}
	}
	for _, raw := range []string{"items<T>", "a < b", "a=b&c=d"} {
		v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxHTML | SyntaxXML}, raw)
		if v.Languages != 0 {
			t.Fatal(raw, v.Markup)
		}
	}
}
