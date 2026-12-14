package ragel

import "testing"

func TestSyntaxHint(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want SyntaxLanguage
	}{
		{"SElecT%20sku", SyntaxSQL}, {" foo=1", 0}, {"selected option", 0}, {"  function total()", SyntaxJavaScript},
		{"[", 0}, {"name", 0}, {"\t{}", SyntaxJSON}, {"%5B1", SyntaxJSON}, {"<?xml", SyntaxXML}, {"<3", 0},
		{"<#text", 0}, {"         select price", 0}, {"count(x)", SyntaxPromQL | SyntaxSQL}, {"Sensor{", SyntaxCSS | SyntaxPromQL},
		{".tag {", SyntaxCSS}, {"<article>", SyntaxHTML | SyntaxJavaScript | SyntaxCSS | SyntaxJSON},
	} {
		if got := SyntaxHint([]byte(tc.v)); got != tc.want {
			t.Errorf("prefix %q = %#x, want %#x", tc.v, got, tc.want)
		}
	}
}
