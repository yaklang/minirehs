package ragel

import (
	"bytes"
	"testing"
)

func TestMediaClassPlan(t *testing.T) {
	const (
		bitText = iota
		bitCharset
		bitJSON
		bitXML
	)
	p, err := CompileMediaClassPlan(MediaClassSpec{
		Rules: []MediaClassRule{
			{Bit: bitText, Text: "text/", Scope: MediaRuleWholePrefix},
			{Bit: bitCharset, Text: "charset", Scope: MediaRuleWholeContains},
			{Bit: bitJSON, Text: "application/json", Scope: MediaRuleEssenceExact},
			{Bit: bitJSON, Text: "+json", Scope: MediaRuleEssenceSuffix},
			{Bit: bitXML, Text: "+xml", Scope: MediaRuleEssenceSuffix},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := p.ClassifyString("Text/Plain; Charset=UTF-8"); got != (1<<bitText)|(1<<bitCharset) {
		t.Fatalf("text/charset = %#x", got)
	}
	if got := p.ClassifyString(" application/problem+JSON ; charset=utf-8"); got != (1<<bitJSON)|(1<<bitCharset) {
		t.Fatalf("+json = %#x", got)
	}
	if got := p.ClassifyBytes([]byte("application/atom+xml")); got != 1<<bitXML {
		t.Fatalf("+xml = %#x", got)
	}
	if n := testing.AllocsPerRun(50, func() {
		_ = p.ClassifyString("application/json; charset=utf-8")
	}); n != 0 {
		t.Fatalf("ClassifyString allocated %v", n)
	}
}

func TestTextEncodingHelpers(t *testing.T) {
	if !HasUTF8Replacement([]byte("abc\uFFFDdef")) || HasUTF8Replacement([]byte("abcdef")) {
		t.Fatal("HasUTF8Replacement mismatch")
	}
	if !HasShiftedPrefix([]byte("++ACde"), 4096, '+', 'A', 'C', 'H') {
		t.Fatal("HasShiftedPrefix missed ++ACde")
	}
	if HasShiftedPrefix([]byte("+ABcd +ACde"), 4096, '+', 'A', 'C', 'H') {
		t.Fatal("HasShiftedPrefix matched past first +A")
	}
	if got := FoldASCIIString("POST", false); got != "post" {
		t.Fatalf("FoldASCIIString lower = %q", got)
	}
	if got := FoldASCIIString("get", true); got != "GET" {
		t.Fatalf("FoldASCIIString upper = %q", got)
	}
	if got := FoldUnicodeLowerBytes([]byte("Text/Plain")); got != "text/plain" {
		t.Fatalf("FoldUnicodeLowerBytes = %q", got)
	}
	var dst [16]byte
	if got := AppendFoldASCII(dst[:0], []byte("AbC"), true); !bytes.Equal(got, []byte("ABC")) {
		t.Fatalf("AppendFoldASCII = %q", got)
	}
}
