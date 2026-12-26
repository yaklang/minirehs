package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func TestCompactFieldStreaming(t *testing.T) {
	spec := CompactFieldSpec{
		Trim: " \t\r", Count: " ", Reject: "\r", Keep: 2, MaxCount: 1, Split: '?',
		Terms: []ContextTerm{
			{Class: 1, Text: "note"},
			{Class: 2, Text: "go=page", Back: 1 << 7, Left: "?&", AfterSplit: true},
			{Class: 4, Text: "end", Right: "."},
			{Class: 8, Text: "age"},
			{Class: 16, Text: "go=page", Back: 1<<7 | 1<<8, Left: "&-"},
		},
	}
	spec.Tags['n'] = 256
	p, err := CompileCompactField(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Terms[0].Text = ""
	spec.Tags['n'] = 0
	for _, tt := range []struct {
		in, compact     string
		classes, before uint64
		tags            uint16
		state           GrammarStatus
	}{
		{"  NOte\t\t\t y?go=pAge end", "", 0, 0, 0, Invalid},
		{"\tNOte\t\t\t y?go=pAge&end  \r", "note\t\ty?go=page&end", 15, 1, 256, 0},
		{"  go=page  ", "go=page", 24, 0, 0, 0},
		{"  End.  ", "end.", 4, 0, 256, 0},
		{"note?xgo=pAge&endz", "note?xgo=page&endz", 9, 1, 256, 0},
		{"end?go=page", "end?go=page", 10, 0, 256, 0},
		{"?go=page", "?go=page", 26, 0, 0, 0},
		{"xy&xGO=pAge", "xy&xgo=page", 24, 0, 0, 0},
		{"   \r\t", "", 0, 0, 0, 0},
		{"\rabc\t\t\t\rxyz", "", 0, 0, 0, Invalid},
		{"a\t\t   b", "", 0, 0, 0, Invalid},
		{strings.Repeat("n", 65), "", 0, 0, 0, Overflow},
	} {
		b := []byte(tt.in)
		var storage [64]byte
		f := p.Read(b, storage[:])
		if f.Status != tt.state {
			t.Fatal(tt.in, f)
		}
		if f.Status == 0 {
			if string(storage[:f.End]) != tt.compact || f.Classes != tt.classes || f.BeforeSplit != tt.before || f.Tags != tt.tags || f.Split != strings.IndexByte(tt.compact, '?') {
				t.Fatal(tt.in, f)
			}
			if got := string(b[f.RawStart:f.RawEnd]); got != strings.Trim(tt.in, spec.Trim) {
				t.Fatal(tt.in, got)
			}
		}
		for split := 0; split <= len(b); split++ {
			var dst [64]byte
			r := p.Start(dst[:])
			if r.Feed(b[:split], false)&Partial == 0 {
				t.Fatal("missing partial")
			}
			r.Feed(nil, false)
			r.Feed(b[split:], true)
			if r.Facts() != f || !bytes.Equal(storage[:f.End], dst[:f.End]) {
				t.Fatal(tt.in, split, f, r.Facts())
			}
			if r.Feed(nil, true) != Invalid {
				t.Fatal("already finalized")
			}
		}
	}
	var dst [16]byte
	r := p.Start(dst[:])
	r.Feed([]byte("end"), false)
	if f := r.Facts(); f.Status&Pending == 0 || f.Classes != 0 {
		t.Fatal(f)
	}
	r.Feed([]byte("x"), true)
	if f := r.Facts(); f.Status != 0 || f.Classes != 0 {
		t.Fatal(f)
	}
	// No right boundary may be inferred from a storage cap.
	if f := p.Read([]byte("end."), dst[:3]); f.Status != Overflow || f.Classes != 0 {
		t.Fatal(f)
	}
	if f := p.Read([]byte("xyz\t\t\tz"), dst[:4]); f.Status != Overflow || f.RawEnd != 4 {
		t.Fatal(f)
	}
	data := []byte("Note?go=page")
	if n := testing.AllocsPerRun(100, func() { p.Read(data, dst[:]) }); n != 0 {
		t.Fatal(n)
	}
}

func TestCompactFieldLimits(t *testing.T) {
	for _, s := range []CompactFieldSpec{
		{Keep: 0}, {Keep: 65}, {Keep: 1, MaxCount: -1}, {Keep: 1, Count: " "},
		{Keep: 1, Reject: "\r"}, {Keep: 1, Terms: []ContextTerm{{Class: 1}}},
		{Keep: 1, Terms: []ContextTerm{{Text: "x"}}},
		{Keep: 1, Terms: []ContextTerm{{Text: "x", Class: 1, Left: " "}}},
		{Keep: 1, Terms: []ContextTerm{{Text: "x", Class: 1, AfterSplit: true}}},
	} {
		if _, err := CompileCompactField(s); err == nil {
			t.Fatal("accepted invalid declaration")
		}
	}
}
