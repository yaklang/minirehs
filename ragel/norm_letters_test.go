package ragel

import (
	"bytes"
	"math/rand"
	"net/url"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestNormalizedLetterBytes(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("term"), b.Lit("term"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var sample strings.Builder
	rng := rand.New(rand.NewSource(87))
	for i := 0; i < 4096; i++ {
		sample.WriteRune(rune(128 + rng.Intn(utf8.MaxRune-128)))
	}
	data := []string{"%20abc", "%F0%90%90%80%20%F0%9F%92%AA", "term%2F中語·カナ・한글", "%E0%80%AF", "%ff", "%F4%8F%BF%BF", "%ED%A0%80", "%F4%90%80%80", "%C2", string(bytes.Repeat([]byte("%41"), 128))}
	for _, text := range []string{"résumé Ñáñà Ώρα привет", "عنوان 词汇 \u0301 \U00010400", sample.String()} {
		single := url.QueryEscape(text)
		data = append(data, single, url.QueryEscape(single), "again", "")
	}
	for _, prog := range []*Program{p, p.PureGoView()} {
		for _, raw := range data {
			opts := StreamOptions{EnableInlineDecode: true, CollectMorphology: true, MaxDecodeBytes: 256 << 10}
			if _, err := prog.ScanStream([]byte(raw), 0, opts, s); err != nil {
				t.Fatal(err)
			}
			n := s.NormBytes()
			if s.Stats.NormValidUTF8 != utf8.Valid(n) {
				t.Fatalf("validity for %d bytes", len(raw))
			}
			if !s.Stats.NormValidUTF8 {
				continue
			}
			letters, high := 0, 0
			for _, r := range string(n) {
				if r < utf8.RuneSelf {
					continue
				}
				width := utf8.RuneLen(r)
				high += width
				if unicode.IsLetter(r) {
					letters += width
				}
			}
			if s.Stats.NormHighBytes != high || s.Stats.NormLetterBytes != letters {
				t.Fatalf("input size %d: letters/high %d/%d, want %d/%d", len(raw), s.Stats.NormLetterBytes, s.Stats.NormHighBytes, letters, high)
			}
		}
	}
}
