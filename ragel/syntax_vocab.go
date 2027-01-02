package ragel

import "errors"

// SyntaxVocabularyEntry declares an ASCII word or token sequence to recognize
// inside SyntaxState HTML/CSS/Resource observers without exposing raw bytes.
type SyntaxVocabularyEntry struct {
	Text      string
	ID        uint16
	ExactCase bool
}

// SyntaxVocabulary is an immutable, compiled small-dictionary table matched
// in constant stack space during SyntaxState single-pass scanning.
type SyntaxVocabulary struct {
	fold  [25][]vocabWord
	exact [25][]vocabWord
}

type vocabWord struct {
	raw [24]byte
	id  uint16
}

// CompileSyntaxVocabulary builds an immutable dictionary for SyntaxOptions.Vocabulary.
// Entries must be non-empty ASCII strings up to 24 bytes with nonzero IDs.
func CompileSyntaxVocabulary(entries ...SyntaxVocabularyEntry) (*SyntaxVocabulary, error) {
	v := new(SyntaxVocabulary)
	for _, e := range entries {
		if len(e.Text) == 0 || len(e.Text) > 24 || e.ID == 0 {
			return nil, errors.New("ragel: invalid vocabulary entry")
		}
		var w vocabWord
		w.id = e.ID
		for i := 0; i < len(e.Text); i++ {
			b := e.Text[i]
			if b >= 0x80 {
				return nil, errors.New("ragel: non-ASCII vocabulary entry")
			}
			if !e.ExactCase && b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			w.raw[i] = b
		}
		if e.ExactCase {
			v.exact[len(e.Text)] = append(v.exact[len(e.Text)], w)
		} else {
			v.fold[len(e.Text)] = append(v.fold[len(e.Text)], w)
		}
	}
	return v, nil
}

func (v *SyntaxVocabulary) lookupFold(b []byte) uint16 {
	if v == nil || len(b) == 0 || len(b) >= len(v.fold) {
		return 0
	}
	bucket := v.fold[len(b)]
	for i := range bucket {
		w := &bucket[i]
		match := true
		for j := 0; j < len(b); j++ {
			c := b[j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != w.raw[j] {
				match = false
				break
			}
		}
		if match {
			return w.id
		}
	}
	return 0
}

func (v *SyntaxVocabulary) lookupExact(b []byte) uint16 {
	if v == nil || len(b) == 0 || len(b) >= len(v.exact) {
		return 0
	}
	bucket := v.exact[len(b)]
	for i := range bucket {
		w := &bucket[i]
		match := true
		for j := 0; j < len(b); j++ {
			if b[j] != w.raw[j] {
				match = false
				break
			}
		}
		if match {
			return w.id
		}
	}
	return 0
}
