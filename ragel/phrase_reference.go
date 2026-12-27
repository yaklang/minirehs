package ragel

import "errors"

// PhraseReference projects an exact word relation inside a single phrase.
// It never exports token bytes or matches an absent or empty binding.
// A fresh binding supersedes the preceding binding. Quote marks stripped
// by PhraseWords do not participate in the comparison.
type PhraseReference uint8

const (
	noPhraseReference PhraseReference = iota
	RememberWord
	RequireSameWord
)

// Two equal nonempty words cannot both be longer than half the bounded
// phrase. Beyond that bound the relation is false for every continuation.
// Retaining bytes avoids any hash-based equality or verification replay.
const phraseRememberLimit = 256

type phraseRegister struct {
	word [phraseRememberLimit]byte
	size uint16
}

func (r *phraseRegister) put(ref PhraseReference, offset uint16, b byte) bool {
	switch ref {
	case RememberWord:
		if offset < phraseRememberLimit {
			r.word[offset] = b
		}
		r.size = offset + 1
		return true
	case RequireSameWord:
		return offset < r.size && offset < phraseRememberLimit && b == r.word[offset]
	}
	return true
}

func (s *phraseCursor) referenceOK(row *phraseRow) bool {
	return row.reference != RequireSameWord || (s.width != 0 && s.width == s.register.size)
}

// Punctuation commits only a complete word outside quotes. It is never
// skipped as whitespace, even if the row normally skips gaps. Selection
// is keyed by the terminating byte, with one shared lexical automaton.
type phraseDelimiters [128]uint64

func (r *phraseRow) addBoundary(p *PhrasePlan, a *PhraseRule, index int) error {
	if a.On == "" {
		return nil
	}
	if r.words == nil || a.Immediate || a.Next == "" {
		return errors.New("ragel: punctuation requires a word edge")
	}
	if r.boundaries == nil {
		r.boundaries = new(phraseDelimiters)
	}
	for i := 0; i < len(a.On); i++ {
		b := a.On[i]
		if b >= 128 || p.reject[b] || p.separator[b] || r.words.kind[b] != 0 {
			return errors.New("ragel: conflicting word punctuation")
		}
		r.boundaries[b] |= 1 << index
	}
	return nil
}
