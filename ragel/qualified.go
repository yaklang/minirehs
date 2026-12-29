package ragel

import "errors"

// QualifiedSyntax declares the spelling of a qualified, attributed name.
// Trim applies at the outside of a component, Padding within an assignment.
type QualifiedSyntax struct {
	Names, Trim, Padding, Invalid                                   string
	Qualifier, Separator, Assign, Quote, OtherQuote, Escape, Joined byte
}

type qualifiedTable struct {
	QualifiedSyntax
	name, trim, pad, invalid [256]bool
}

func (t *qualifiedTable) compile(s QualifiedSyntax) error {
	if s.Names == "" || s.Separator == 0 || s.Assign == 0 || s.Assign == s.Separator || s.Qualifier == 0 || s.Quote == 0 {
		return errors.New("ragel: incomplete component syntax")
	}
	t.QualifiedSyntax = s
	for _, pair := range []struct {
		alphabet string
		set      *[256]bool
	}{{s.Names, &t.name}, {s.Trim, &t.trim}, {s.Padding, &t.pad}, {s.Invalid, &t.invalid}} {
		for i := range len(pair.alphabet) {
			pair.set[pair.alphabet[i]] = true
		}
	}
	if t.name[s.Separator] || t.name[s.Assign] || t.name[s.Qualifier] || t.name[s.Quote] {
		return errors.New("ragel: ambiguous component alphabet")
	}
	return nil
}
