package ragel

// JSONQuoteEnds projects possible raw literal endings from the closed
// strings of a complete, strict JSON document. It neither counts matches
// nor confers validity. Each table entry is a set of dictionary positions.
type JSONQuoteEnds struct {
	penultimate, last [256]uint16
}

// JSONEnds selects literals by their index in QuotedSpec.Literals. Only
// endings in two ASCII letters followed by a double quote are supported.
// In valid JSON an opening quote follows a separator, whitespace or the
// document start. An escaped quote follows a backslash. Consequently only
// closing quotes can end these literals, even when the literal starts at
// an escaped quote. Unsupported selections return a conservative nil plan.
func (p *QuotedPlan) JSONEnds(selection uint16) *JSONQuoteEnds {
	if p == nil || !p.jsonSpaces || p.literals == nil || selection == 0 {
		return nil
	}
	var ends JSONQuoteEnds
	for _, term := range p.literals.terms {
		bit := uint16(1) << term.Bit
		if selection&bit == 0 {
			continue
		}
		s := term.Text
		n := len(s)
		if n < 3 || s[n-1] != '"' || !isAlphaASCII(s[n-2]) || !isAlphaASCII(s[n-3]) {
			return nil
		}
		a, b := asciiLowerLUT[s[n-3]], asciiLowerLUT[s[n-2]]
		ends.penultimate[a] |= bit
		ends.penultimate[a-32] |= bit
		ends.last[b] |= bit
		ends.last[b-32] |= bit
		selection &^= bit
	}
	if selection != 0 {
		return nil
	}
	return &ends
}

// Possible takes a raw string interior, excluding its quotes. Only the
// union over every key and value in the same fully observed document can
// exclude a match. Never use a decoded, clipped or delegated interior.
func (e *JSONQuoteEnds) Possible(raw []byte) bool {
	n := len(raw)
	return e == nil || n >= 2 && e.last[raw[n-1]]&e.penultimate[raw[n-2]] != 0
}
