package ragel

import "sync/atomic"

// A numeric domain survives workspace reuse without holding a pointer to
// the intern table. It is allocated only for opt-in cross-field joins.
var operandDomain atomic.Uint64

// SharesNames reports whether two snapshots can compare reference ordinals.
// Neither unbound snapshots nor equal local ordinals prove a common origin.
func (s *OperandSummary) SharesNames(other *OperandSummary) bool {
	return s != nil && other != nil && s.domain != 0 && s.domain == other.domain && s.Complete() && other.Complete()
}

// OperandNames is a message-local exact identity domain for lexical words.
// Zero is never comparable. Use Reset before a new message and after all
// participating fields have committed. It is not shared by unrelated flows.
type OperandNames struct {
	domain uint64
	words  [MaxOperandEvents]operandKey
	n      int
}

func (s *OperandNames) Reset() { clear(s.words[:s.n]); s.n = 0; s.domain = 0 }

func (s *OperandNames) intern(k operandKey) uint16 {
	if k.n == 0 {
		return 0
	}
	for i := 0; i < s.n; i++ {
		if s.words[i] == k {
			return uint16(i + 1)
		}
	}
	if s.n == len(s.words) {
		return 0
	}
	s.words[s.n] = k
	s.n++
	return uint16(s.n)
}

// ResetWithNames resets all field-local state. Only bounded exact identities
// cross the declared field boundary; offsets, syntax and roles do not.
func (r *OperandSummaryReader) ResetWithNames(s *OperandNames) {
	r.Reset()
	r.names = s
	if s != nil {
		if s.domain == 0 {
			s.domain = operandDomain.Add(1)
		}
		r.domain = s.domain
	}
}

// A single reduction of the lexer's bounded spelling updates forms, raw
// and folded identities, and the last named component simultaneously.
func (p *OperandSummaryPlan) operandSpelling(b []byte) (raw, fold, tail operandKey, forms uint64) {
	if len(b) > len(raw.letters) {
		return
	}
	raw.n = uint8(len(b))
	fold.n = raw.n
	state := uint16(0)
	if p.forms != nil && (p.forms.maxLenLimit == 0 || len(b) < p.forms.maxLenLimit) {
		state = 1
	}
	hasTail := false
	for i, c := range b {
		raw.letters[i] = c
		if state != 0 {
			state = p.forms.next[state][c]
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		fold.letters[i] = c
		if p.separator != 0 {
			if c == p.separator {
				tail = operandKey{}
				hasTail = true
			} else if hasTail {
				tail.letters[tail.n] = c
				tail.n++
			}
		}
	}
	if state != 0 {
		forms = p.forms.output[state]
	}
	return
}
