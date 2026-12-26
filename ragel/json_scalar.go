package ragel

import "errors"

// JSONScalarSpec describes the finite decimal projection of a JSON scalar.
// Zero selects 12 fractional digits and an exponent magnitude of 9999.
// Exceeding a projection limit is not a lexical error.
type JSONScalarSpec struct {
	FractionDigits, Exponent int
}

type JSONScalarPlan struct {
	fraction, exponent int16
}

func CompileJSONScalars(s JSONScalarSpec) (*JSONScalarPlan, error) {
	if s.FractionDigits == 0 {
		s.FractionDigits = 12
	}
	if s.Exponent == 0 {
		s.Exponent = 9999
	}
	if s.FractionDigits < 0 || s.FractionDigits > 32767 || s.Exponent < 0 || s.Exponent > 32767-s.FractionDigits {
		return nil, errors.New("ragel: unsupported JSON decimal bounds")
	}
	return &JSONScalarPlan{fraction: int16(s.FractionDigits), exponent: int16(s.Exponent)}, nil
}

type JSONScalarKind uint8

const (
	JSONNumber JSONScalarKind = iota + 1
	JSONTrue
	JSONFalse
	JSONNull
)

// JSONScalar holds a raw token span and its exact decimal components.
// When Status is zero, numbers represent signed Coefficient * 10^Power.
// Real records a fraction or an exponent even if the result is integral.
// Overflow invalidates the numeric projection, not the source span.
type JSONScalar struct {
	Start, End     int
	Coefficient    uint64
	Power          int16
	Kind           JSONScalarKind
	Real, Negative bool
	Status         GrammarStatus
}

type scalarPhase byte

const (
	scalarBegin scalarPhase = iota
	scalarLiteral
	scalarFragment
	scalarMinus
	scalarZero
	scalarWhole
	scalarPoint
	scalarFraction
	scalarExp
	scalarSign
	scalarPower
	scalarDone
)

// JSONScalarReader never borrows input. After commitment, bytes following
// the scalar remain with the caller, including the first separator.
type JSONScalarReader struct {
	plan        *JSONScalarPlan
	token       JSONScalar
	phase       scalarPhase
	exponent    int16
	invert      bool
	expOverflow bool
	word        string
}

// Reset starts a field whose absolute wire offset is start.
func (r *JSONScalarReader) Reset(p *JSONScalarPlan, start int) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	*r = JSONScalarReader{plan: p, token: JSONScalar{Start: start, End: start}}
	return nil
}

func (r *JSONScalarReader) Status() GrammarStatus {
	st := r.token.Status
	switch r.phase {
	case scalarDone:
		return st
	case scalarLiteral, scalarMinus, scalarPoint, scalarExp, scalarSign:
		st |= Pending
	}
	return st | Partial
}

// Scalar reads one token, starting at raw[0]. Separators and leading
// whitespace are owned by the container. An unrecognized first byte is
// left untouched. Invalid literal prefixes recover at a structural byte.
func (p *JSONScalarPlan) Scalar(raw []byte) JSONScalar {
	r := JSONScalarReader{plan: p}
	r.read(raw, true)
	return r.token
}

// Next accepts a continuation. A return with ok=false means the token is
// not committed. Numeric tokens can need a final empty chunk to close.
func (r *JSONScalarReader) Next(chunk []byte, final bool, out *JSONScalar) (used int, ok bool, err error) {
	if r.plan == nil || r.phase == scalarDone || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(chunk) > int(^uint(0)>>1)-r.token.End {
		return 0, false, errGrammarOffset
	}
	used = r.read(chunk, final)
	if r.phase == scalarDone {
		*out = r.token
		ok = true
	}
	return
}

// JSONFragmentEnd returns the next raw container boundary after the first
// invalid octet. It does not consume that boundary.
func JSONFragmentEnd(raw []byte) int {
	for i := 1; i < len(raw); i++ {
		if jsonRecoveryByte(raw[i]) {
			return i
		}
	}
	return len(raw)
}

func jsonRecoveryByte(b byte) bool {
	switch b {
	case '"', '{', '}', '[', ']', ',':
		return true
	}
	return false
}

func (r *JSONScalarReader) digit(b byte) {
	v := uint64(b - '0')
	if r.token.Coefficient > (^uint64(0)-v)/10 {
		r.token.Status |= Overflow
		return
	}
	r.token.Coefficient = r.token.Coefficient*10 + v
}

func (r *JSONScalarReader) read(b []byte, final bool) int {
	return r.readField(b, final, nil, false)
}

// Only consumed bytes enter a component grammar. The separator which
// terminated a number belongs to the outer container.
func (r *JSONScalarReader) readField(b []byte, final bool, field *GrammarStream, quoted bool) int {
	t := &r.token
	i := 0
	for i < len(b) {
		c := b[i]
		digit := c-'0' <= 9
		switch r.phase {
		case scalarBegin:
			switch c {
			case 't':
				t.Kind, r.word, r.phase = JSONTrue, "rue", scalarLiteral
			case 'f':
				t.Kind, r.word, r.phase = JSONFalse, "alse", scalarLiteral
			case 'n':
				t.Kind, r.word, r.phase = JSONNull, "ull", scalarLiteral
			case '-':
				t.Kind, t.Negative, r.phase = JSONNumber, true, scalarMinus
			default:
				if !digit {
					t.Status |= Invalid
					goto commit
				}
				t.Kind = JSONNumber
				if c == '0' {
					r.phase = scalarZero
				} else {
					r.phase = scalarWhole
					t.Coefficient = uint64(c - '0')
				}
			}
		case scalarLiteral:
			if c != r.word[0] {
				t.Status |= Invalid
				r.phase = scalarFragment
				// A quoted record may return the short literal prefix to
				// its owner. Do not swallow arbitrary bytes after it.
				if quoted || jsonRecoveryByte(c) {
					goto commit
				}
			} else {
				r.word = r.word[1:]
				if len(r.word) == 0 {
					if field != nil {
						field.acceptByte(c)
					}
					i++
					goto commit
				}
			}
		case scalarFragment:
			if jsonRecoveryByte(c) {
				goto commit
			}
		case scalarMinus:
			if !digit {
				t.Status |= Invalid
				goto commit
			}
			if c == '0' {
				r.phase = scalarZero
			} else {
				r.phase = scalarWhole
				t.Coefficient = uint64(c - '0')
			}
		case scalarZero, scalarWhole:
			if digit && r.phase == scalarWhole {
				r.digit(c)
			} else if c == '.' {
				t.Real, r.phase = true, scalarPoint
			} else if c == 'e' || c == 'E' {
				t.Real, r.phase = true, scalarExp
			} else {
				goto commit
			}
		case scalarPoint, scalarFraction:
			if !digit {
				if r.phase == scalarPoint {
					t.Status |= Invalid
				}
				if c != 'e' && c != 'E' {
					goto commit
				}
				r.phase = scalarExp
			} else {
				r.phase = scalarFraction
				r.digit(c)
				if t.Power > -r.plan.fraction {
					t.Power--
				} else {
					t.Status |= Overflow
				}
			}
		case scalarExp, scalarSign, scalarPower:
			if r.phase == scalarExp && (c == '-' || c == '+') {
				r.invert, r.phase = c == '-', scalarSign
			} else if digit {
				r.phase = scalarPower
				next := int(r.exponent)*10 + int(c-'0')
				if next > int(r.plan.exponent) {
					r.expOverflow = true
					t.Status |= Overflow
				} else {
					r.exponent = int16(next)
				}
			} else {
				if r.phase != scalarPower {
					t.Status |= Invalid
				}
				goto commit
			}
		}
		if field != nil {
			field.acceptByte(c)
		}
		i++
	}
	if !final {
		t.End += i
		return i
	}
commit:
	switch r.phase {
	case scalarLiteral:
		if len(r.word) != 0 {
			t.Status |= Invalid | Recovered
		}
	case scalarBegin, scalarMinus, scalarPoint, scalarExp, scalarSign:
		t.Status |= Invalid
	}
	if r.phase == scalarFragment {
		t.Status |= Recovered
	}
	t.End += i
	if r.invert {
		t.Power -= r.exponent
	} else {
		t.Power += r.exponent
	}
	r.phase = scalarDone
	return i
}
