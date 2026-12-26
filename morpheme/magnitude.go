package morpheme

import (
	"math"
	"math/bits"
)

// wideInteger is a bounded equality witness for integer literals. MagKey
// alone is never proof of equality. The lexer switches to four limbs only
// after uint64 overflow. No token string or arbitrary precision heap value
// is retained. Exhausting this witness means unknown, not equality.
type wideInteger struct {
	words                    [4]uint64
	negative, exhausted, hex bool
}

func (l *laneLexer) appendIntegerDigit(base, d uint64) {
	if !l.numOverflow {
		if l.numU64 <= (math.MaxUint64-d)/base {
			l.numU64 = l.numU64*base + d
			return
		}
		l.numOverflow = true
		l.wide = wideInteger{words: [4]uint64{l.numU64}}
	}
	if l.wide.exhausted {
		return
	}
	carry := d
	for i, x := range l.wide.words {
		hi, lo := bits.Mul64(x, base)
		sum, c := bits.Add64(lo, carry, 0)
		l.wide.words[i] = sum
		carry = hi + c
	}
	l.wide.exhausted = carry != 0
}

// Called synchronously as the lexer emits the operand. The retained
// bounded prefix of Atom records is never required by the reducer.
func (l *laneLexer) fillOperand(v *AbstractValue, a *Atom) {
	v.ScopeID = a.ScopeID
	v.FieldID = a.FieldID
	v.View = a.View
	v.SymSlot = a.SymSlot
	v.ByteLen = a.ByteLen
	switch {
	case a.Roles&RoleNullLiteral != 0:
		v.Kind = absNull
		v.Truth = TruthNull
	case a.Roles&RoleBoolLiteral != 0:
		v.Kind = absBoolean
		if a.ByteLen == 4 {
			v.Truth = TruthConstantTrue
			v.IntVal = 1
		} else {
			v.Truth = TruthConstantFalse
			v.IntVal = 0
		}
	case a.IsNumeric() && a.Kind != AtomNumericPrefix && a.Kind != AtomNumberSequence && a.Flags&AtomFlagComplete != 0:
		v.Kind = absNumber
		v.IntVal = a.IntVal
		fv := a.FloatVal()
		v.FloatVal = fv
		v.MagKey = a.MagKey
		v.IsFloat = (a.Kind == AtomDecimal || a.Kind == AtomScientificNumberCandidate || a.Kind == AtomNonCanonicalNumber && fv != float64(a.IntVal))
		v.Overflow = (a.Flags&AtomFlagNumericOverflow != 0)
		if v.IsFloat {
			v.RawHash, v.FoldHash = a.RawHash, a.FoldHash
			v.wide.negative = a.Flags&AtomFlagSignedNeg != 0
		} else if v.Overflow {
			if l.numOverflow {
				v.wide = l.wide
			} else {
				v.wide.words[0] = l.numU64
			}
			v.wide.negative = l.numNeg
			v.wide.hex = l.numHex
		}
	case a.Kind == AtomStringLiteralCandidate && a.Flags&AtomFlagComplete != 0:
		v.Kind = absString
		v.RawHash = a.RawHash
		v.FoldHash = a.FoldHash
		v.ExactByte = (a.ByteLen <= MaxVerifySpanBytes)
	case a.IsIdentifierLike():
		v.Kind = absSymbol
		v.RawHash = a.RawHash
		v.FoldHash = a.FoldHash
		v.ExactByte = (a.Flags&AtomFlagExactByteVerified != 0 || a.ByteLen <= MaxVerifySpanBytes)
	}
}

func (x wideInteger) exact() bool {
	return !x.exhausted && x.words != ([4]uint64{})
}

func (v AbstractValue) negateNumber() AbstractValue {
	if v.Kind != absNumber {
		return v
	}
	if v.IsFloat || v.Overflow {
		v.wide.negative = !v.wide.negative
		if v.IsFloat {
			v.FloatVal = -v.FloatVal
			v.IntVal = -v.IntVal
		}
	} else if !v.IsFloat && v.IntVal == math.MinInt64 {
		v.Overflow = true
		v.wide = wideInteger{words: [4]uint64{1 << 63}}
	} else {
		v.IntVal = -v.IntVal
		v.FloatVal = -v.FloatVal
	}
	if v.MagKey != 1<<63 && v.MagKey != 0 {
		v.MagKey = ^v.MagKey
	}
	return v
}

// compareLargeInteger reports only proven order. A decimal exponent
// clipped by the magnitude key cannot be ordered by its leading digits.
// An arithmetic overflow has no literal witness at all.
func compareLargeInteger(a, b AbstractValue) (int, bool) {
	if a.IsFloat || b.IsFloat || a.Truth == TruthOverflow || b.Truth == TruthOverflow {
		return 0, false
	}
	x, y := a.wide, b.wide
	if x.exact() && y.exact() && x.negative == y.negative && x.words == y.words {
		return 0, true
	}
	if x.hex || y.hex {
		if x.exhausted || y.exhausted || a.Overflow && !x.exact() || b.Overflow && !y.exact() {
			return 0, false
		}
		if !a.Overflow {
			x = fromSmallInteger(a.IntVal)
		}
		if !b.Overflow {
			y = fromSmallInteger(b.IntVal)
		}
		if x.negative != y.negative {
			if x.negative {
				return -1, true
			}
			return 1, true
		}
		for i := len(x.words) - 1; i >= 0; i-- {
			if x.words[i] != y.words[i] {
				if (x.words[i] < y.words[i]) != x.negative {
					return -1, true
				}
				return 1, true
			}
		}
		return 0, true
	}
	if a.MagKey == 0 || b.MagKey == 0 || a.MagKey == b.MagKey {
		return 0, false
	}
	if a.MagKey>>48 == b.MagKey>>48 && (a.MagKey>>48 == 0 || a.MagKey>>48 == 0xffff) {
		return 0, false
	}
	if a.MagKey < b.MagKey {
		return -1, true
	}
	return 1, true
}
func fromSmallInteger(n int64) wideInteger {
	x := wideInteger{negative: n < 0}
	if n < 0 {
		n = -n
	}
	x.words[0] = uint64(n)
	return x
}
