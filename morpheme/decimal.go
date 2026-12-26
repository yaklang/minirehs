package morpheme

import "strconv"

// Shared limits for the streaming tokenizers. Larger exponents and
// fractions still tokenize, but cannot contribute a binding identity.
const (
	MaxFractionDigits  = 12
	MaxDecimalExponent = 9999
)

// A decimal has its own exact, bounded witness. In particular neither
// the approximate FloatBits nor an order prefix can certify identity.
// Reuse the two symbol-only words on numeric atoms so that retaining the
// witness adds no space to a ring or a retained token.
const (
	decimalScaleTag     uint64 = 1 << 32
	decimalIntegralPart uint64 = 1 << 33 // complete, unpadded integral part and any required fraction
)

func (l *laneLexer) decimalWitness(a *Atom) {
	if a.Kind != AtomDecimal && a.Kind != AtomScientificNumberCandidate && !(a.Kind == AtomNonCanonicalNumber && l.numHasDot) {
		return
	}
	whole := l.numDigits - l.numFracDigits
	if a.Flags&AtomFlagComplete == 0 || l.numOverflow || l.numFracDigits > MaxFractionDigits || l.numExpVal > MaxDecimalExponent {
		return
	}
	power := int32(l.numExpSign)*l.numExpVal - int32(l.numFracDigits)
	a.RawHash = l.numU64
	a.FoldHash = decimalScaleTag | uint64(uint32(power))
	if whole != 0 && (whole == 1 || !l.numLeadZero) && (!l.numHasDot || l.numFracDigits != 0) {
		a.FoldHash |= decimalIntegralPart
	}
}

// DecimalIdentity reports a canonical key for a complete base-10
// literal with an integral part, optional fraction and optional exponent.
// An empty result means there is no proof, including a missing digit,
// an explicitly positive mantissa or an exhausted accumulator.
func (a Atom) DecimalIdentity() ([MaxVerifySpanBytes]byte, int) {
	var b [MaxVerifySpanBytes]byte
	switch a.Kind {
	case AtomInteger, AtomSignedNumberCandidate:
		width := uint32(a.DigitLen)
		if a.Flags&AtomFlagSignedNeg != 0 {
			width++
		}
		const mask = AtomFlagComplete | AtomFlagFiniteExact | AtomFlagLeadingZero | AtomFlagSignedPos | AtomFlagNumericOverflow
		if a.Flags&mask == AtomFlagComplete|AtomFlagFiniteExact && width == a.ViewEnd-a.ViewStart {
			v := strconv.AppendInt(b[:0], a.IntVal, 10)
			return b, len(v)
		}
	case AtomDecimal, AtomScientificNumberCandidate:
		if a.FoldHash&decimalIntegralPart != 0 && a.Flags&(AtomFlagComplete|AtomFlagSignedPos) == AtomFlagComplete {
			return DecimalIdentity(a.RawHash, int16(a.FoldHash), a.Flags&AtomFlagSignedNeg != 0)
		}
	}
	return b, 0
}

// DecimalIdentity canonicalizes an exact coefficient times 10^scale
// from a token stream. Integral results share their canonical integer
// spelling when it fits. Otherwise the reduced exponent is part of the
// key. No power is expanded past the inline bound.
func DecimalIdentity(coefficient uint64, scale int16, negative bool) ([MaxVerifySpanBytes]byte, int) {
	var b [MaxVerifySpanBytes]byte
	if coefficient == 0 {
		b[0] = '0'
		return b, 1
	}
	power := int32(scale)
	d := decimalValue{coefficient, power, negative}.reduced()
	coefficient, power = d.magnitude, d.power
	n := 0
	if negative {
		b[0] = '-'
		n++
	}
	n = len(strconv.AppendUint(b[:n], coefficient, 10))
	if power >= 0 && int32(n)+power <= int32(len(b)) {
		for ; power > 0; power-- {
			b[n] = '0'
			n++
		}
	} else {
		b[n] = 'e'
		n = len(strconv.AppendInt(b[:n+1], int64(power), 10))
	}
	return b, n
}
