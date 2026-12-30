package ragel

// numberState retains a bounded literal across chunks. Its magnitude is
// checked before each update. A long token still counts as one number.
type numberState struct {
	span                                                  GrammarSpan
	value                                                 int64
	digits, frac, exponent                                int
	active, wide, point, hex, exp, sign, minus, expDigits bool
}

func (n *numberState) start(at GrammarSpan, b byte, point bool) {
	n.span = at
	n.frac, n.exponent = 0, 0
	n.active, n.point = true, point
	n.wide, n.hex, n.exp, n.sign, n.minus, n.expDigits = false, false, false, false, false, false
	if !point {
		n.value = int64(b - '0')
		n.digits = 1
	} else {
		n.value = 0
		n.digits = 0
	}
}

func (n *numberState) take(p *expressionPlan, b byte, pos GrammarSpan) bool {
	k := p.numeric[b]
	switch {
	case n.hex:
		d := unhexByte(b)
		if d < 0 {
			return false
		}
		n.append(16, int64(d))
	case n.exp:
		if !n.sign && !n.expDigits && (b == '+' || b == '-') {
			n.sign = true
			n.minus = b == '-'
		} else if k == numDigit {
			n.expDigits = true
			if n.exponent < 10000 {
				n.exponent = n.exponent*10 + int(b-'0')
			} else {
				n.wide = true
			}
		} else {
			return false
		}
	case k == numHex && !n.point && n.digits == 1 && n.value == 0:
		n.hex = true
		n.digits = 0
	case k == numDigit:
		n.append(10, int64(b-'0'))
		if n.point {
			n.frac++
		}
	case k == numPoint && !n.point && n.digits > 0:
		n.point = true
	case k == numExponent && n.digits != 0:
		n.exp = true
	default:
		return false
	}
	n.span.End, n.span.RawEnd = pos.End, pos.RawEnd
	return true
}

func (n *numberState) append(base, digit int64) {
	n.digits++
	if n.wide {
		return
	}
	if n.value > (exprMax-digit)/base {
		n.wide = true
		return
	}
	n.value = n.value*base + digit
}

func (n *numberState) finish() (value Constant, valid bool) {
	n.active = false
	if n.exp && !n.expDigits || n.digits == 0 {
		return Constant{}, false
	}
	if n.wide {
		return Constant{}, true
	}
	if n.value == 0 {
		return Constant{0, 1}, true
	}
	scale := n.exponent
	if n.minus {
		scale = -scale
	}
	scale -= n.frac
	for scale < 0 && n.value%10 == 0 {
		n.value /= 10
		scale++
	}
	if scale < -18 || scale > 18 {
		return Constant{}, true
	}
	den := int64(1)
	for scale < 0 {
		den *= 10
		scale++
	}
	for scale > 0 {
		if n.value > exprMax/10 {
			return Constant{}, true
		}
		n.value *= 10
		scale--
	}
	return fraction(n.value, den), true
}
