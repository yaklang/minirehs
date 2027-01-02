package morpheme

import "math"

// decimalValue is an exact signed coefficient times a power of ten.
// A proof is local to a value. Exceeding its bound never falls back
// to comparing two rounded floating-point approximations.
type decimalValue struct {
	magnitude uint64
	power     int32
	negative  bool
}

func (d decimalValue) reduced() decimalValue {
	if d.magnitude == 0 {
		return decimalValue{}
	}
	for d.magnitude%10 == 0 {
		d.magnitude /= 10
		d.power++
	}
	return d
}

func (v AbstractValue) decimalValue() (decimalValue, bool) {
	if v.Kind != absNumber || v.Truth == TruthOverflow {
		return decimalValue{}, false
	}
	if v.IsFloat {
		// Preserve the evaluator's range contract even when a literal has
		// a valid decimal spelling outside the arithmetic domain.
		if v.FoldHash&decimalScaleTag == 0 || math.IsInf(v.FloatVal, 0) || math.IsNaN(v.FloatVal) || v.FloatVal == 0 && v.RawHash != 0 {
			return decimalValue{}, false
		}
		return decimalValue{v.RawHash, int32(v.FoldHash), v.wide.negative}.reduced(), true
	}
	if v.Overflow {
		w := v.wide
		if !w.exact() || w.words[1]|w.words[2]|w.words[3] != 0 {
			return decimalValue{}, false
		}
		return decimalValue{magnitude: w.words[0], negative: w.negative}.reduced(), true
	}
	i := fromSmallInteger(v.IntVal)
	return decimalValue{magnitude: i.words[0], negative: i.negative}.reduced(), true
}

// Align two decimal points without an unbounded power operation. For
// ordering, overflowing only the scaled side proves it is larger.
// Arithmetic instead requires both coefficients to fit.
func shiftCoefficient(n uint64, places int32) (uint64, bool) {
	if n == 0 {
		return 0, true
	}
	for ; places > 0; places-- {
		if n > math.MaxUint64/10 {
			return 0, false
		}
		n *= 10
	}
	return n, true
}

func compareDecimal(l, r decimalValue) int {
	if l.negative != r.negative {
		if l.negative {
			return -1
		}
		return 1
	}
	if l.negative {
		l, r = r, l
	}
	x, xok := shiftCoefficient(l.magnitude, l.power-r.power)
	y, yok := shiftCoefficient(r.magnitude, r.power-l.power)
	switch {
	case !xok:
		return 1
	case !yok:
		return -1
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// The caller keeps the integer-only division convention. Here division
// has at least one decimal operand and must terminate in base ten.
func decimalArithmetic(l decimalValue, op OperatorCode, r decimalValue) (decimalValue, bool) {
	d := decimalValue{negative: l.negative != r.negative}
	switch op {
	case OpAdd, OpSub:
		if op == OpSub {
			r.negative = !r.negative
		}
		if l.magnitude == 0 {
			return r.reduced(), true
		}
		if r.magnitude == 0 {
			return l.reduced(), true
		}
		d.power = min(l.power, r.power)
		x, xok := shiftCoefficient(l.magnitude, l.power-d.power)
		y, yok := shiftCoefficient(r.magnitude, r.power-d.power)
		if !xok || !yok {
			return decimalValue{}, false
		}
		if x < y {
			x, y = y, x
			l, r = r, l
		}
		d.negative = l.negative
		if l.negative != r.negative {
			d.magnitude = x - y
		} else {
			if x > math.MaxUint64-y {
				return decimalValue{}, false
			}
			d.magnitude = x + y
		}
	case OpMul:
		if r.magnitude != 0 && l.magnitude > math.MaxUint64/r.magnitude {
			return decimalValue{}, false
		}
		d.magnitude = l.magnitude * r.magnitude
		d.power = l.power + r.power
	case OpDiv:
		if r.magnitude == 0 {
			return decimalValue{}, false
		}
		a, b := l.magnitude, r.magnitude
		for b != 0 {
			a, b = b, a%b
		}
		d.magnitude = l.magnitude / a
		d.power = l.power - r.power
		for den := r.magnitude / a; den > 1; d.power-- {
			var factor uint64
			switch {
			case den%10 == 0:
				den /= 10
				factor = 1
			case den%2 == 0:
				den /= 2
				factor = 5
			case den%5 == 0:
				den /= 5
				factor = 2
			default:
				return decimalValue{}, false
			}
			if d.magnitude > math.MaxUint64/factor {
				return decimalValue{}, false
			}
			d.magnitude *= factor
		}
	default:
		return decimalValue{}, false
	}
	d = d.reduced()
	return d, d.power >= math.MinInt16 && d.power <= math.MaxInt16
}

func foldDecimal(out, left AbstractValue, op OperatorCode, right AbstractValue) AbstractValue {
	l, lok := left.decimalValue()
	r, rok := right.decimalValue()
	if op == OpDiv && rok && r.magnitude == 0 {
		out.Kind, out.Truth = absInvalid, TruthInvalid
		return out
	}
	out.Kind, out.IsFloat = absNumber, true
	if lok && rok {
		if d, ok := decimalArithmetic(l, op, r); ok {
			out.RawHash, out.FoldHash = d.magnitude, decimalScaleTag|uint64(uint32(d.power))
			out.wide.negative = d.negative
			out.FloatVal = float64(d.magnitude) * math.Pow10(int(d.power))
			if d.negative {
				out.FloatVal = -out.FloatVal
			}
			out.Overflow = math.IsInf(out.FloatVal, 0) || out.FloatVal == 0 && d.magnitude != 0
			if out.Overflow {
				out.Truth = TruthOverflow
			}
			return out
		}
	}
	out.Truth, out.Overflow = TruthOverflow, true
	return out
}
