package ragel

// OperandLiteralSpec declares a bounded expression with literal fragments,
// exact local references, an assignment and an invocation delimiter. No
// substitution is performed on the input. Values cannot leave a field.
type OperandLiteralSpec struct {
	Variable, Assign, Concatenate, Terminator Role
	Limit, MaxTerms                           int
}

// OperandConstant is only emitted for a call whose target was computed
// from at least two terms. Neither input nor single literals are returned.
type OperandConstant struct {
	Value         string
	Class         Role
	Target, Close int
}
type operandLiteral struct {
	data     [16]byte
	n, terms int
}

func (x *operandEvents) bindConstants(p *OperandSummaryPlan) {
	decl := p.literal
	a := x.out.Tokens[:x.out.Count]
	var values [MaxOperandEvents + 1]operandLiteral
	// Ignore delimited comments in the grammar, preserving source offsets.
	var index [MaxOperandEvents]int
	n := 0
	for i, t := range a {
		if !t.Comment {
			index[n] = i
			n++
		}
	}
	token := func(i int) OperandAtom {
		if i < 0 || i >= n {
			return OperandAtom{}
		}
		return a[index[i]]
	}
	adjacent := func(i int) bool { return i+1 < n && token(i).End == token(i+1).Start }
	for i := 0; i+2 < n; {
		if token(i).Role != decl.Variable {
			i++
			continue
		}
		if !adjacent(i) || token(i+1).Identity == 0 || !token(i+1).Unedited {
			return
		}
		id := token(i + 1).Identity
		switch token(i + 2).Role {
		case decl.Assign:
			i += 3
			var v operandLiteral
			for i < n {
				var value operandLiteral
				switch start := token(i); start.Role {
				case decl.Variable:
					if !adjacent(i) || !token(i+1).Unedited {
						return
					}
					value = values[token(i+1).Identity]
					i += 2
				case '\'', '"':
					if i+2 >= n || token(i+2).Role != start.Role || !adjacent(i) || !adjacent(i+1) || !token(i+1).Unedited {
						return
					}
					k := x.keys[index[i+1]]
					if int(k.n) > decl.Limit {
						return
					}
					value.n = int(k.n)
					copy(value.data[:], k.letters[:k.n])
					i += 3
				default:
					return
				}
				if value.n == 0 || v.terms >= decl.MaxTerms || v.n+value.n > decl.Limit {
					return
				}
				copy(v.data[v.n:], value.data[:value.n])
				v.n += value.n
				v.terms++
				if token(i).Role != decl.Concatenate {
					break
				}
				i++
			}
			if i >= n || token(i).Role != decl.Terminator {
				return
			}
			values[id] = v
			i++
		case '(':
			v := values[id]
			if v.terms < 2 || token(i+2).Mate == 0 {
				return
			}
			b := v.data[:v.n]
			x.out.Folded = OperandConstant{Value: string(b), Class: p.words[operandWord(b, true)], Target: index[i], Close: int(token(i+2).Mate) - 1}
			return
		default:
			return
		}
	}
}
