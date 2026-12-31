package ragel

// ContinuedLinePlan joins physical records with a fixed two-byte terminator
// when the next record starts with a declared continuation symbol.
type ContinuedLinePlan struct {
	end  [2]byte
	join [256]bool
	pad  byte
}

// CompileContinuedLine makes the separator and continuation alphabet explicit.
func CompileContinuedLine(end [2]byte, continuation string, pad byte) (*ContinuedLinePlan, error) {
	if end[0] == end[1] || len(continuation) == 0 || end[0] == pad || end[1] == pad {
		return nil, errGrammarLifecycle
	}
	p := ContinuedLinePlan{end: end, pad: pad}
	for i := 0; i < len(continuation); i++ {
		p.join[continuation[i]] = true
	}
	if p.join[end[0]] || p.join[end[1]] {
		return nil, errGrammarLifecycle
	}
	return &p, nil
}

type ContinuedLineFacts struct {
	End, Next, Joins int
	Status           GrammarStatus
}

func (p *ContinuedLinePlan) Continuation(next []byte) bool { return len(next) > 0 && p.join[next[0]] }

// Read commits a width-preserving spelling. A nil destination selects only
// boundaries. The terminal separator is consumed but is never copied.
// A nonzero status invalidates the entire output including any prefix.
func (p *ContinuedLinePlan) Read(b, dst []byte, limit int) (o ContinuedLineFacts) {
	if limit < 0 {
		o.Status = Invalid
		return
	}
	for i := 0; i < len(b); {
		if i > limit {
			o.Status = Overflow
			return
		}
		v := b[i]
		if v == p.end[0] {
			if len(b)-i < 2 {
				o.Status = Partial
				return
			}
			if b[i+1] != p.end[1] {
				o.Status = Invalid
				return
			}
			if !p.Continuation(b[i+2:]) {
				o.End, o.Next = i, i+2
				return
			}
			if limit-i < 2 || dst != nil && len(dst)-i < 2 {
				o.Status = Overflow
				return
			}
			if dst != nil {
				dst[i], dst[i+1] = p.pad, p.pad
			}
			o.Joins++
			i += 2
			continue
		}
		if v == p.end[1] {
			o.Status = Invalid
			return
		}
		if i == limit || dst != nil && i >= len(dst) {
			o.Status = Overflow
			return
		}
		if dst != nil {
			dst[i] = v
		}
		i++
	}
	o.Status = Partial
	return
}
