package ragel

// LengthOperandSummary is the detached result of a typed member stream.
// Fields counts completed members on all levels. Opaque values do not
// contribute any speculative children.
type LengthOperandSummary struct {
	Bytes, Fields, Depth int
	Status               GrammarStatus
}

// LengthOperandPlan applies an existing LengthPlan to length-delimited
// members whose first byte belongs to a declared nested alphabet. A
// selected member must finish at its own boundary. An invalid child is
// never reinterpreted as a new top-level record.
type LengthOperandPlan struct {
	member *LengthPlan
	enter  [256]bool
	depth  int
}

func (p *LengthPlan) OperandSummary(enter [256]bool, depth int) (*LengthOperandPlan, error) {
	if p == nil || depth < 0 || depth > 64 || p.spec.Flagged {
		return nil, errGrammarLifecycle
	}
	return &LengthOperandPlan{member: p, enter: enter, depth: depth}, nil
}

// LengthOperandReader delegates all tags, integer widths, groups and
// truncation checks to LengthReader. A parent skips a committed child
// arithmetically. It never consumes the child's input again.
type LengthOperandReader struct {
	plan   *LengthOperandPlan
	levels [65]LengthReader
	end    [65]int
	level  int
	out    LengthOperandSummary
	done   bool
}

func (r *LengthOperandReader) Reset(p *LengthOperandPlan, width int) error {
	if p == nil || width < 0 {
		return errGrammarLifecycle
	}
	r.plan, r.level, r.done = p, 0, false
	r.end[0], r.out = width, LengthOperandSummary{}
	return r.levels[0].Reset(p.member, 0)
}
func (r *LengthOperandReader) Feed(src []byte, final bool) (int, error) {
	if r.done || r.plan == nil || len(src) > r.end[0]-r.out.Bytes {
		return 0, errGrammarLifecycle
	}
	var field LengthField
	n := 0
	for n < len(src) {
		l := &r.levels[r.level]
		end := r.end[r.level]
		step := 1
		if l.phase == lengthData {
			if l.remaining > end-l.pos {
				r.out.Status = Truncated | Partial
				break
			}
			if l.f.Code == LengthBlock && l.pos == l.f.Value && r.plan.enter[src[n]] {
				if r.level >= r.plan.depth {
					r.out.Status = Overflow
					break
				}
				r.level++
				r.out.Depth = max(r.out.Depth, r.level)
				r.end[r.level] = l.pos + l.remaining
				if err := r.levels[r.level].Reset(r.plan.member, l.pos); err != nil {
					return n, err
				}
				continue
			}
			step = min(l.remaining, len(src)-n)
		}
		k, emitted, err := l.Next(src[n:n+step], l.pos+step == end, &field)
		if err != nil {
			return n, err
		}
		if k == 0 {
			return n, errGrammarLifecycle
		}
		n += k
		r.out.Bytes += k
		if emitted {
			r.out.Fields++
		}
		if l.status != 0 {
			r.out.Status = l.status
			break
		}
		// The child has already consumed the opaque body. Commit its parent
		// event once and propagate a shared end boundary up the active stack.
		for l.done && r.level > 0 {
			r.level--
			l = &r.levels[r.level]
			if l.fields >= l.plan.spec.MaxFields {
				r.out.Status = Overflow
				break
			}
			l.pos += l.remaining
			l.remaining = 0
			l.fields++
			r.out.Fields++
			l.phase = lengthLead
			if l.pos == r.end[r.level] {
				_, _, err = l.Next(nil, true, &field)
				if err != nil {
					return n, err
				}
				if l.status != 0 {
					r.out.Status = l.status
					break
				}
			}
		}
		if r.out.Fields > r.plan.member.spec.MaxFields {
			r.out.Status |= Overflow
		}
		if r.out.Status != 0 {
			break
		}
	}
	if r.out.Status != 0 {
		r.done = true
		return n, nil
	}
	if final {
		r.done = true
		if r.out.Bytes != r.end[0] || r.level != 0 || !r.levels[0].done {
			r.out.Status = Partial | Truncated
		}
	}
	return n, nil
}
func (r *LengthOperandReader) Summary() LengthOperandSummary {
	v := r.out
	if !r.done {
		v.Status |= Partial
	}
	return v
}
