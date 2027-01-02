package ragel

// RecordBoundaryFacts projects the positions of a captured delimiter
// spelling. Unlike MultipartReader this view folds ASCII and is not
// line-anchored. It cannot verify a part. First is the first "--name",
// CloseEnd ends the first "--name--", and AfterEnd ends the first
// subsequent marker entirely inside the trimmed epilogue. All positions
// are absolute. A missing position is -1.
type RecordBoundaryFacts struct {
	First, CloseEnd, AfterEnd, Next int
	Status                          GrammarStatus
}

// RecordBoundaryReader consumes a single raw capture in arbitrary fragments.
type RecordBoundaryReader struct {
	f                         RecordBoundaryFacts
	pattern                   [MaxMultipartBoundary + 2]byte
	fail                      [MaxMultipartBoundary + 2]uint16
	n, state, last, prevMatch int
	prevDash, done            bool
}

// Reset compiles a bounded per-message literal using prefix links. A
// long run of repeated prefix bytes needs no unbounded lookbehind.
func (r *RecordBoundaryReader) Reset(p *MultipartPlan, base int, boundary []byte) error {
	if p == nil || len(boundary) == 0 || len(boundary) > p.maxBoundary {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	r.f = RecordBoundaryFacts{First: -1, CloseEnd: -1, AfterEnd: -1, Next: base}
	r.n, r.state, r.last, r.prevMatch = len(boundary)+2, 0, base, -1
	r.done, r.prevDash = false, false
	r.pattern[0], r.pattern[1], r.fail[0] = '-', '-', 0
	for i := 1; i < r.n; i++ {
		if i > 1 {
			r.pattern[i] = asciiLowerLUT[boundary[i-2]]
		}
		r.fail[i] = uint16(r.advance(int(r.fail[i-1]), r.pattern[i]))
	}
	return nil
}

func (r *RecordBoundaryReader) advance(k int, c byte) int {
	for k > 0 && r.pattern[k] != c {
		k = int(r.fail[k-1])
	}
	if r.pattern[k] == c {
		k++
	}
	return k
}

func (r *RecordBoundaryReader) Done() bool { return r.done }

func (r *RecordBoundaryReader) Status() GrammarStatus { return r.Facts().Status }

func (r *RecordBoundaryReader) Facts() RecordBoundaryFacts {
	f := r.f
	if !r.done && r.n != 0 {
		f.Status |= Partial
		if r.state != 0 || r.prevDash {
			f.Status |= Pending
		}
	}
	if f.AfterEnd > r.last {
		f.AfterEnd = -1
	}
	return f
}

func (r *RecordBoundaryReader) Feed(src []byte, final bool) error {
	if r.n == 0 || r.done {
		return errGrammarLifecycle
	}
	if len(src) > startUnset-r.f.Next {
		return errGrammarOffset
	}
	for _, c := range src {
		f := &r.f
		pos := f.Next
		f.Next++
		if !recordHTTPSpace(c) {
			r.last = f.Next
		}
		if f.AfterEnd >= 0 {
			continue
		}
		if f.CloseEnd < 0 {
			if c == '-' && r.prevDash {
				f.CloseEnd = f.Next
				r.state, r.prevDash = 0, false
				continue
			}
			r.prevDash = c == '-' && r.prevMatch == pos
		}
		r.state = r.advance(r.state, asciiLowerLUT[c])
		if r.state == r.n {
			if f.First < 0 {
				f.First = f.Next - r.n
			}
			if f.CloseEnd >= 0 {
				f.AfterEnd = f.Next
			}
			r.prevMatch = f.Next
			r.state = int(r.fail[r.n-1])
		}
	}
	r.done = final
	return nil
}
