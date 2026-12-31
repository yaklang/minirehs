package ragel

import "errors"

// ReadPrefixedRecord consumes exactly one prefix and then the property
// section. The supplied prefix grammar owns the first terminator. A dead
// transition never restarts either grammar and no body bytes are retained.
// The prefix output replaces, rather than supplements, row recognition.
func (p *RecordHTTPPlan) ReadPrefixedRecord(src []byte, prefix *ASCIIClassifier, fields []RecordHTTPLine, members []RecordHTTPMember) (classes uint64, head RecordHTTPFacts) {
	if p == nil || prefix == nil || len(prefix.next) < 2 || prefix.output[1] != 0 || !p.strict {
		head.Status = Invalid
		return
	}
	state := uint16(1)
	for i, b := range src {
		state = prefix.next[state][b]
		if state == 0 {
			head.Status = Invalid
			head.Next = i + 1
			return
		}
		if tag := prefix.output[state]; tag != 0 {
			offset := i + 1
			var r RecordHTTPReader
			if r.Reset(p, offset, false, fields, members) != nil {
				head.Status = Invalid
				return
			}
			r.first = false
			if _, err := r.Feed(src[offset:], true); err != nil {
				head.Status = Invalid
				return
			}
			head = r.Facts()
			head.HasStart = true
			head.First.Next = offset
			head.First.Terminated = true
			return tag, head
		}
	}
	head.Status = Partial
	head.Next = len(src)
	return
}

// WithParameterSpelling joins one additional value subscriber to an
// existing multipart declaration. No extra header or parameter pass is
// required. Refuse to overwrite an existing subscriber.
func (p *MultipartPlan) WithParameterSpelling(header, parameter Role, spelling *SpellingPlan) (*MultipartPlan, error) {
	if p == nil || spelling == nil {
		return nil, errors.New("ragel: missing value spelling plan")
	}
	q := *p
	q.fields = append([]multipartFieldPlan(nil), p.fields...)
	found := false
	for i, f := range p.fields {
		if f.params == nil || p.headers.fields[i].Role != header {
			continue
		}
		m := *f.params
		m.entries = append([]MIMEKey(nil), f.params.entries...)
		for k := 1; k < len(m.entries); k++ {
			item := &m.entries[k]
			if item.Role != parameter {
				continue
			}
			if item.ValueSpelling != nil {
				return nil, errors.New("ragel: parameter already subscribed")
			}
			item.ValueSpelling = spelling
			found = true
		}
		q.fields[i].params = &m
	}
	if !found {
		return nil, errors.New("ragel: unknown parameter role")
	}
	return &q, nil
}

// ReadFramed reads one contiguous frame after Reset. Its result records
// whether the initial and final delimiter lines ended in CRLF without
// padding. The checkpoints use committed line offsets, so a padding byte
// followed by LF cannot masquerade as CRLF. Irregular frames still emit
// the usual multipart events and retain all recovery and budget flags.
func (r *MultipartReader) ReadFramed(src []byte, sink MultipartSink) (bool, error) {
	if r.plan == nil || r.pos != r.primary.facts.Start || r.done {
		return false, errGrammarLifecycle
	}
	start, width := r.pos, r.primary.length
	first := min(width+2, len(src))
	if err := r.Feed(src[:first], false, sink); err != nil {
		return false, err
	}
	opening := r.primary.facts.Opened && !r.primary.facts.Closed && r.primary.facts.First == start &&
		r.previous-start == width && r.line-r.previous == 2
	if err := r.Feed(src[first:], true, sink); err != nil {
		return false, err
	}
	f := r.primary.facts
	return opening && f.Closed && f.CloseEnd == r.pos && r.pos-r.previous == 2 && r.previous-r.primary.part.BoundaryStart == width+2, nil
}

// OperandWidth reports just the size domain of this compiled selection.
// A domain match does not imply a decoder trigger, a committed observation,
// or a positive term. All three are separate questions for the consumer.
func (s *OctetSelection) OperandWidth(trimmed int) bool {
	return s != nil && s.plan != nil && trimmed >= s.min && trimmed <= s.max
}
