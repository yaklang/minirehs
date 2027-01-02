package ragel

// RecordHTTPCapture is a protocol view of a request log. End excludes
// trailing ASCII whitespace. Its field table is shared with the raw
// request, except for at most one terminal line with a different closure.
// Use Line to select the right spelling. Member spans exclude padding
// and are identical in both views of a common field.
type RecordHTTPCapture struct {
	RecordHTTPFacts
	End       int
	last      RecordHTTPLine
	alternate bool
}

// Line returns a borrowed, read-only field of this capture. Pass the
// same table used for ReadCapture. Out-of-range indices return nil.
func (c *RecordHTTPCapture) Line(lines []RecordHTTPLine, i int) *RecordHTTPLine {
	if i < 0 || i >= c.Lines || i >= len(lines) {
		return nil
	}
	if c.alternate && i == c.Lines-1 {
		return &c.last
	}
	return &lines[i]
}

// freezeRequest is called only when the physical line has committed.
// Later capture fields cannot change the request's last pseudo target,
// field count or body offset.
func (r *RecordHTTPReader) freezeRequest(out *recordTables) {
	f := &out.request.f.RecordHTTPFacts
	*f = r.f
	f.Separated = true
	f.HeadEnd, f.BodyStart = r.lfPos, f.Next
	if r.cr > 0 {
		f.HeadEnd--
	}
	if !r.nextCR {
		f.BareBreak = true
		f.Status |= Invalid | Recovered
	}
	out.request = nil
}

// Finalize just the pending field on a by-value checkpoint. The cursor
// still owns the live field, so it can consume the suffix normally. No
// input prefix, output table or unbounded pending text is copied.
func (r *RecordHTTPReader) closeCapture(out *recordTables, sep bool) {
	s := *r
	terminal := *out
	terminal.request = nil
	if sep {
		s.commit(&terminal, s.lfPos-1, true, true)
		s.separate(s.lfPos - 1)
	} else {
		s.commit(&terminal, s.f.Next, false, false)
		s.f.HeadEnd, s.f.BodyStart = s.f.Next, s.f.Next
		s.f.Status |= Partial
	}
	c := out.capture
	c.RecordHTTPFacts = s.f
	if s.f.Lines > r.f.Lines {
		c.last = out.lines[r.f.Lines]
		c.alternate = true
	}
}

// ReadCapture uses a single physical cursor for two profiles of the
// same zero-based input. The request sees src verbatim. The capture
// sees src[:capture.End] with the RecordHTTPPlan separator precedence.
// Leading padding, if any, belongs to BOTH views. A selected request-only
// plan cannot supply the capture vocabulary. Use the full parent plan.
// Both output tables are borrowed for this call only.
func (p *RequestRecordPlan) ReadCapture(src []byte, mode RequestRecordMode, lines []RecordHTTPLine, members []RecordHTTPMember) (RequestRecordFacts, RecordHTTPCapture) {
	if p == nil || p.records == nil || p.selected || mode > RequestFields {
		f := RecordHTTPFacts{Status: Invalid}
		return RequestRecordFacts{RecordHTTPFacts: f, Query: -1, Version: -1}, RecordHTTPCapture{RecordHTTPFacts: f}
	}
	end := len(src)
	for end > 0 && recordHTTPSpace(src[end-1]) {
		end--
	}
	c := RecordHTTPCapture{End: end}
	out := recordTables{lines: lines, members: members, capture: &c}
	var r RecordHTTPReader
	var x requestRecordState
	x.reset(p, 0, mode)
	_ = r.Reset(p.records, 0, false, nil, nil)
	out.request = &x
	_, _ = r.feed(src[:end], end == len(src), &out)
	switch {
	case x.f.Separated:
		// An earlier blank was provisional for capture only.
		if !r.done {
			_, _ = r.feed(nil, true, &out)
		}
		c.RecordHTTPFacts = r.f
	case r.done:
		x.f.RecordHTTPFacts = r.f
		if !c.Separated {
			c.RecordHTTPFacts = r.f
		}
	default:
		// The protocol view ended before the raw request. The
		// unconsumed suffix can contain only whitespace and framing.
		r.closeCapture(&out, false)
		out.capture = nil
		_, _ = r.feed(src[end:], true, &out)
		x.f.RecordHTTPFacts = r.f
	}
	x.f.Headers = min(x.f.Headers, x.f.Lines)
	return x.f, c
}
