package ragel

// ListBoundary binds a list to a surrounding record. The framing byte is
// consumed by the list owner only. Repeated Tail bytes immediately before
// it are excluded from the returned record. Neither is a list separator.
type ListBoundary struct{ End, Tail byte }
type listBoundary struct {
	ListBoundary
	start, last, end int
	active, hit, nul bool
}

func (r *listBoundary) take(i int, c byte, trim bool) bool {
	if c == r.End {
		r.hit = true
		return true
	}
	if c != r.Tail {
		r.end = i + 1
	}
	if c == 0 {
		r.nul = true
	}
	if !trim {
		if r.start < 0 {
			r.start = i
		}
		r.last = i + 1
	}
	return false
}

type ListCursor struct {
	r     ListReader
	data  []byte
	frame listBoundary
}

func (p *ListProgram) Read(src []byte) ListCursor { return ListCursor{r: p.Reader(nil), data: src} }

func (c *ListCursor) Reset(p *ListProgram) { *c = ListCursor{r: p.Reader(nil)} }
func (c *ListCursor) Active() bool         { return c.frame.active }

// Attach hands the unconsumed suffix directly to the same reader that
// processes fragmented input. No end-of-record search precedes the list.
func (c *ListCursor) Attach(data []byte, b ListBoundary) bool {
	if c == nil || c.r.grammar == nil || c.frame.active || b.End == b.Tail {
		return false
	}
	c.r = c.r.grammar.Reader(nil)
	c.data = data
	c.frame = listBoundary{ListBoundary: b, start: -1, active: true}
	return true
}

func (c *ListCursor) Next(out *ListEvent, names *ListNames, extra bool) bool {
	var boundary *listBoundary
	if c.frame.active {
		boundary = &c.frame
	}
	_, ok := c.r.consume(c.data[c.r.pos:], true, extra, out, c.data, names, boundary)
	return ok
}

// Release seals an attached list even when the consumer stopped early.
// Offsets are relative to the input passed to Attach.
func (c *ListCursor) Release(src []byte) (lo, hi, end, next int, nul, terminated, ok bool) {
	if !c.frame.active || len(src) != len(c.data) || len(src) > 0 && &src[0] != &c.data[0] {
		return
	}
	if !c.r.done {
		var item ListEvent
		for c.Next(&item, nil, false) {
		}
	}
	f := c.frame
	next = c.r.pos
	if f.hit {
		next++
	}
	if f.start < 0 {
		f.start, f.last = f.end, f.end
	}
	c.Reset(c.r.grammar)
	return f.start, f.last, f.end, next, f.nul, f.hit, true
}
