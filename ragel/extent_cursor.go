package ragel

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
)

type extentCursor struct {
	plan                    *ExtentPlan
	opts                    ExtentOptions
	flags                   uint64
	facts                   ExtentFacts
	spans                   []ExtentSpan
	input, logical          []byte
	limit                   int
	transformed, processing bool
}

func (t *extentCursor) reset() {
	clear(t.input)
	clear(t.logical)
	*t = extentCursor{input: t.input[:0], logical: t.logical[:0], spans: t.spans[:0]}
}
func (t *extentCursor) begin(at int, flags uint64) {
	if t.plan == nil {
		return
	}
	if t.facts.Open {
		t.facts.Status |= Invalid
		return
	}
	s := &t.plan.spec
	f := &t.facts
	f.Open = true
	f.Start, f.End = at, at
	f.Segmented = s.Segmented != 0 && flags&s.Segmented == s.Segmented
	f.Trusted = t.opts.Decoded
	if !f.Trusted {
		for _, q := range s.Rules {
			if flags&q.Mask == q.Value {
				f.Codec = q.Codec
				break
			}
		}
	}
	t.flags = flags
	f.Declared = f.Codec
	t.limit = s.MaxOutput
	if t.opts.MaxOutput > 0 {
		t.limit = min(t.limit, t.opts.MaxOutput)
	}
	t.transformed = f.Segmented || f.Codec != ExtentIdentity
	if f.Codec == ExtentUnknown || f.Codec == ExtentConflict {
		f.Status = Invalid
	}
}
func (t *extentCursor) accepts(c *MachineCursor) bool {
	return t.transformed && !t.processing && !t.facts.Closed && (!t.facts.Segmented || c.counted && c.after != 0 && c.resume == 0)
}

// feedJoined drives only newly joined bytes through the already selected
// grammar. The framing counter and wire coordinate remain external to
// this column. No previous prefix is submitted between segments.
func (t *extentCursor) feedJoined(c *MachineCursor, start int) {
	if len(t.logical) == start {
		return
	}
	pos, remaining, resume, after, counted, done := c.pos, c.remaining, c.resume, c.after, c.counted, c.done
	c.pos, c.remaining, c.resume, c.after, c.counted, c.done = start, 0, 0, 0, false, false
	c.flow.origin = JoinedOrigin
	if t.facts.PlainMismatch && !t.facts.Segmented {
		c.pos += t.facts.Start
		c.flow.origin = PhysicalOrigin
	}
	if t.facts.Codec != ExtentIdentity {
		c.flow.origin = InflatedOrigin
	}
	t.processing = true
	n, err := c.feed(t.logical[start:], false)
	if err != nil || n != len(t.logical)-start {
		t.facts.Status |= Invalid | Partial
	}
	t.processing = false
	c.flow.origin = PhysicalOrigin
	c.pos, c.remaining, c.resume, c.after, c.counted, c.done = pos, remaining, resume, after, counted, done
}

func (t *extentCursor) capture(c *MachineCursor, data []byte) {
	f := &t.facts
	before := f.Input
	f.Input += len(data)
	f.End = c.pos + len(data)
	if f.Codec == ExtentConflict || f.Codec == ExtentUnknown && !t.opts.RestorePlain {
		return
	}
	room := t.limit
	if f.Codec != ExtentIdentity {
		room = t.plan.spec.MaxInput
	}
	n := min(len(data), max(0, room-before))
	if n != len(data) {
		f.Status |= Overflow
	}
	if n == 0 {
		return
	}
	if f.Segmented {
		k := len(t.spans)
		if k > 0 && t.spans[k-1].Start+t.spans[k-1].Bytes == c.pos {
			if t.spans[k-1].Bytes <= 4 && t.spans[k-1].Bytes+n > 4 {
				f.TinySegments--
			}
			t.spans[k-1].Bytes += n
		} else if k < t.plan.spec.MaxSegments {
			t.spans = append(t.spans, ExtentSpan{Start: c.pos, Offset: before, Bytes: n})
			f.Segments++
			if n <= 4 {
				f.TinySegments++
			}
		} else {
			f.MapLimited = true
		}
	}
	if f.Codec != ExtentIdentity {
		// A stream reader is pull-based. Stage only the bounded encoded
		// input and run one inflation on close, including checksum and
		// member validation. No lexical plan sees the encoded material.
		t.input = append(t.input, data[:n]...)
		return
	}
	t.logical = append(t.logical, data[:n]...)
	f.Output = len(t.logical)
	t.feedJoined(c, before)
}

func (t *extentCursor) expand() {
	f := &t.facts
	src := bytes.NewReader(t.input)
	var r io.ReadCloser
	var err error
	switch f.Codec {
	case ExtentGzip:
		r, err = gzip.NewReader(src)
	case ExtentDeflate:
		// The zlib header has a defined modulus and window constraint.
		// Decide once. An invalid trailer cannot trigger a raw retry.
		if len(t.input) >= 2 && t.input[0]&15 == 8 && t.input[0]>>4 <= 7 && (uint16(t.input[0])<<8|uint16(t.input[1]))%31 == 0 {
			r, err = zlib.NewReader(src)
		} else {
			r = flate.NewReader(src)
		}
	default:
		return
	}
	if err != nil {
		f.Status |= Invalid
		return
	}
	dst := bytes.NewBuffer(t.logical[:0])
	_, err = io.CopyN(dst, r, int64(t.limit)+1)
	closeErr := r.Close()
	t.logical = dst.Bytes()
	if len(t.logical) > t.limit {
		t.logical = t.logical[:t.limit]
		f.Status |= Overflow
	} else if err != io.EOF || closeErr != nil || src.Len() != 0 {
		f.Status |= Invalid
	}
	f.Output = len(t.logical)
}

// finish returns true if it closed a virtual column, in which case the
// enclosing cursor must not send a second EOF to the grammar.
func (t *extentCursor) finish(c *MachineCursor, short bool) bool {
	f := &t.facts
	if !f.Open || f.Closed || t.processing {
		return false
	}
	f.Closed, f.Short = true, short
	if !t.transformed {
		f.End = c.pos
		f.Input = max(0, f.End-f.Start)
		f.Output = f.Input
		return false
	}
	if f.Codec != ExtentIdentity {
		if !t.selectPlain() {
			t.expand()
		}
		t.feedJoined(c, 0)
	}
	pos := c.pos
	c.pos = f.Output
	t.processing = true
	c.flow.origin = JoinedOrigin
	if f.PlainMismatch && !f.Segmented {
		c.pos += f.Start
		c.flow.origin = PhysicalOrigin
	}
	if f.Codec != ExtentIdentity {
		c.flow.origin = InflatedOrigin
	}
	if short || f.Status != 0 {
		c.interrupted()
	} else {
		c.end()
	}
	c.flow.origin = PhysicalOrigin
	c.pos = pos
	t.processing = false
	return true
}

// PlainExtent is a bounded positive selector for a declared value that
// already has a different representation. It does not certify the
// contents. The selected grammar still validates every delivered byte.
type PlainExtent struct {
	Required uint64
	Start    string
}

// Inspect at most 16 octets after a bounded leading gap. This select
// happens before opening a decoder. Failed checksums never trigger
// another interpretation, and no bytes are re-fed on a parser error.
func (t *extentCursor) selectPlain() bool {
	f := &t.facts
	if f.Codec == ExtentConflict || f.Codec == ExtentUnknown && !t.opts.RestorePlain || len(t.input) == 0 {
		return false
	}
	head := t.input[:min(len(t.input), 48)]
	for len(head) > 0 && (head[0] == ' ' || head[0] == '\t' || head[0] == '\r' || head[0] == '\n') {
		head = head[1:]
	}
	for _, sel := range t.plan.spec.Plain {
		if t.flags&sel.Required != sel.Required || !bytes.HasPrefix(head, []byte(sel.Start)) {
			continue
		}
		f.Codec, f.PlainMismatch, f.RestoredPlain = ExtentIdentity, true, t.opts.RestorePlain
		f.Status &^= Invalid
		n := min(t.limit, len(t.input))
		if n != len(t.input) {
			f.Status |= Overflow
		}
		// Ownership transfers; the staging slice is no longer needed.
		t.logical, t.input = t.input[:n], t.logical[:0]
		f.Output = n
		return true
	}
	return false
}
