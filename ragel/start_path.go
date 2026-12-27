package ragel

import (
	"encoding/binary"
	"math/bits"
)

// PathPrefix shares an origin-form path between StartReader and PathReader.
// It holds a bounded number of resolved directories and a live path cursor,
// never request bytes. Reset once before reading a request. After the start
// line commits, pass its complete borrowed path to Next on every call.
// Segment offsets are relative to that path (StartLine.Start + PathStart).
type PathPrefix struct {
	reader      PathReader
	dirs        [4]PathSegment
	read, count int
}

func (p *PathPrefix) Reset(plan *PathPlan) error {
	if err := p.reader.Reset(plan, 0); err != nil {
		return err
	}
	p.read, p.count = 0, 0
	return nil
}

// Facts includes the consumed prefix, which can lead event delivery. It is
// complete after the last segment or an empty path has been delivered.
func (p *PathPrefix) Facts() PathFacts { return p.reader.Facts() }

// stage advances the live cursor and reports when the directory batch
// is full. Each directory is delivered before its slot can be reused.
func (p *PathPrefix) stage(c byte) bool {
	if p.reader.put(c, &p.dirs[p.count]) {
		p.count++
		return p.count == len(p.dirs)
	}
	return false
}

// Next yields one segment. More has the same meaning as in PathReader.Next.
// The suffix starts at the next unread byte, even if the last directory
// already consumed the first byte of the following segment.
func (p *PathPrefix) Next(path []byte, out *PathSegment) (bool, error) {
	if out == nil || p.reader.done || p.reader.plan == nil {
		return false, errGrammarLifecycle
	}
	n := p.reader.facts.Bytes
	if n > len(path) {
		return false, errGrammarOffset
	}
	if p.read == p.count && n < len(path) {
		p.read, p.count = 0, 0
		for _, c := range path[n:] {
			if p.stage(c) {
				break
			}
		}
		n = p.reader.facts.Bytes
	}
	if p.read < p.count {
		*out = p.dirs[p.read]
		p.read++
		return true, nil
	}
	_, ok, err := p.reader.Next(path[n:], true, out)
	return ok, err
}

// NextPath is Next with an optional path projection. The same prefix must
// be supplied for each chunk of a line. Only bytes guaranteed to be part
// of the final path may enter the cursor. When the directory buffer fills,
// continue framing the target and defer the remaining segments to Next.
// An absolute URI is left to the regular grammar to resolve the authority.
func (r *StartReader) NextPath(b []byte, final bool, out *StartLine, path *PathPrefix) (used int, ok bool, err error) {
	if path == nil || r.response {
		if path != nil && path.reader.plan != nil {
			*path = PathPrefix{}
		}
		return r.Next(b, final, out)
	}
	if r.plan == nil || out == nil || r.done || path.reader.plan == nil || path.reader.done || path.read != 0 {
		return 0, false, errGrammarLifecycle
	}
	if len(b) > startUnset-r.event.Start-r.n-r.cr {
		return 0, false, errGrammarOffset
	}
	i := r.projectPath(b, path)
	if i == len(b) && !final {
		return i, false, nil
	}
	if path.reader.facts.Bytes > 0 && r.cr == 0 && r.event.Primary.End == startUnset && r.event.Record.End == startUnset {
		if path.count == len(path.dirs) || r.uri.query >= 0 || i < len(b) && b[i] == '?' {
			i += r.targetTail(b[i:])
		}
		if n := r.endOrigin(b[i:]); n != 0 {
			*out = r.event
			return i + n, true, nil
		}
	}
	used, ok, err = r.Next(b[i:], final, out)
	return i + used, ok, err
}

func (r *StartReader) projectPath(b []byte, path *PathPrefix) int {
	a := &r.event.Primary
	if r.cr != 0 || a.End != startUnset || r.event.Record.End != startUnset || path.count == len(path.dirs) {
		return 0
	}
	i := 0
	if r.n == 0 && len(b) >= 8 {
		word := binary.LittleEndian.Uint64(b)
		stop := (word - 0x2121212121212121) &^ word & 0x8080808080808080
		n := bits.TrailingZeros64(stop) >> 3
		if n > 0 && n < 8 && byte(word>>(8*n)) == ' ' {
			// A nonempty method closed by SP cannot be part of the
			// target. Skip tentative URI work that SP would discard.
			for j := 0; j < n; j++ {
				r.methodByte(j, byte(word))
				word >>= 8
			}
			r.finishMethod(n)
			i = n + 1
			r.n = i
		}
	}
	for i < len(b) && (a.HeadEnd == startUnset || r.n == a.Start && b[i] == ' ') {
		c := b[i]
		if c == '\r' || c == '\n' {
			return i
		}
		r.consume(c)
		i++
	}
	if i == len(b) || a.HeadEnd == 0 || r.event.Record.End != startUnset || r.n-a.Start != path.reader.facts.Bytes {
		return i
	}
	if r.n == a.Start {
		if b[i] != '/' {
			return i
		}
		// The first slash rules out an authority and closes any method
		// delimiter. Keep the ordinary cursor's marker and target state.
		r.consume('/')
		path.reader.put('/', nil)
		i++
	}
	m := r.originTarget()
	fused := path.reader.plan.fusedOrigin && (m == nil || m.single >= 0)
	lead := -1
	if m != nil {
		lead = m.single
	}
	for i < len(b) {
		if fused && len(b)-i >= 3 && path.reader.have && path.reader.gap == 0 && b[i] != '/' && (m == nil || r.uri.state == 0) {
			n := path.reader.extendOrigin(b[i:], lead)
			r.n += n
			i += n
			if i == len(b) {
				break
			}
		}
		c := b[i]
		if c <= ' ' || c == '?' {
			break
		}
		// The two column views cannot change on these bytes. Only a
		// live literal or a possible initial byte needs the target DFA.
		if m != nil && (r.uri.state != 0 || m.single < 0 || int(c) == m.single) {
			r.uri.push(r.plan, r.n-a.Start, c)
			m = r.originTarget()
		}
		r.n++
		i++
		if path.stage(c) {
			break
		}
	}
	return i
}

// Once the first hit is known, or the observation window is closed,
// a partially matched target must not keep the literal machine active.
func (r *StartReader) originTarget() *LiteralMask {
	p := r.plan
	if r.uri.hit != 0 || p.limit != 0 && r.n-r.event.Primary.Start >= p.limit {
		return nil
	}
	return p.target
}

// After a query delimiter or a full directory batch only the first '?',
// the live target literal and column boundaries still matter for framing.
// The opening slash has already ruled out an authority.
func (r *StartReader) targetTail(b []byte) int {
	m := r.originTarget()
	i := 0
	for i < len(b) {
		if len(b)-i >= 8 && (m == nil || m.single >= 0 && r.uri.state == 0) {
			x := binary.LittleEndian.Uint64(b[i:])
			stop := (x - 0x2121212121212121) &^ x & 0x8080808080808080
			if r.uri.query < 0 {
				stop |= firstColumnMask(x ^ ('?' * 0x0101010101010101))
			}
			if m != nil {
				stop |= firstColumnMask(x ^ uint64(m.single)*0x0101010101010101)
			}
			n := bits.TrailingZeros64(stop) >> 3
			r.n += n
			i += n
			if n == 8 {
				continue
			}
		}
		c := b[i]
		if c <= ' ' {
			break
		}
		firstQuery := c == '?' && r.uri.query < 0
		if firstQuery || m != nil && (r.uri.state != 0 || m.single < 0 || int(c) == m.single) {
			r.uri.push(r.plan, r.n-r.event.Primary.Start, c)
			m = r.originTarget()
		}
		r.n++
		i++
	}
	return i
}

// Collapse the fixed SP HTTP/1.x line ending only after both column
// grammars have consumed an origin-form target. No byte beyond that
// target can affect its clipped literal, query or authority projections.
// Split, incomplete or noncanonical endings continue via StartReader.Next.
func (r *StartReader) endOrigin(b []byte) int {
	const head = " HTTP/1."
	if len(b) < 10 || string(b[:8]) != head || b[8] != '0' && b[8] != '1' {
		return 0
	}
	if b[9] == '\r' && len(b) > 10 && b[10] == '\n' {
		r.cr = 1
	} else if b[9] != '\n' {
		return 0
	}
	e := &r.event
	e.Primary.separator(r.n, startUnset)
	e.Record.separator(r.n, startUnset)
	r.marker = r.n
	copy(r.recordVer[:], b[1:9])
	copy(r.primaryVer[:], b[6:9])
	r.n += 9
	e.Terminated = true
	r.finish()
	return 10 + r.cr
}

// SplitStartPath is SplitStart with a caller-owned path cursor. It has the
// same borrowed line, remaining header bytes and HTTPHead initialization.
// Responses and a nil path plan disable projection and clear any prior cursor.
func (h *HTTPHead) SplitStartPath(p *HTTPPlan, data []byte, out *StartLine, plan *PathPlan, path *PathPrefix) (line, rest []byte) {
	if path == nil || plan == nil || p.response {
		if path != nil {
			*path = PathPrefix{}
		}
		return h.SplitStart(p, data, out)
	}
	var r StartReader
	_ = r.Reset(p.start, 0, false)
	_ = path.Reset(plan)
	_, _, _ = r.NextPath(data, true, out, path)
	if out.Terminated {
		rest = data[out.Next:]
	}
	h.begin(p, out, len(data))
	return data[:out.End], rest
}
