package ragel

// A byte of a path has one interpretation shared by the segment
// projection and the wire projection. The two UUID bits reject the byte at
// a digit or separator position, respectively.
type pathByte struct {
	uuid                        byte
	tags                        uint16
	sextet, count, symbol, word byte
}

const pathDashPositions = uint64(1<<8 | 1<<13 | 1<<18 | 1<<23)

func (p *PathPlan) compileSteps(tags *[256]uint16, count byte) {
	for i, tag := range tags {
		c := byte(i)
		t := pathByte{tags: tag, sextet: pathSextet(c)}
		if p.uuid {
			switch {
			case isHexByte(c):
				t.uuid = 2
			case c == '-':
				t.uuid = 1
			default:
				t.uuid = 3
			}
		}
		if c == count {
			t.count = 1
		}
		if p.mask != nil {
			t.symbol = p.mask.alpha[c]
		}
		if p.words != nil {
			t.word = p.words.alpha[c]
		}
		p.table[i] = t
	}
}

type pathSpelling struct {
	b64              uint64
	pad, invalidUUID byte
	bad64            bool
}

// Only segments of length 36 can commit a UUID, so shifts past the
// 36th segment byte cannot affect a decision.
func (a *pathSpelling) advanceShape(t pathByte, c byte, i int) {
	a.invalidUUID |= t.uuid >> (pathDashPositions >> (i & 63) & 1) & 1
	if !a.bad64 {
		switch {
		case c == '=':
			a.pad++
			a.bad64 = a.pad > 2
		case a.pad != 0 || t.sextet == 255:
			a.bad64 = true
		case i < 8:
			a.b64 = a.b64<<6 | uint64(t.sextet)
		}
	}
}

// The prefix's first eight valid sextets form exactly six bytes.
// Packing them into a register avoids four different stores per group.
func printablePathHead(head uint64) bool {
	return printablePrefix([]byte{byte(head >> 40), byte(head >> 32), byte(head >> 24), byte(head >> 16), byte(head >> 8), byte(head)})
}

// extendOrigin advances a nonempty segment in a compiled anchored
// vocabulary. Stop before a possible framing event or target match.
// Positions relative to the path, its segment and the request line stay
// separate, including when a word was started by an earlier input chunk.
func (pr *PathReader) extendOrigin(data []byte, lead int) int {
	p := pr.plan
	f, a := &pr.facts, &pr.part
	e := &a.e
	i0 := pr.start + f.Bytes - e.Start
	limit := p.window - f.Bytes
	m, w := p.mask, p.words
	ac, node := int(pr.ac), int(a.node)
	var prefixes, seen, last uint64
	var tags uint16
	var count int
	shape := a.pathSpelling
	n := 0
	for ; n < len(data); n++ {
		c := data[n]
		if c <= ' ' || c == '/' || c == '?' || int(c) == lead {
			break
		}
		t := &p.table[c]
		ac = int(m.trans[ac|int(t.symbol)])
		f.Mask[c>>6] |= 1 << (c & 63)
		last = m.output[ac>>(m.outputShift&literalShiftMask)][0]
		seen |= last
		if t.tags&p.trackTags != 0 {
			f.LastTagEnd = f.Bytes + n + 1
		}
		if n < limit {
			if last != 0 {
				f.WindowSeen |= last
				if last&p.counters[0] != 0 {
					f.Counts[0]++
				}
				if last&p.counters[1] != 0 {
					f.Counts[1]++
				}
			}
			f.WindowByte = c
			f.WindowLast = last
		}
		if node != 0 {
			node = int(w.next[node|int(t.word)])
			prefixes |= w.end[node>>w.shift].prefix
		}
		idx := i0 + n
		tags |= t.tags
		count += int(t.count)
		shape.advanceShape(*t, c, idx)
	}
	if n != 0 {
		pr.ac, a.node = uint16(ac), uint16(node)
		f.Seen |= seen
		f.Last = last
		f.Bytes += n
		f.Tags |= tags
		e.Tags |= tags
		e.Words |= prefixes
		e.Count += count
		e.Last = data[n-1]
		e.End += n
		a.pathSpelling = shape
	}
	return n
}
