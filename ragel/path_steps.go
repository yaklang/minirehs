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
