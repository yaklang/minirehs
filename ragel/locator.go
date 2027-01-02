package ragel

// LocatorFacts describes the path in the original spelling. A negative
// query or authority start means the corresponding part was absent.
type LocatorFacts struct {
	PathStart, PathEnd, QueryStart, AuthorityStart, AuthorityEnd int
	UserInfo, Found                                              bool
}

type locatorState struct {
	query, colon, end, user, path, hit int
	state, scheme                      uint16
	phase                              uint8
	eligible                           bool
}

func (u *locatorState) reset() {
	*u = locatorState{query: -1, colon: -1, end: -1, user: -1, path: -1, scheme: 1}
}

func (u *locatorState) put(p *RowPlan, i int, c byte) {
	x := p.locator
	if m := x.Literals; m != nil && i >= x.Skip && u.hit == 0 && (x.Limit == 0 || i < x.Limit) && (u.state != 0 || m.single < 0 || int(c) == m.single) {
		var lo, hi uint64
		u.state, lo, hi = m.Step(u.state, c)
		if lo|hi != 0 {
			u.hit = i + 1
		}
	}
	if u.query >= 0 {
		return
	}
	if c == '?' {
		u.query = i
		return
	}
	switch u.phase {
	case 0:
		if c == ':' && i > 0 {
			u.colon = i
			u.phase = 1
			if p.schemes != nil {
				u.eligible = p.schemes.out[u.scheme] != 0
			}
			return
		}
		if !isAlphaASCII(c) && (i == 0 || (c-'0' > 9 && c != '+' && c != '-' && c != '.')) {
			u.phase = 4
			return
		}
		if m := p.schemes; m != nil && u.scheme != 0 {
			u.scheme = m.next[int(u.scheme)*m.width+int(m.class[asciiLowerLUT[c]])]
		}
	case 1, 2:
		if c != '/' {
			u.phase = 4
			return
		}
		u.phase++
	case 3:
		if c == '/' {
			u.path = i
			u.phase = 5
		}
		if u.end < 0 {
			switch c {
			case '/', '#':
				u.end = i
			case '@':
				u.user = i
			}
		}
	}
}

func (u *locatorState) slice(start, end, limit int) LocatorFacts {
	n := end - start
	x := LocatorFacts{PathStart: start, PathEnd: end, QueryStart: -1, AuthorityStart: -1, AuthorityEnd: -1,
		Found: u.hit > 0 && u.hit <= n && (limit == 0 || n <= limit)}
	edge := n
	if u.query >= 0 && u.query < n {
		x.QueryStart = start + u.query + 1
		edge = u.query
		x.PathEnd = start + edge
	}
	if u.phase != 3 && u.phase != 5 || u.colon > edge-3 {
		return x
	}
	if u.path >= 0 && u.path < edge {
		x.PathStart += u.path
	} else {
		x.PathStart = start + u.colon + 1
		x.PathEnd = x.PathStart + 1
	}
	if u.eligible && n-u.colon > 3 {
		if u.end >= 0 && u.end < edge {
			edge = u.end
		}
		x.AuthorityStart = start + u.colon + 3
		x.AuthorityEnd = start + edge
		if u.user >= 0 && u.user < edge {
			x.AuthorityStart = start + u.user + 1
			x.UserInfo = true
		}
	}
	return x
}
