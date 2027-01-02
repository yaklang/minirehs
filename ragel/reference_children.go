package ragel

// domainRun keeps suffix hashes of the last three labels. This is enough
// to distinguish the ordinary two-label suffix and the short-label case.
// No candidate domain is re-tokenized at a delimiter.
type domainRun struct {
	hash                      [3]uint64
	n, part, previous, labels int
	bad, other, ended         bool
}

func (r *domainRun) push(b byte, stop bool) {
	if r.bad || r.ended {
		return
	}
	if stop && (b == '/' || b == '\\' || b == '?' || b == '#') {
		r.ended = true
		return
	}
	if r.n == 253 {
		r.bad = true
		return
	}
	const offset = 14695981039346656037
	if r.n == 0 {
		r.hash[0] = offset
	}
	r.n++
	if b == '.' {
		if r.part == 0 {
			r.bad = true
			return
		}
		r.previous = r.part
		r.part = 0
		r.labels++
		r.other = false
		r.hash = [3]uint64{offset, r.hash[0], r.hash[1]}
	} else {
		if !isAlphaASCII(b) {
			if (b < '0' || b > '9') && (b != '-' || r.part == 0) {
				r.bad = true
				return
			}
			r.other = true
		}
		r.part++
	}
	x := uint64(asciiLowerLUT[b])
	for j := 0; j <= min(r.labels, 2); j++ {
		if j == 0 && b == '.' {
			continue
		}
		r.hash[j] = (r.hash[j] ^ x) * 1099511628211
	}
}

func (r *domainRun) domain() uint64 {
	if r.bad || r.n < 4 || r.part < 2 || r.other || r.labels == 0 {
		return 0
	}
	at := 1
	if r.part == 2 && r.previous <= 3 && r.labels > 1 {
		at = 2
	}
	return max(1, r.hash[at])
}

type layoutPath struct {
	count                               int
	prefix, direct, first, term         uint16
	second                              byte
	domain, at                          domainRun
	atOpen, atDead, forQuery, firstDone bool
}

func (d *referenceLayoutState) tail(p *ReferenceLayoutSpec, f *ReferenceFacts, i int, b byte) {
	l, z := &d.path, &d.fields
	j := l.count
	l.count++
	if j == 0 {
		z.TailFirst = b
		if f.Relative || f.Scheme != 0 {
			d.head.children = true
			d.children.reset(false)
		}
	} else if j == 1 {
		l.second = b
	}
	if d.head.children && !d.children.local {
		d.children.feed(p, b)
	}
	if l.prefix != 0 {
		l.prefix = p.PathPrefix.next[l.prefix][b]
		z.Path |= p.PathPrefix.output[l.prefix]
	}
	if !l.firstDone && j > 0 && z.TailFirst == '/' {
		if b == '/' || b == '?' || b == '#' {
			l.firstDone = true
		} else if l.first != 0 {
			l.first = p.Segment.next[l.first][b]
			z.Segment = p.Segment.output[l.first]
		}
	}
	switch z.TailFirst {
	case '#':
		if j > 0 {
			l.domain.push(b, false)
		}
	case '?':
		if l.forQuery {
			l.domain.push(b, false)
		} else if j >= 2 && j <= 4 && b == '=' && f.Tail.Equal == j {
			l.forQuery = true
		}
	case '/':
		if l.second == '/' && j >= 2 {
			l.domain.push(b, true)
		}
	}
	if !l.atDead {
		if l.atOpen {
			l.at.push(b, true)
		} else if b == '@' && j > 0 && (z.TailFirst != '/' || l.second == '\\') {
			l.atOpen = true
		} else if b != '#' && b != '/' && b != '\\' {
			l.atDead = true
		}
	}
}

func (l *layoutPath) finish(p *ReferenceLayoutSpec, z *ReferenceSections) {
	f := &z.Facts
	if f.Status != 0 || f.Dirty {
		return
	}
	z.AtDomain = l.atOpen && l.at.domain() != 0
	if f.Relative {
		return
	}
	switch z.TailFirst {
	case '#':
		if l.count > 4 {
			z.FragmentDomain = l.domain.domain()
		}
	case '?':
		if l.count > 6 && l.forQuery && f.Tail.Amp < 0 {
			z.QueryDomain = l.domain.domain()
		}
	case '/':
		if l.count > 4 && l.second == '/' {
			z.DoubleDomain = l.domain.domain()
		}
	}
}

// referenceAtom is entered only after an admissible path/key boundary
// or a view divergence. Child readers never recursively spawn more readers.
type referenceAtom struct {
	token              referenceToken
	n                  int
	head               uint16
	pre, except, delim bool
	bare               domainRun
	stage              uint8
}

func (a *referenceAtom) start(p *ReferenceLayoutSpec) {
	a.token.reset(p.Reference)
	a.n, a.head = 0, 1
	a.pre, a.except, a.delim = false, false, false
	a.stage = 0
}
func (a *referenceAtom) copyFrom(src *referenceAtom) {
	*a = *src
	a.token.reader.capture = &a.token.word
}
func (a *referenceAtom) push(p *ReferenceLayoutSpec, b byte) {
	i := a.n
	a.n++
	if a.head != 0 {
		a.head = p.Prefix.next[a.head][b]
		a.pre = a.pre || p.Prefix.output[a.head]&p.ChildPrefixes != 0
	}
	if b == '/' || b == '\\' || b == ':' {
		a.delim = true
	}
	switch a.stage {
	case 0:
		if i == 0 && b == '\\' {
			a.stage = 1
			a.bare = domainRun{}
		} else if i == 0 && isAlphaASCII(b) {
			a.stage = 2
		} else {
			a.stage = 5
		}
	case 1:
		a.stage = 4
		if b != '/' && b != '\\' {
			a.bare.push(b, true)
		}
	case 2:
		if b == ':' {
			a.stage = 3
		} else {
			a.stage = 5
		}
	case 3:
		if b == '\\' {
			a.stage = 4
			a.bare = domainRun{}
		} else {
			a.stage = 5
		}
	case 4:
		a.bare.push(b, true)
	}
	if a.token.reader.phase != referenceStop {
		a.token.push(b)
	}
}
func (a *referenceAtom) finish() (v ReferenceNode) {
	if a.n < 6 {
		return
	}
	v.Excluded = a.except
	v.Prefix = a.pre && a.n >= 8
	if a.stage == 4 {
		v.BareDomain = a.bare.domain()
	}
	if !a.delim {
		return
	}
	a.token.complete(&v)
	return
}
func (t *referenceToken) complete(v *ReferenceNode) {
	r := &t.reader
	r.Feed(nil, true)
	f := &r.f
	if f.Status != 0 || f.Dirty || f.Start < 0 || f.End <= f.Start || f.End-f.Start > r.plan.maxAuth {
		return
	}
	host := t.word[max(0, f.At+1-f.Start) : f.End-f.Start]
	v.IP = classifyIPAuthorityBytes(host)
	if !f.Host.Qualified && !v.IP.Valid {
		return
	}
	v.HostHash, v.DomainHash = fnv1aHostDomainHashes(host)
	v.Qualified, v.Relative, v.Scheme = f.Host.Qualified, f.Relative, f.Scheme
	v.Count, v.Changed, v.Upper, v.Gapped = f.Count, f.Changed, f.Upper, f.Gapped
}

// strictUnit is a single strict percent layer. The literal and decoded
// suffixes of a child share the identical prefix until the first escape.
type strictUnit struct {
	next, hi, state  uint8
	invalid, changed bool
}

func (u *strictUnit) push(b byte) (byte, bool) {
	if u.invalid {
		return 0, false
	}
	if u.next == 0 {
		if b == '%' {
			u.next = 1
			return 0, false
		}
	} else {
		n := syntaxBytes[b].hex
		if n > 15 {
			u.invalid = true
			return 0, false
		}
		if u.next == 1 {
			u.hi = n << 4
			u.next = 2
			return 0, false
		}
		u.next = 0
		u.changed = true
		b = u.hi | n
	}
	if b >= 128 || u.state != 0 {
		u.state = stepUTF8State(u.state, b)
	}
	return b, true
}
func (u *strictUnit) ok() bool { return !u.invalid && u.changed && u.next == 0 && u.state == 0 }

type nestedTarget struct {
	raw, percent referenceAtom
	unit         strictUnit
	decoded      bool
}

func (r *nestedTarget) start(p *ReferenceLayoutSpec, except bool) {
	r.raw.start(p)
	r.raw.except = except
	r.unit = strictUnit{}
	r.decoded = false
}
func (r *nestedTarget) push(p *ReferenceLayoutSpec, b byte) {
	if r.raw.n < p.MaxNested {
		if b == '%' && !r.decoded {
			r.decoded = true
			r.percent.copyFrom(&r.raw)
		}
		if r.decoded {
			if v, ok := r.unit.push(b); ok {
				r.percent.push(p, v)
			}
		} else if b >= 128 || r.unit.state != 0 {
			r.unit.state = stepUTF8State(r.unit.state, b)
		}
	}
	r.raw.push(p, b)
}
func (r *nestedTarget) result(p *ReferenceLayoutSpec) ReferenceNode {
	if r.raw.n <= p.MaxNested && r.decoded && r.unit.ok() && r.percent.n >= 6 {
		return r.percent.finish()
	}
	return r.raw.finish()
}

// Path and query productions compete until the first question mark.
// Keep both transitions for at most six trailing bytes. A valid query
// cancels the path production without reparsing its prefix.
type nestedReferences struct {
	path, value nestedTarget
	nestedState
}
type nestedState struct {
	n, seg, question, queryLen, pair, keyLen                                                   int
	word, key                                                                                  uint16
	prev, stem, pathStart, target, dispatch, local, inValue, hasEq, hash, initial, secondSlash bool
	count                                                                                      uint8
	nodes                                                                                      [12]ReferenceNode
}

func (r *nestedReferences) reset(local bool) {
	r.nestedState = nestedState{local: local, word: 1, question: -1}
}
func (r *nestedReferences) clone(s *nestedReferences) {
	r.nestedState = s.nestedState
	if r.pathStart {
		r.path = s.path
		r.path.rebase()
	}
	if r.inValue {
		r.value = s.value
		r.value.rebase()
	}
}
func (r *nestedTarget) rebase() {
	r.raw.token.reader.capture = &r.raw.token.word
	r.percent.token.reader.capture = &r.percent.token.word
}
func (r *nestedReferences) feed(p *ReferenceLayoutSpec, b byte) {
	i := r.n
	r.n++
	if i == 0 {
		r.initial = b == '/'
	}
	if r.pathStart && (r.question < 0 || i-r.question <= 5) {
		r.path.push(p, b)
	}
	if r.question >= 0 {
		if r.hash {
			return
		}
		if b == '#' {
			r.endPair(p)
			r.hash = true
			return
		}
		r.queryLen++
		if r.pair > 12 {
			return
		}
		if b == '&' {
			r.endPair(p)
			r.beginPair()
			return
		}
		if r.hasEq {
			if r.inValue {
				r.value.push(p, b)
			}
			return
		}
		if b == '=' {
			r.hasEq = true
			k := p.Keys.output[r.key]
			if r.keyLen != 0 && (r.dispatch || k&p.ChildKeys != 0 && (r.pair == 1 || r.question <= 1)) {
				r.value.start(p, k&p.ExceptKeys != 0)
				r.inValue = true
			}
			return
		}
		r.keyLen++
		r.key = p.Keys.next[r.key][b]
		return
	}
	if b == '?' {
		r.question = i
		r.dispatch = r.segment(p)
		if i > 1 && r.seg == 0 {
			r.dispatch = r.prev
		}
		r.beginPair()
		return
	}
	if b == '/' {
		if r.initial && i > 0 && !r.secondSlash {
			r.secondSlash = true
			if r.seg != 0 && p.Dispatch.output[r.word] != 0 {
				r.pathStart = true
				r.path.start(p, false)
			}
		}
		r.prev = r.segment(p)
		r.seg, r.word, r.stem = 0, 1, false
		return
	}
	if b == '.' && r.seg != 0 {
		r.prev = p.Dispatch.output[r.word] != 0
		r.stem = true
	}
	r.seg++
	r.word = p.Dispatch.next[r.word][b]
}
func (r *nestedReferences) segment(p *ReferenceLayoutSpec) bool {
	if r.stem {
		return r.prev
	}
	return r.seg != 0 && p.Dispatch.output[r.word] != 0
}
func (r *nestedReferences) beginPair() {
	r.pair++
	r.keyLen, r.key = 0, 1
	r.hasEq, r.inValue = false, false
}
func (r *nestedReferences) endPair(p *ReferenceLayoutSpec) {
	if r.inValue && r.value.raw.n >= 6 && int(r.count) < len(r.nodes) {
		r.nodes[r.count] = r.value.result(p)
		r.count++
	}
	r.inValue = false
}
func (r *nestedReferences) finish(p *ReferenceLayoutSpec, z *ReferenceSections) {
	f := &z.Facts
	if r.local {
		if r.n <= 8 || !r.initial || r.n > 1 && r.secondSlash && r.question == 1 {
			return
		}
	} else if r.n <= 6 || f.Dirty || f.Status != 0 {
		return
	}
	if r.question >= 0 && r.question+6 < r.n {
		if r.local && r.secondSlash || r.queryLen < 8 || !r.local && f.Tail.Equal < 0 {
			return
		}
		r.endPair(p)
		z.ChildCount = r.count
		copy(z.Children[:r.count], r.nodes[:r.count])
	} else if r.pathStart && r.path.raw.n >= 8 && (r.local || r.question < 0) {
		z.Children[0] = r.path.result(p)
		z.ChildCount = 1
	}
	z.RelativeChildren = r.local
}
