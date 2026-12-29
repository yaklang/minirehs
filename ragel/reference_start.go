package ragel

// A launch row represents the reachable product of scheme, prefix and
// outer-key states before the first delimiter or view fork. A zero cell
// suspends *before* the current byte; pending component state is handed
// to the ordinary reader. Filling the table budget also emits a suspend.
type referenceStart struct {
	state prefixProduct
	next  [256]uint8
}
type prefixProduct struct{ scheme, prefix, key uint16 }

const (
	rejectWord  = 254
	rejectOther = 255
)

func (p *ReferenceLayout) compileStart() {
	spec := &p.spec
	start := prefixProduct{1, 1, 1}
	rows := make([]referenceStart, 2, 192)
	rows[1].state = start
	index := map[prefixProduct]uint8{start: 1}
	for i := 1; i < len(rows); i++ {
		s := rows[i].state
		for j := 33; j < 127; j++ {
			b := byte(j)
			if b == ':' || b == '=' || b == '%' || b == '+' || b == '/' || b == '\\' || spec.Fold.ascii[b] != 0 ||
				i == 1 && len(spec.Leading) != 0 && spec.Leading[0] == b {
				continue
			}
			next := prefixProduct{scheme: spec.Reference.scheme.next[s.scheme][b], prefix: spec.Prefix.next[s.prefix][b], key: spec.Keys.next[s.key][b]}
			if i == 1 && !isAlphaASCII(b) {
				if next.prefix == 0 && next.key == 0 {
					rows[i].next[b] = rejectOther
				}
				continue
			}
			if next == (prefixProduct{}) {
				rows[i].next[b] = rejectWord
				continue
			}
			if spec.Prefix.output[next.prefix] != 0 {
				continue
			}
			id := index[next]
			if id == 0 && len(rows) < cap(rows) {
				id = uint8(len(rows))
				rows = append(rows, referenceStart{state: next})
				index[next] = id
			}
			rows[i].next[b] = id
		}
	}
	p.starts = rows
	for i := range p.rejected {
		r := spec.Reference.Start()
		r.phase = referenceStop
		r.f.Relative = i == 2
		r.f.Upper = i == 1
		r.Feed(nil, true)
		p.rejected[i].Facts = r.f
	}
}

func (l *referenceLane) launch(p *ReferencePlan, data []byte) {
	c := l.detail.plan
	state := uint8(1)
	upper := false
	n := 0
	var last byte
	for _, b := range data[:min(len(data), 12)] {
		row := &c.starts[state]
		next := row.next[b]
		if next == 0 {
			break
		}
		if row.state.scheme != 0 && b >= 'A' && b <= 'Z' {
			upper = true
		}
		n++
		if next >= rejectWord {
			id := 0
			if next == rejectOther {
				id = 2
			} else if upper {
				id = 1
			}
			// Rejection has no component facts. Do not touch the wide
			// workspace or materialize a copy of an immutable terminal.
			l.fixed = &c.rejected[id]
			l.inherit = nil
			l.decision = AuthorityDiffFacts{}
			l.closed = true
			l.pos = n
			l.raw.reader.plan = p
			return
		}
		state, last = next, b
	}
	l.reset(p)
	if n == 0 {
		return
	}
	st := c.starts[state].state
	l.pos = n
	r := &l.raw.reader
	r.phase = referenceScheme
	if st.scheme == 0 {
		r.phase = referenceStop
	}
	r.n, r.dfa, r.f.Upper = n, st.scheme, upper
	h := &l.detail.head
	h.key, h.prefix = st.key, st.prefix
	h.last[(n-1)&7] = last
}

func (l *referenceLane) snapshot() ReferencePoint {
	if l.fixed != nil {
		return *l.fixed
	}
	return l.point
}
