package ragel

import "math/bits"

// At the first query delimiter the component observer may already have
// matched a prefix. Only the query dictionary starts at its root. Number
// every possible entry row in component state order, then close the set
// under the joint alphabet. Keep outputs distinct, even for identical IDs.
type referenceQueryPlan struct {
	alpha [256]byte
	shift uint8
	edges []uint16
	out   [][2][2]uint64
}

const (
	queryEvent  = 1 << 14
	queryOutput = 1 << 15
	queryRow    = queryEvent - 1
)

func (p *ReferencePlan) compileQuery() *referenceQueryPlan {
	if p.components == nil || p.components.Terms == nil || p.words == nil {
		return nil
	}
	a, b := p.components.Terms, p.words
	// Bound both the compile work and the retained projection. Larger
	// products use the two ordinary cursors from the first byte.
	const maxRows = 256
	if len(a.output) > maxRows || len(b.output) > maxRows {
		return nil
	}
	type column struct {
		left, right byte
		event       bool
	}
	q := new(referenceQueryPlan)
	var alphabet []byte
	seen := make(map[column]byte)
	for i, k := range p.kinds {
		c := byte(i)
		event := k&(refControl|refReject) != 0
		switch c {
		case '%', '#', '/', '\\', '.', '&', '=':
			event = true
		}
		key := column{a.alpha[i], b.alpha[i], event}
		j, ok := seen[key]
		if !ok {
			j = byte(len(alphabet))
			seen[key] = j
			alphabet = append(alphabet, c)
		}
		q.alpha[i] = j
	}
	q.shift = uint8(bits.Len(uint(len(alphabet) - 1)))
	stride := 1 << q.shift
	limit := min(maxRows, queryEvent/stride)
	if len(a.output) > limit {
		return nil
	}
	type pair struct{ x, y uint16 }
	var rows []pair
	ids := make(map[pair]int)
	for i := range a.output {
		key := pair{x: uint16(i) << a.outputShift}
		ids[key] = i
		rows = append(rows, key)
	}
	var events [256]uint16
	for key, j := range seen {
		if key.event {
			events[j] = queryEvent
		}
	}
	for i := 0; i < len(rows); i++ {
		old := rows[i]
		q.edges = append(q.edges, make([]uint16, stride)...)
		for j, c := range alphabet {
			key := pair{a.next(int(old.x), c), b.next(int(old.y), c)}
			id, ok := ids[key]
			if !ok {
				if len(rows) == limit {
					return nil
				}
				id = len(rows)
				ids[key] = id
				rows = append(rows, key)
			}
			q.edges[i*stride+j] = uint16(id*stride) | events[j]
		}
	}
	q.out = make([][2][2]uint64, len(rows))
	for i, r := range rows {
		q.out[i] = [2][2]uint64{a.output[r.x>>a.outputShift], b.output[r.y>>b.outputShift]}
	}
	for i, x := range q.edges {
		if q.out[(x&queryRow)>>q.shift] != ([2][2]uint64{}) {
			q.edges[i] |= queryOutput
		}
	}
	return q
}

// The authority and path are closed. An escape can still straddle a
// chunk, and all punctuation positions remain relative to the raw tail.
func (s *ReferenceReader) feedQuery(chunk []byte) {
	q, f := s.plan.query, &s.f
	row := s.terms
	base := s.n - f.End
	for i, c := range chunk {
		edge := q.edges[row|uint16(q.alpha[c])]
		row = edge & queryRow
		if edge < queryEvent && s.component.pending == 0 {
			continue
		}
		if edge&queryOutput != 0 {
			o := &q.out[row>>q.shift]
			f.Components.Terms[0] |= o[0][0]
			f.Components.Terms[1] |= o[0][1]
			f.Tail.Terms[0] |= o[1][0]
			f.Tail.Terms[1] |= o[1][1]
		}
		if c == '%' || s.component.pending != 0 {
			s.component.escape(&f.Components, c)
		}
		if edge&queryEvent != 0 {
			k := s.plan.kinds[c]
			if k&(refControl|refReject) != 0 {
				f.Dirty = true
			}
			if c == ' ' {
				f.PathSpace = true
			} else if k&refControl != 0 || c == '\\' {
				f.DirectDirty = true
			}
			f.Tail.mark(c, base+i)
		}
	}
	s.terms = row
	s.n += len(chunk)
}
