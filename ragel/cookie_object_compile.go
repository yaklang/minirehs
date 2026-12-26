package ragel

import "encoding/binary"

// Merge columns only if both machines agree in every state. This includes
// NULs and high bytes. Framing and the exact mask still see the source byte.
func cookieColumns(a, b [][256]uint16) (classes [256]byte, reps []byte) {
	key := make([]byte, 2*(len(a)+len(b)))
	ids := make(map[string]byte)
	for c := range classes {
		for i := range a {
			binary.LittleEndian.PutUint16(key[2*i:], a[i][c])
		}
		for i := range b {
			binary.LittleEndian.PutUint16(key[2*(i+len(a)):], b[i][c])
		}
		id, ok := ids[string(key)]
		if !ok {
			id = byte(len(reps))
			ids[string(key)] = id
			reps = append(reps, byte(c))
		}
		classes[c] = id
	}
	return
}

// Refine by all observable outputs and all successor classes. Only a
// stable partition may merge rows. Class IDs follow first occurrence, so
// the invalid sink, complete states and pending escapes stay disjoint.
func cookieQuotient(matrix [][256]uint16, alphabet []byte, labels []cookieObjectRow) (trans, ids []uint16, outputs []cookieObjectRow) {
	ids = make([]uint16, len(matrix))
	groups := make(map[cookieObjectRow]uint16)
	for i, label := range labels {
		id, ok := groups[label]
		if !ok {
			id = uint16(len(groups))
			groups[label] = id
		}
		ids[i] = id
	}
	count := len(groups)
	next := make([]uint16, len(matrix))
	parts := make(map[string]uint16)
	key := make([]byte, 2*(len(alphabet)+1))
	// Bound compiler work for deep, user-defined counters. Retaining the
	// original rows is always exact, even if refinement did not converge.
	for work := 0; count < len(matrix); {
		work += len(matrix) * len(alphabet)
		if work > 8<<20 {
			for i := range ids {
				ids[i] = uint16(i)
			}
			count = len(ids)
			break
		}
		clear(parts)
		for i := range matrix {
			binary.LittleEndian.PutUint16(key, ids[i])
			for j, c := range alphabet {
				binary.LittleEndian.PutUint16(key[2*j+2:], ids[matrix[i][c]])
			}
			id, ok := parts[string(key)]
			if !ok {
				id = uint16(len(parts))
				parts[string(key)] = id
			}
			next[i] = id
		}
		ids, next = next, ids
		if len(parts) == count {
			break
		}
		count = len(parts)
	}
	trans = make([]uint16, 0, count*len(alphabet))
	outputs = make([]cookieObjectRow, 0, count)
	for i, id := range ids {
		if int(id) != len(outputs) {
			continue
		}
		outputs = append(outputs, labels[i])
		for _, c := range alphabet {
			trans = append(trans, ids[matrix[i][c]])
		}
	}
	return
}

func (d *cookieObjectPlan) pack(raw [][256]uint16, extra *cookiePercentDFA) {
	var reps []byte
	d.class, reps = cookieColumns(raw, extra.next)
	d.width = len(reps)
	var a, b []uint16
	d.next, a, d.rows = cookieQuotient(raw, reps, d.rows)
	labels := make([]cookieObjectRow, len(extra.next))
	for i := 1; i < len(extra.output); i++ {
		labels[i] = cookieObjectRow{extra.output[i], true}
	}
	d.lex, b, d.outputs = cookieQuotient(extra.next, reps, labels)
	for i := range d.initial {
		d.initial[i], d.begin[i] = a[d.initial[i]], b[d.begin[i]]
	}
}
