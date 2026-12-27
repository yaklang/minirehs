package ragel

import "errors"

// DecodedPrefix describes up to four (possibly overlapping) byte sets.
// The first committed decoded byte selects the prefix bound. Counters
// describe committed output only, never an intermediate decoder queue.
type DecodedPrefix struct {
	Limit, AlternateLimit uint16
	AlternateFirst        string
	Sets                  [4]string
}

type prefixTable struct {
	delta [256]uint64
	limit [256]uint16
}

// ObserveDecodedPrefix binds a passive subscriber to the existing
// decoder. It never enables a track or contributes a decision effect.
func (b *Builder) ObserveDecodedPrefix(s DecodedPrefix) error {
	if b.prefixTally != nil || s.Limit == 0 || len(s.AlternateFirst) != 0 && s.AlternateLimit == 0 {
		return errors.New("ragel: duplicate or invalid decoded prefix")
	}
	t := new(prefixTable)
	for i := range t.limit {
		t.limit[i] = s.Limit
	}
	for i := 0; i < len(s.AlternateFirst); i++ {
		t.limit[s.AlternateFirst[i]] = s.AlternateLimit
	}
	for k, set := range s.Sets {
		for i := 0; i < len(set); i++ {
			t.delta[set[i]] |= 1 << (16 * k)
		}
	}
	b.prefixTally = t
	return nil
}

type prefixAccum struct {
	table *prefixTable
	sum   uint64
	stop  int
}

// Each lane adds at most one per committed byte. A uint16 limit
// therefore excludes carries between lanes even at the maximum bound.
func (a *prefixAccum) add(i int, b byte) {
	if i == 0 && a.table != nil {
		a.stop = int(a.table.limit[b])
	}
	if i < a.stop {
		a.sum += a.table.delta[b]
	}
}

func unpackPrefix(v uint64) [4]uint16 {
	return [4]uint16{uint16(v), uint16(v >> 16), uint16(v >> 32), uint16(v >> 48)}
}
