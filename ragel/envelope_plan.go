package ragel

import "errors"

// DelimiterPair declares a pair of byte boundaries, not a parse of the
// enclosed text. Several pairs may have the same output. The two ends
// must both be in the same, complete and untrimmed view.
type DelimiterPair struct {
	Left, Right byte
	Output      uint64
}

// EnvelopePlan shares the already committed first and last nonspace
// observations. Each possible opener has exactly one expected closer.
type EnvelopePlan struct {
	slot    [256]uint16
	entries []DelimiterPair
}

func CompileEnvelopes(pairs ...DelimiterPair) (*EnvelopePlan, error) {
	if len(pairs) == 0 || len(pairs) > 256 {
		return nil, errors.New("ragel: invalid delimiter count")
	}
	p := new(EnvelopePlan)
	for _, pair := range pairs {
		if pair.Output == 0 {
			return nil, errors.New("ragel: missing delimiter output")
		}
		if i := p.slot[pair.Left]; i != 0 {
			prev := &p.entries[i-1]
			if prev.Right != pair.Right {
				return nil, errors.New("ragel: conflicting delimiter")
			}
			prev.Output |= pair.Output
			continue
		}
		p.entries = append(p.entries, pair)
		p.slot[pair.Left] = uint16(len(p.entries))
	}
	return p, nil
}

// At reports physical boundary classes. Width includes all whitespace.
// In particular, a zero trim length cannot establish an empty pair.
func (p *EnvelopePlan) At(t *TrackTrimStats, width int) uint64 {
	if p == nil || t == nil || width < 2 || t.TrimLen != width || t.LeadWS != 0 || t.TrailWS != 0 {
		return 0
	}
	i := p.slot[t.FirstByte]
	if i == 0 {
		return 0
	}
	e := &p.entries[i-1]
	if t.LastByte != e.Right {
		return 0
	}
	return e.Output
}
