package ragel

import (
	"errors"
	"math/bits"
)

// WithOutputs assigns stable class bits to expressions independently of
// their declaration order. Multiple expressions may select the same bit,
// or a single expression may satisfy several consumers. Transitions and
// prefix compression remain shared. Only accepting state outputs change.
func (m *ASCIIClassifier) WithOutputs(classes ...uint64) (*ASCIIClassifier, error) {
	if m == nil || len(m.next) < 2 || len(classes) == 0 || len(classes) > 64 {
		return nil, errors.New("ragel: invalid ASCII output map")
	}
	out := *m
	out.output = make([]uint64, len(m.output))
	for i, v := range m.output {
		for ; v != 0; v &= v - 1 {
			k := bits.TrailingZeros64(v)
			if k >= len(classes) {
				return nil, errors.New("ragel: incomplete ASCII output map")
			}
			out.output[i] |= classes[k]
		}
	}
	return &out, nil
}
