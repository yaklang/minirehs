package ragel

import "errors"

// CompileLiteralGroups assigns a bit to each group of alternative
// spellings. The index is stable even for an empty (reserved) group.
// Overlapping groups may report the same spelling. The resulting mask
// follows the same bounds and byte semantics as CompileLiteralMask.
func CompileLiteralGroups(groups [][]string) (*LiteralMask, error) {
	if len(groups) > 128 {
		return nil, errors.New("ragel: too many literal groups")
	}
	n := 0
	for _, group := range groups {
		if len(group) > 4096-n {
			return nil, errors.New("ragel: too many literal alternatives")
		}
		n += len(group)
	}
	spec := make([]LiteralBit, 0, n)
	for i, terms := range groups {
		for _, s := range terms {
			spec = append(spec, LiteralBit{Bit: i, Text: s})
		}
	}
	return CompileLiteralMask(spec)
}
