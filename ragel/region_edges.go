package ragel

import (
	"errors"
	"strings"
)

// EdgeSpec restricts positional observations to a complete field and a
// declared alphabet. The leading and trailing dictionaries are independent.
// Prefix outputs accumulate all accepted lengths. Suffix outputs refer to
// the exact end, including any terminal whitespace.
type EdgeSpec struct {
	MinWidth, MaxWidth int
	Reject             [4]uint64
	Prefix             *ASCIIClassifier
	PrefixBytes        int
	Suffix             []Anchor
	Transfers          []HeadTest
}

// HeadTest evaluates one transfer alphabet over the shared leading bytes.
// Groups == 0 selects as many full quartets as fit, up to three.
// Hex examines just the first complete octet, Strict the first quartet.
type HeadTest struct {
	Plan              *TransferPlan
	Groups            uint8
	Hex, Strict, UTF8 bool
}

type EdgePlan struct {
	min, max int
	reject   [4]uint64
	prefix   *ASCIIClassifier
	limit    int
	suffix   *ASCIIClassifier
	tail     int
	heads    []HeadTest
}

// CompileEdges bounds the number of input positions before accepting a
// program. A transfer observation requires an unpadded alphabet, so that
// it never searches an unbounded suffix to derive the digit count.
func CompileEdges(s EdgeSpec) (*EdgePlan, error) {
	if s.MinWidth < 0 || s.MaxWidth < s.MinWidth || s.MaxWidth == 0 || len(s.Suffix) > 256 || len(s.Transfers) > 32 ||
		s.Prefix == nil && len(s.Suffix) == 0 && len(s.Transfers) == 0 ||
		s.Prefix != nil && (len(s.Prefix.next) < 2 || s.PrefixBytes <= 0 || s.PrefixBytes > 32) ||
		len(s.Transfers) > 0 && s.Reject[0]&(1<<'=') == 0 {
		return nil, errors.New("ragel: invalid field edge budget")
	}
	p := &EdgePlan{min: s.MinWidth, max: s.MaxWidth, reject: s.Reject, prefix: s.Prefix, heads: append([]HeadTest(nil), s.Transfers...)}
	for _, h := range p.heads {
		if h.Plan == nil || h.Groups > 3 || h.Hex && (h.Strict || h.UTF8 || h.Groups != 0) || h.Strict && (h.UTF8 || h.Groups != 0) || h.UTF8 && h.Groups != 0 {
			return nil, errors.New("ragel: invalid transfer observation")
		}
	}
	if s.Prefix != nil {
		p.limit = s.PrefixBytes
	}
	if len(s.Suffix) > 0 {
		var grouped [64][]string
		var patterns []string
		var outputs []uint64
		for _, t := range s.Suffix {
			if len(t.Text) == 0 || len(t.Text) > 32 || t.Bit >= 64 || t.Mode != PrefixSOI {
				return nil, errors.New("ragel: invalid terminal literal")
			}
			v := []byte(t.Text)
			for i := range v {
				if v[i] >= 128 {
					return nil, errors.New("ragel: expected ASCII terminal")
				}
			}
			pattern := quoteRegexMeta(string(v))
			if t.FoldASCII {
				pattern = "(?i:" + pattern + ")"
			}
			grouped[t.Bit] = append(grouped[t.Bit], pattern)
			p.tail = max(p.tail, len(v))
		}
		for k, v := range grouped {
			if len(v) != 0 {
				patterns = append(patterns, "[\\x00-\\x7f]*(?:"+strings.Join(v, "|")+")")
				outputs = append(outputs, 1<<k)
			}
		}
		dfa, err := CompileASCIIClassifier(patterns, 1024)
		if err != nil {
			return nil, err
		}
		p.suffix, err = dfa.WithOutputs(outputs...)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// EdgeResult contains no borrowed storage. Transfer bit i denotes the
// result of test i, not validation of an entire token.
type EdgeResult struct {
	Prefix, Suffix uint64
	Transfer       uint32
}

func (s *RegionScanner) SelectEdges(p *EdgePlan) error {
	if s == nil || !s.outputs.listening() || s.stats.Seen != 0 || s.outputs.positions.edges != nil {
		return errRegionState
	}
	if p == nil {
		return errRegionConfig
	}
	s.outputs.positions.edges = p
	return nil
}

// Capture returns the prefix, suffix and transfer classes committed for
// this physical field. Reused fields have no independent edge scan.
func (p *EdgePlan) Capture(f RegionFacts) (EdgeResult, bool) {
	if p == nil || f.delivery == nil || f.lane == nil || f.delivery.activeLane != f.lane || f.delivery.positions.edges != p {
		return EdgeResult{}, false
	}
	return f.lane.positions.completeEdge(p, &f.lane.Stats, f.width)
}
