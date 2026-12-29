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
			for i, j := 0, len(v)-1; i < j; i, j = i+1, j-1 {
				v[i], v[j] = v[j], v[i]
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
				patterns = append(patterns, strings.Join(v, "|"))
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

type edgeDelivery struct {
	plan  *EdgePlan
	facts EdgeResult
}

func (s *RegionScanner) SelectEdges(p *EdgePlan) error {
	if s == nil || !s.outputs.listening() || s.stats.Seen != 0 || s.outputs.edges.plan != nil {
		return errRegionState
	}
	if p == nil {
		return errRegionConfig
	}
	s.outputs.edges.plan = p
	return nil
}

// EvalCommittedOn evaluates a subscribed EdgePlan over an active RegionOutput (bounded <=32B).
func (p *EdgePlan) EvalCommittedOn(o RegionOutput) (EdgeResult, bool) {
	d := o.delivery
	if d == nil || p == nil || o.lane == nil || d.activeLane != o.lane || d.edges.plan != p {
		return EdgeResult{}, false
	}
	if d.edgesState == 0 {
		ed := d.edgeFacts(d.activeSource, d.activeData, d.activeLane)
		if ed == nil {
			d.edgesState = 1
		} else {
			d.activeEdges = ed
			d.edgesState = 2
		}
	}
	if d.edgesState != 2 || d.activeEdges == nil {
		return EdgeResult{}, false
	}
	return d.activeEdges.facts, true
}

// EvalEdges evaluates any compiled EdgePlan over at most 32 leading and 32
// trailing bytes of the committed track without exposing input slices.
func (o RegionRescanViews) EvalEdges(t TrackKind, p *EdgePlan) (EdgeResult, bool) {
	d := o.delivery
	if d == nil || p == nil || o.lane == nil || d.activeLane != o.lane || o.lane.Stats.ZeroSignalCertified {
		return EdgeResult{}, false
	}
	sc := o.lane
	var data []byte
	var mask [4]uint64
	switch t {
	case TrackRaw:
		if len(d.activeData) == 0 || len(d.activeData) != sc.Stats.BytesTotal {
			return EdgeResult{}, false
		}
		data = d.activeData
		mask = sc.Stats.RawByteMask
	case TrackDecoded:
		if !sc.Stats.HasDecoded || sc.Stats.NormLen == 0 {
			return EdgeResult{}, false
		}
		data = sc.NormBytes()
		if len(data) != sc.Stats.NormLen {
			return EdgeResult{}, false
		}
		mask = sc.Stats.NormByteMask
	default:
		return EdgeResult{}, false
	}
	return p.eval(data, mask)
}

// Source bytes are fetched at most once across both bounded windows.
// All tests share those positions and one set of loose sextets.
func (d *edgeDelivery) bind(raw []byte, sc *Scratch) *edgeDelivery {
	p, n := d.plan, len(raw)
	if n == 0 || n != sc.Stats.BytesTotal || sc.Stats.ZeroSignalCertified || p.reject != ([4]uint64{}) && sc.Stats.RawByteMask == ([4]uint64{}) {
		return nil
	}
	result, ok := p.eval(raw, sc.Stats.RawByteMask)
	if !ok {
		return nil
	}
	d.facts = result
	return d
}

func (p *EdgePlan) eval(raw []byte, mask [4]uint64) (EdgeResult, bool) {
	n := len(raw)
	if n < p.min || n > p.max || n == 0 || mask[0]&p.reject[0]|mask[1]&p.reject[1]|mask[2]&p.reject[2]|mask[3]&p.reject[3] != 0 {
		return EdgeResult{}, false
	}
	var result EdgeResult
	var lead [32]byte
	limit := p.limit
	if len(p.heads) > 0 && n >= 2 {
		limit = max(limit, 12)
	}
	head := copy(lead[:min(n, limit)], raw)
	if p.prefix != nil {
		result.Prefix, _ = p.prefix.PrefixClasses(lead[:min(n, p.limit)])
	}
	if p.suffix != nil {
		state := uint16(1)
		for i := n - 1; i >= max(0, n-p.tail); i-- {
			var c byte
			if i < head {
				c = lead[i]
			} else {
				c = raw[i]
			}
			state = p.suffix.next[state][c]
			if state == 0 {
				break
			}
			result.Suffix |= p.suffix.output[state]
		}
	}
	if len(p.heads) != 0 && n >= 2 {
		h := Base64Lookahead(lead[:min(n, 12)])
		h.digits = n
		for i, t := range p.heads {
			ok := false
			switch {
			case t.Hex:
				a, b := ASCIIHexValue(lead[0]), ASCIIHexValue(lead[1])
				ok = a >= 0 && b >= 0 && t.Plan.hex[byte(a<<4|b)]
			case t.Strict:
				ok = h.groups != 0 && t.Plan.Groups(&h, 1) && (tokenSextets[lead[0]]|tokenSextets[lead[1]]|tokenSextets[lead[2]]|tokenSextets[lead[3]])&192 != 192
			case t.UTF8:
				ok = t.Plan.UTF8Prefix(&h)
			default:
				groups := int(t.Groups)
				if groups == 0 {
					groups = min(n/4, 3)
				}
				ok = t.Plan.Groups(&h, groups)
			}
			if ok {
				result.Transfer |= 1 << i
			}
		}
	}
	return result, true
}

type edgeMemo struct {
	epoch int
	valid bool
	facts edgeDelivery
}

func (d *regionDelivery) edgeFacts(key RegionSource, data []byte, s *Scratch) *edgeDelivery {
	if key.slot == 0 || key.serial == 0 {
		return d.edges.bind(data, s)
	}
	old := &d.committed[key.slot-1]
	if old.epoch != key.serial {
		old.epoch = key.serial
		old.facts.plan = d.edges.plan
		old.valid = old.facts.bind(data, s) != nil
	}
	if !old.valid {
		return nil
	}
	return &old.facts
}
