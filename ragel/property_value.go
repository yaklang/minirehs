package ragel

import "errors"

// ParameterPlan folds a separated sequence into occurrence, duplicate
// and malformed counts. A distinguished first entry may require a value.
// Names in the supplied dictionary are compared exactly after ASCII fold.
type ParameterPlan struct {
	tab     [256]uint8
	keys    *ExactWords
	primary bool
}

func CompileParameters(spec ListSyntax, names []string, primary bool) (*ParameterPlan, error) {
	tab, err := spec.compile()
	if err != nil {
		return nil, err
	}
	if len(names) > 64 {
		return nil, errors.New("ragel: too many parameter names")
	}
	list := make([]string, len(names))
	seen := map[string]bool{}
	for i, s := range names {
		k := asciiLowerString(s)
		if len(k) == 0 || len(k) > 128 || seen[k] {
			return nil, errors.New("ragel: invalid parameter name")
		}
		for j := range len(k) {
			if tab[k[j]]&listName == 0 {
				return nil, errors.New("ragel: invalid parameter byte")
			}
		}
		seen[k] = true
		list[i] = k
	}
	d, err := CompileExactWords(list)
	if err != nil {
		return nil, err
	}
	return &ParameterPlan{tab: tab, keys: d, primary: primary}, nil
}

type ParameterFacts struct{ Attributes, Duplicates, Malformed int }
type parameterFold struct {
	seen                                                                   uint64
	node                                                                   uint16
	started, name, assigned, gap, invalid, first, value, left, right, more bool
}

func (f *parameterFold) begin(first bool) {
	*f = parameterFold{node: 1, first: first, seen: f.seen}
}
func (f *parameterFold) put(p *ParameterPlan, b byte, res *ParameterFacts) {
	op := p.tab[b]
	if op&listSplit != 0 {
		f.commit(p, res)
		f.begin(false)
		return
	}
	if op&listTrim != 0 {
		if f.started && !f.assigned {
			f.gap = true
		}
		return
	}
	f.invalid = f.invalid || b < 32 || b == 127
	f.started = true
	if !f.assigned {
		if op&listAssign != 0 {
			f.assigned = true
			return
		}
		f.invalid = f.invalid || f.gap || op&listName == 0
		f.name = true
		if !f.first && f.node != 0 {
			q := p.keys
			f.node = q.next[int(f.node)*q.width+int(q.class[asciiLowerLUT[b]])]
		}
		return
	}
	f.right = op&listQuote != 0
	if !f.value {
		f.left = f.right
		f.value = true
	} else {
		f.more = true
	}
}

func (f *parameterFold) commit(p *ParameterPlan, r *ParameterFacts) {
	bad := !f.name || f.invalid || f.first && !f.assigned || (f.left || f.right) && !(f.left && f.right && f.more)
	if bad {
		r.Malformed++
	}
	if f.first || !f.started {
		return
	}
	r.Attributes++
	if f.name && f.node != 0 {
		bit := idBit(uint64(p.keys.out[f.node]))
		if f.seen&bit != 0 {
			r.Duplicates++
		}
		f.seen |= bit
	}
}

// PropertyFacts contains only facts of the selected reducer. Offsets of
// media tokens have the same origin as the enclosing record.
type PropertyFacts struct {
	ExactID                                 uint16
	ExactKnown                              bool
	Status                                  GrammarStatus
	Length                                  int
	InvalidLength, TooLarge, LeadingZero    bool
	ControlByte, DoubleSpace, TrailingSpace bool
	Lo, Hi                                  uint64
	Media                                   MediaFacts
	Folded                                  [64]byte
	Parameters                              ParameterFacts
}
type propertyAcc struct {
	media  MediaReader
	state  uint16
	lo, hi uint64
}
type propertyValue struct {
	pendingTail              byte
	op                       *propertyOp
	start, end, first, limit int
	node                     uint16
	gap, zero, tail, spacing bool
	live, saved              propertyAcc
	parameters               parameterFold
}

func (v *propertyValue) begin(a *propertyOp, first, limit int, f *PropertyFacts) {
	*v = propertyValue{op: a, start: first, end: first, first: first, limit: limit, node: 1}
	f.ExactKnown = a.exact != nil
	if a.Format != nil {
		v.live.media.plan = a.Format
	}
	if a.Parameters != nil {
		v.parameters.begin(a.Parameters.primary)
	}
}

func (v *propertyValue) put(f *PropertyFacts, b byte, pos int, trim, tail bool) {
	a := v.op
	if a.Spacing != 0 {
		if tail {
			v.tail = true
		} else {
			f.ControlByte = f.ControlByte || v.tail || b < 32
			if pos == v.first+1 {
				f.DoubleSpace = v.spacing && b == a.Spacing
			}
			v.spacing = b == a.Spacing
		}
	}
	if trim && v.start == pos {
		v.start++
		v.end++
		return
	}
	if d := a.exact; d != nil {
		if v.node != 0 {
			v.node = d.next[int(v.node)*d.width+int(d.class[b])]
		}
		if !trim {
			f.ExactID = d.out[v.node]
		}
	}
	if !trim {
		v.end = pos + 1
	}
	switch {
	case a.Decimal:
		if trim {
			v.gap = true
			return
		}
		if v.start == pos {
			v.zero = b == '0'
		}
		f.digit(b, v.gap, v.limit)
	case a.Parameters != nil:
		if trim && tail {
			v.pendingTail = b
			v.gap = true
			return
		}
		if !trim && v.gap {
			v.parameters.put(a.Parameters, v.pendingTail, &f.Parameters)
			v.gap = false
		}
		v.parameters.put(a.Parameters, b, &f.Parameters)
	case a.Format != nil || a.Words != nil:
		if trim {
			if !v.gap {
				v.saved = v.live
				v.gap = true
			}
		} else {
			v.gap = false
		}
		if a.Format != nil {
			if v.start == pos {
				v.startMedia(pos)
			}
			var dst []byte
			if pos-v.start < len(f.Folded) {
				dst = f.Folded[:]
			}
			v.live.media.put(b, dst)
		} else {
			next, lo, hi := a.Words.Step(v.live.state, b)
			v.live.state = next
			v.live.lo |= lo
			v.live.hi |= hi
		}
	}
}
func (v *propertyValue) startMedia(pos int) {
	v.live.media.facts = MediaFacts{Start: pos, End: pos, EssenceStart: pos, EssenceEnd: pos, SubtypeStart: pos}
}

func (v *propertyValue) finish(f *PropertyFacts, end int) (int, int) {
	a := v.op
	if v.start > end {
		v.start, v.end = end, end
	}
	n := v.end - v.start
	switch {
	case a.Decimal:
		f.finishLength(n, v.zero)
	case a.Format != nil:
		if n == 0 {
			v.startMedia(v.start)
		}
		if v.gap {
			v.live = v.saved
			if n < len(f.Folded) {
				clear(f.Folded[n:])
			}
		}
		v.live.media.finish(&f.Media)
		f.Status = f.Media.Status
	case a.Words != nil:
		m := &v.live
		if v.gap {
			m = &v.saved
		}
		f.Lo, f.Hi = m.lo, m.hi
		f.TrailingSpace = v.spacing
	case a.Parameters != nil:
		v.parameters.commit(a.Parameters, &f.Parameters)
	}
	return v.start, v.end
}
func (c *PropertyFacts) digit(b byte, gap bool, limit int) {
	if gap || b < '0' || b > '9' {
		c.InvalidLength = true
		return
	}
	if c.InvalidLength || c.TooLarge {
		return
	}
	const maxInt = int(^uint(0) >> 1)
	d := int(b - '0')
	if c.Length > (maxInt-d)/10 {
		c.TooLarge, c.Length = true, maxInt
	} else {
		c.Length = c.Length*10 + d
		c.TooLarge = limit >= 0 && c.Length > limit
	}
}

func (c *PropertyFacts) finishLength(n int, zero bool) {
	c.LeadingZero = n > 1 && zero
	if n == 0 || c.InvalidLength {
		c.Status |= Invalid | Recovered
	}
	if c.TooLarge {
		c.Status |= Overflow
	}
}

// CopyMedia materializes the ASCII-lowercase spelling without repeating
// lexical analysis. raw is the original trimmed value, not the whole line.
// For long values only the uncaptured suffix needs conversion.
func (c *PropertyFacts) CopyMedia(dst, raw []byte) bool {
	if len(raw) != c.Media.End-c.Media.Start || len(dst) < len(raw) {
		return false
	}
	n := copy(dst[:len(raw)], c.Folded[:])
	if !c.Media.Upper {
		copy(dst[n:], raw[n:])
	} else {
		for i := n; i < len(raw); i++ {
			dst[i] = asciiLowerLUT[raw[i]]
		}
	}
	return true
}
