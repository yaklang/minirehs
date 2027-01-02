package ragel

import "errors"

// RowSpec describes three columns with an optional alternative separator.
// A suffix marker disambiguates separators embedded in the middle column.
// A nil classifier or projection omits that part of the program.
type RowSpec struct {
	// Match selects an alternate interpretation for a row embedded among
	// properties. All conditions are tested on the committed columns.
	Match                              RowMatch
	End, Padding, Separator, Alternate byte
	Labels                             []string
	LabelBytes                         string
	Suffix                             *ASCIIClassifier
	Marker                             string
	MaxSuffix                          int
	DecimalWidth                       int
	Locator                            *LocatorSpec
}

// RowMatch is optional. A nonzero suffix mask and a declared label set
// enable recognition of labelled rows within a heterogeneous record.
type RowMatch struct {
	MinWidth, MinLabel int
	Suffix             uint64
	RequireMarker      bool
}

const startUnset = int(^uint(0) >> 1)

// LocatorSpec selects the parts of a hierarchical URI to observe on a column.
// A scheme not listed in Authorities still contributes path and query spans.
type LocatorSpec struct {
	Authorities []string
	Literals    *LiteralMask
	Skip, Limit int
}

const (
	rowLabelByte byte = 1 << iota
	rowLower
	rowPrimary
	rowEither
)

type RowPlan struct {
	spec    RowSpec
	ops     [256]byte
	labels  *ExactWords
	names   []string
	locator *LocatorSpec
	schemes *ExactWords
}

// CompileRow snapshots the dictionaries and compiles both column alphabets
// into one transition class per byte. The plan owns no input or reader state.
func CompileRow(s RowSpec) (*RowPlan, error) {
	if s.End == s.Padding || s.End == s.Separator || s.Padding == s.Separator ||
		s.Alternate == s.End || s.Alternate == s.Padding || s.DecimalWidth < 0 || s.DecimalWidth > 9 ||
		len(s.Marker) > 64 || s.MaxSuffix < 0 || s.MaxSuffix > 0 && s.MaxSuffix < len(s.Marker) ||
		s.Suffix != nil && len(s.Suffix.next) < 2 {
		return nil, errors.New("ragel: invalid row declaration")
	}
	p := &RowPlan{spec: s}
	p.spec.Labels = nil
	p.spec.Locator = nil
	p.spec.LabelBytes = ""
	for i := range p.ops {
		if i >= 'a' && i <= 'z' {
			p.ops[i] |= rowLower
		}
	}
	for i := range len(s.LabelBytes) {
		p.ops[s.LabelBytes[i]] |= rowLabelByte
	}
	p.ops[s.Separator] |= rowPrimary | rowEither
	p.ops[s.Alternate] |= rowEither
	if len(s.Labels) > 0 {
		names := make([]string, len(s.Labels))
		unique := make(map[string]bool, len(names))
		for i, v := range s.Labels {
			for k := range len(v) {
				if p.ops[v[k]]&rowLabelByte == 0 {
					return nil, errors.New("ragel: invalid row label")
				}
			}
			names[i] = asciiLowerString(v)
			if unique[names[i]] {
				return nil, errors.New("ragel: duplicate row label")
			}
			unique[names[i]] = true
		}
		var err error
		p.labels, err = CompileExactWords(names)
		if err != nil {
			return nil, err
		}
		p.names = append([]string{""}, s.Labels...)
	}
	if x := s.Locator; x != nil {
		if x.Skip < 0 || x.Limit < 0 || x.Limit > 0 && x.Skip > x.Limit || x.Literals != nil && len(x.Literals.trans) == 0 {
			return nil, errors.New("ragel: invalid locator bounds")
		}
		z := *x
		z.Authorities = nil
		p.locator = &z
		if len(x.Authorities) > 0 {
			keys := make([]string, len(x.Authorities))
			for i, v := range x.Authorities {
				keys[i] = asciiLowerString(v)
			}
			var err error
			if p.schemes, err = CompileExactWords(keys); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

// RowFacts contains a pair of independent column interpretations. The
// physical row coordinates are absolute. All other positions are relative.
type RowFacts struct {
	Matched, Irregular, Ambiguous              bool
	Start, End, Next                           int
	Primary, Either                            Columns
	Label, AlternateLabel                      string
	Mark                                       int
	Lower, BadLabel, AlternateUsed, Terminated bool
	SuffixMask, PrimarySuffix                  uint64
	Number                                     int
	NumberKnown                                bool
	MiddleStart, MiddleEnd                     int
	Locator                                    LocatorFacts
	Status                                     GrammarStatus
}

type RowReader struct {
	plan                   *RowPlan
	facts                  RowFacts
	loc                    locatorState
	n, pad, prefix, digits int
	label, tail, mainTail  uint16
	done                   bool
}

func (r *RowReader) Reset(plan *RowPlan, base int) error {
	if plan == nil {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	*r = RowReader{plan: plan, label: 1, tail: 1, mainTail: 1}
	f := &r.facts
	f.Start = base
	f.Primary = Columns{startUnset, startUnset, startUnset, startUnset}
	f.Either = f.Primary
	f.Mark = -1
	r.loc.reset()
	return nil
}

func (r *RowReader) Status() GrammarStatus {
	if r.done || r.plan == nil {
		return r.facts.Status
	}
	if r.n+r.pad != 0 {
		return Partial | Pending
	}
	return Partial
}

// Next consumes at most one terminated row. Padding is held as a run
// length until a nonterminating byte resolves it. No chunk is retained.
func (r *RowReader) Next(data []byte, final bool, path *PathBatch, out *RowFacts) (used int, ok bool, err error) {
	p := r.plan
	if p == nil || r.done || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(data) > startUnset-r.facts.Start-r.n-r.pad {
		return 0, false, errGrammarOffset
	}
	for _, c := range data {
		used++
		if c == p.spec.End {
			r.facts.Terminated = true
			r.commit(out)
			return used, true, nil
		}
		if c == p.spec.Padding {
			r.pad++
			continue
		}
		for r.pad != 0 {
			r.put(p.spec.Padding, path)
			r.pad--
		}
		r.put(c, path)
	}
	if final {
		r.commit(out)
	}
	return used, final, nil
}

// Project accepts a caller-delimited row. Internal line breaks are data.
func (p *RowPlan) Project(data []byte, out *RowFacts) {
	var r RowReader
	_ = r.Reset(p, 0)
	for _, c := range data {
		r.put(c, nil)
	}
	r.commit(out)
}

func (r *RowReader) put(c byte, path *PathBatch) {
	p, f, i := r.plan, &r.facts, r.n
	r.n++
	op := p.ops[c]
	a, b := &f.Primary, &f.Either
	if a.HeadEnd == startUnset && op&rowPrimary == 0 && op&rowLabelByte == 0 {
		f.BadLabel = true
	}
	if b.HeadEnd == startUnset {
		if op&rowLower != 0 {
			f.Lower = true
		}
		if op&rowEither == 0 && p.labels != nil && r.label != 0 {
			m := p.labels
			r.label = m.next[int(r.label)*m.width+int(m.class[asciiLowerLUT[c]])]
		}
	}
	if op&rowEither != 0 {
		if b.HeadEnd == startUnset && p.labels != nil {
			f.AlternateLabel = p.names[p.labels.out[r.label]]
			if op&rowPrimary != 0 && i > 0 {
				f.Label = f.AlternateLabel
			}
		}
		if op&rowPrimary == 0 && (b.End == startUnset || i == b.Tail) {
			f.AlternateUsed = true
		}
		b.separator(i, startUnset)
		if op&rowPrimary != 0 {
			a.separator(i, startUnset)
			if a.HeadEnd > 0 && i < a.Start {
				r.loc.reset()
			}
		}
	}
	if m := p.spec.Suffix; m != nil {
		if i >= b.Tail && r.tail != 0 {
			r.tail = m.next[r.tail][c]
		}
		if a.Tail != b.Tail && i >= a.Tail && r.mainTail != 0 {
			r.mainTail = m.next[r.mainTail][c]
		}
	}
	if k := p.spec.DecimalWidth; k != 0 && i >= a.Start && r.digits < k {
		if d := c - '0'; d <= 9 {
			f.Number = f.Number*10 + int(d)
			r.digits++
		} else {
			r.digits = k + 1
		}
	}
	if marker := p.spec.Marker; len(marker) > 0 {
		if op&rowPrimary != 0 {
			r.prefix = 1
		} else if r.prefix > 0 {
			if marker[r.prefix-1] != c {
				r.prefix = 0
			} else if r.prefix == len(marker) {
				f.Mark = i - r.prefix
				r.prefix = 0
			} else {
				r.prefix++
			}
		}
	}
	if p.locator != nil {
		start := a.Start
		if a.HeadEnd == 0 || a.HeadEnd == startUnset {
			start = 0
		}
		if i >= start {
			j := i - start
			r.loc.put(p, j, c)
			if path != nil && start > 0 && i < a.End && i < b.End && r.loc.query < 0 &&
				(j == 0 && c == '/' || j != 0 && path.reader.facts.Bytes == j) {
				path.stage(c)
			}
		}
	}
}
func (r *RowReader) commit(out *RowFacts) {
	p, f, n := r.plan, &r.facts, r.n
	r.done = true
	f.End = f.Start + n
	f.Next = f.End + r.pad
	if f.Terminated {
		f.Next++
	} else {
		f.Status |= Partial
	}
	if r.pad > 1 {
		f.Status |= Invalid | Recovered
	}
	f.Primary = capColumns(f.Primary, n)
	f.Either = capColumns(f.Either, n)
	if m := p.spec.Suffix; m != nil {
		f.SuffixMask = m.output[r.tail]
		f.PrimarySuffix = f.SuffixMask
		if a := f.Primary; a.Tail != f.Either.Tail {
			f.PrimarySuffix = m.output[r.mainTail]
		}
	}
	if k := p.spec.DecimalWidth; k != 0 {
		f.NumberKnown = r.digits == k
		if !f.NumberKnown {
			f.Number = 0
			f.Status |= Invalid | Recovered
		}
	}
	a := f.Primary
	f.MiddleStart, f.MiddleEnd = a.Start, n
	if a.HeadEnd == 0 || a.HeadEnd == n {
		f.MiddleStart = 0
	} else if f.Mark > a.End || f.Mark == a.End && (p.spec.MaxSuffix == 0 || n-f.Mark <= p.spec.MaxSuffix) {
		f.MiddleEnd = f.Mark
	}
	if match := p.spec.Match; match.Suffix != 0 {
		b := f.Either
		f.Matched = n >= match.MinWidth && b.HeadEnd >= match.MinLabel && b.Start < b.End && f.SuffixMask&match.Suffix != 0 && f.AlternateLabel != ""
		f.Irregular = f.Matched && (f.AlternateUsed || b.Start-b.HeadEnd != 1 || b.Tail-b.End != 1)
		f.Ambiguous = a.HeadEnd == 0 || a.HeadEnd == n || a.Start == a.End || a.End == n || match.RequireMarker && f.Mark != a.End || p.spec.MaxSuffix > 0 && n-a.End > p.spec.MaxSuffix
		if f.Ambiguous || f.BadLabel {
			f.Status |= Invalid | Recovered
		}
	}
	if p.locator != nil {
		f.Locator = r.loc.slice(f.MiddleStart, f.MiddleEnd, p.locator.Limit)
	}
	*out = *f
}
