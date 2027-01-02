package ragel

import (
	"errors"
	"math/bits"
)

// LanguageSpec collects the same observations over alternative spellings.
// View zero is the submitted track. Later views refer to the zero-based
// ordinal of a previous view, so a cycle cannot be expressed.
type LanguageSpec struct {
	Inline  *InlineOperands
	Binding *ContinuationReference
	// WordStart restricts the selected forms to BOF or a position
	// preceded by a byte outside the ASCII identifier alphabet.
	WordStart uint64
	// AtStart anchors selected forms to the beginning of each spelling.
	// It is disjoint from WordStart, which also permits interior words.
	AtStart uint64
	Counted *LengthWord
	Orders  []FormOrder
	Octets  *OctetSeries
	After   []AfterTerm
	// FirstAfter selects outputs for which the first accepting position
	// matters. Co-terminal acceptances are committed as one set.
	FirstAfter uint64
	Records    *RadixRecords
	Scope      *LanguageScope
	Terms      *LiteralMask
	Radix      *RadixSeries
	Span       *LanguageSpan
	Prefix     *LanguageHead
	Forms      []string
	MaxStates  int
	Views      []LanguageView
	Head       [2][256]uint64
}
type LanguageView struct {
	// InputLimit cuts a direct leaf's source before applying its transform.
	// It declares the complete domain of the leaf, not a runtime budget.
	// Zero observes the full source.
	InputLimit          int
	Fold                *TermFold
	Omit                [4]uint64
	Parent              int
	Escape              *EscapePlan
	Percent             *PercentPlan
	DropOpen, DropClose string
}

// FormOrder subscribes to the end positions of two forms. Any form
// in First must finish before a form in Last, in the same spelling.
// Coincident permits a shared terminal. No input or hit list is saved.
type FormOrder struct {
	// Reset invalidates an unpaired First, e.g. a new record start.
	// A fresh First ending on the same byte is eligible. Previously
	// committed pairs remain valid.
	Reset       [4]uint64
	First, Last uint64
	Coincident  bool
	// FirstThrough is the inclusive end boundary for an eligible
	// predecessor. Later terminals remain visible in Forms.
	FirstThrough int
}
type LanguagePlan struct {
	run         *languageRun
	clipAt      int
	clipLeaves  uint16
	inline      *InlineOperands
	binding     *continuationRefPlan
	counted     *LengthWord
	orders      []FormOrder
	clearOrder  [256]uint64
	openers     uint64
	ends        uint64
	octets      *octetSeriesPlan
	after       []AfterTerm
	triggers    uint64
	firstAfter  uint64
	openAfter   [64]uint16
	records     *radixRecordPlan
	scope       *LanguageScope
	terms       *LiteralMask
	radix       *radixSeriesPlan
	span        LanguageSpan
	prefix      *LanguageHead
	forms       []*asciiSubset
	formsAlpha  [128]uint8
	formsNext   []uint16
	formsOut    []uint64
	formsStride int
	anchor      *ASCIIClassifier
	nodes       []languageNode
	heads       [2][256]uint64
	native      *langPlanNative
	cand        langCandPrune
}

type langCandPrune struct {
	viewAncForkMask [16][4]uint64

	termsStartMask [4]uint64
	termsRareMask  [4]uint64
	termsRareList  []uint16
	termsRareOff   [257]uint16

	formsStartMask  [2]uint64
	formsAcceptMask [2]uint64
	formsAllHaveReq bool
	formsReqs       [][2]uint64
	formsRareMask   [2]uint64
	formsRareList   []uint16
	formsRareOff    [129]uint16

	anchorAcceptMask   [4]uint64
	anchorAlwaysCanHit bool

	prefixStartMask  [2]uint64
	prefixAcceptMask [2]uint64
	prefixAllHaveReq bool
	prefixReqs       [][2]uint64
	prefixRareMask   [2]uint64
	prefixRareList   []uint16
	prefixRareOff    [129]uint16

	radixReqMask [4]uint64
	octetNeed0   [2]uint64
	octetNeed1   [2]uint64
}
type languageNode struct {
	ancestors uint16
	fold      *termFoldPlan
	LanguageView
	// include all descendants in the activation set until a path
	// diverges. A newly forked path borrows its parent's prior reduction.
	forks   [256]uint16
	subtree uint16
	next    [16]uint8
}

func (n *languageNode) transforms(i int) bool {
	return n.fold != nil && n.fold.starts(byte(i)) || n.Omit[i>>6]&(1<<(i&63)) != 0 ||
		n.Escape != nil && i == '\\' || n.Percent != nil && n.Percent.literal[i] != uint16(i) ||
		n.DropOpen != "" && i == int(n.DropOpen[0])
}

func CompileLanguages(s LanguageSpec) (*LanguagePlan, error) {
	if len(s.Views) > 15 || s.Terms == nil && len(s.Forms) == 0 {
		return nil, errors.New("ragel: invalid language subscriptions")
	}
	p := &LanguagePlan{firstAfter: s.FirstAfter, terms: s.Terms, nodes: make([]languageNode, len(s.Views)+1), heads: s.Head}
	octets, err := compileOctetSeries(s.Octets, s.Views)
	if err != nil {
		return nil, err
	}
	p.octets = octets
	if p.inline, err = compileInlineOperands(s.Inline, s.Views); err != nil {
		return nil, err
	}
	if p.counted, err = compileLengthWord(s.Counted, s.Terms); err != nil {
		return nil, err
	}
	if len(s.After) > 16 || len(s.After) != 0 && s.Terms == nil {
		return nil, errors.New("ragel: invalid number of continuations")
	}
	for _, x := range s.After {
		if x.Terminal >= 128 || x.NonASCII >= 128 || x.Trigger == 0 || x.Form == nil || len(x.Form.next) < 2 || x.Form.output[1] != 0 || x.Limit < 0 || x.Offset >= 64 {
			return nil, errors.New("ragel: invalid continuation")
		}
		for _, out := range x.Form.output {
			if out>>(64-x.Offset) != 0 {
				return nil, errors.New("ragel: continuation output truncated")
			}
		}
		for m := x.Trigger; m != 0; m &= m - 1 {
			p.openAfter[bits.TrailingZeros64(m)] |= 1 << len(p.after)
		}
		p.after = append(p.after, x)
		p.triggers |= x.Trigger
	}
	if p.binding, err = compileContinuationRef(s.Binding, p.after); err != nil {
		return nil, err
	}
	if s.Records != nil {
		if s.Prefix == nil || s.Prefix.Capture != nil {
			return nil, errors.New("ragel: records need exclusive prefix events")
		}
		var err error
		p.records, err = compileRadixRecords(*s.Records, len(p.nodes))
		if err != nil {
			return nil, err
		}
	}
	// Every active ancestor must have reduced the shared prefix.
	if p.records != nil {
		for j, x := range s.Views {
			if p.records.Views&(2<<j) != 0 && (x.Parent < 0 || x.Parent > j || p.records.Views&(1<<x.Parent) == 0) {
				return nil, errors.New("ragel: record path missing prefix subscription")
			}
		}
	}
	if s.Scope != nil {
		if s.Terms == nil || s.Scope.Begin == [4]uint64{} || s.Scope.End == [4]uint64{} {
			return nil, errors.New("ragel: invalid language scope")
		}
		q := *s.Scope
		p.scope = &q
	}
	if s.Radix != nil {
		q, err := compileRadixSeries(*s.Radix)
		if err != nil {
			return nil, err
		}
		p.radix = q
	}
	if s.Prefix != nil {
		if s.Prefix.Starts == nil || len(s.Prefix.Starts.next) < 2 || s.Prefix.Starts.output[1] != 0 {
			return nil, errors.New("ragel: invalid prefix machine")
		}
		copyHead := *s.Prefix
		if v := copyHead.Capture; v != nil {
			if v.Open == 0 || v.Open&(v.Open-1) != 0 || v.Open&v.Again != 0 || v.Terms == nil || v.Form == nil || len(v.Form.next) < 2 {
				return nil, errors.New("ragel: invalid encoded capture")
			}
			clone := *v
			copyHead.Capture = &clone
		}
		p.prefix = &copyHead
	}
	if s.Span != nil {
		if s.Terms == nil || s.Span.After == 0 || s.Span.Whole == nil && s.Span.Values == nil || s.Span.Whole != nil && len(s.Span.Whole.next) < 2 {
			return nil, errors.New("ragel: incomplete span")
		}
		p.span = *s.Span
		q, err := compileSpanValues(s.Span.Values, &s)
		if err != nil {
			return nil, err
		}
		p.span.Values = q
	}
	if len(s.Orders) > 64 || len(s.Forms) > 64 || (s.WordStart|s.AtStart)>>len(s.Forms) != 0 || s.WordStart&s.AtStart != 0 {
		return nil, errors.New("ragel: too many form outputs")
	}
	for _, x := range s.Orders {
		if x.FirstThrough < 0 {
			return nil, errors.New("ragel: negative ordered form bound")
		}
		if x.First == 0 || x.Last == 0 || (x.First|x.Last)>>len(s.Forms) != 0 {
			return nil, errors.New("ragel: missing ordered form")
		}
		p.ends |= x.Last
		p.orders = append(p.orders, x)
		if x.FirstThrough > 0 || x.Reset != [4]uint64{} {
			p.openers |= x.First
			for b := range 256 {
				if x.Reset[b>>6]&(1<<(b&63)) != 0 {
					p.clearOrder[b] |= 1 << (len(p.orders) - 1)
				}
			}
		}
	}
	if len(s.Forms) > 0 {
		expr := make([]string, len(s.Forms))
		for i, term := range s.Forms {
			start := "(?s:.*)"
			if s.AtStart&(1<<i) != 0 {
				start = ""
			} else if s.WordStart&(1<<i) != 0 {
				start = "(?s:.*[^A-Za-z0-9_])?"
			}
			expr[i] = start + "(?:" + term + ")"
		}
		// Anchored forms have an absorbing dead state. Keep them
		// separate from restarting searches so divergent tails cannot
		// multiply the search table or restart an anchor on high bytes.
		budget := asciiBudget{bytes: 8192, inst: 2048}
		q, err := budget.compile(expr, ^s.AtStart, s.MaxStates)
		if err != nil {
			return nil, err
		}
		if len(q) > 0 && q[0].accept {
			return nil, errors.New("ragel: language search accepts empty")
		}
		p.forms = q
		if len(q) > 0 && len(q) <= 65535 {
			var reps []int
			for b := 0; b < 128; b++ {
				found := -1
				for cls, rb := range reps {
					same := true
					for _, st := range q {
						if st.next[b] != st.next[rb] {
							same = false
							break
						}
					}
					if same {
						found = cls
						break
					}
				}
				if found < 0 {
					found = len(reps)
					reps = append(reps, b)
				}
				p.formsAlpha[b] = uint8(found)
			}
			p.formsStride = len(reps)
			p.formsNext = make([]uint16, len(q)*p.formsStride)
			p.formsOut = make([]uint64, len(q))
			for s, st := range q {
				p.formsOut[s] = st.output
				base := s * p.formsStride
				for cls, rb := range reps {
					p.formsNext[base+cls] = uint16(st.next[rb])
				}
			}
		}
		if s.AtStart != 0 {
			a, err := budget.compile(expr, s.AtStart, s.MaxStates-len(q))
			if err != nil {
				return nil, err
			}
			if a[0].accept {
				return nil, errors.New("ragel: anchored language accepts empty")
			}
			p.anchor = compileClassifier(a)
		}
	}
	for i, v := range s.Views {
		if v.Parent < 0 || v.Parent > i {
			return nil, errors.New("ragel: forward language reference")
		}
		n := &p.nodes[i+1]
		n.LanguageView = v
		if p.nodes[v.Parent].InputLimit != 0 {
			return nil, errors.New("ragel: a clipped spelling must be a leaf")
		}
		if v.InputLimit != 0 {
			if v.InputLimit < 0 || v.Parent != 0 || v.Fold != nil || p.clipAt != 0 && p.clipAt != v.InputLimit {
				return nil, errors.New("ragel: incompatible language input window")
			}
			p.clipAt = v.InputLimit
			p.clipLeaves |= 1 << (i + 1)
		}
		if p.nodes[v.Parent].fold != nil {
			return nil, errors.New("ragel: term fold must be a leaf")
		}
		modes := 0
		if v.Fold != nil {
			if s.Terms == nil || p.records != nil && p.records.Views&(1<<(i+1)) != 0 || p.span.Values != nil && p.span.Values.Views&(1<<(i+1)) != 0 || p.octets != nil && p.octets.Views&(1<<(i+1)) != 0 {
				return nil, errors.New("ragel: incompatible term fold subscription")
			}
			leaf, err := compileTermFold(*v.Fold)
			if err != nil {
				return nil, err
			}
			n.fold = leaf
			n.Fold = nil
			modes++
		}
		if v.Omit != [4]uint64{} {
			modes++
		}
		if v.Escape != nil {
			if !v.Escape.keep || !v.Escape.byteOnly {
				return nil, errors.New("ragel: language requires literal octet recovery")
			}
			modes++
		}
		if v.Percent != nil {
			o := v.Percent.options
			if o.Reject != [4]uint64{} || o.RequireUTF8 || !o.AllowMalformed || o.PreserveEscapedNUL {
				return nil, errors.New("ragel: language requires total byte map")
			}
			modes++
		}
		if v.DropOpen != "" || v.DropClose != "" {
			if v.DropOpen == "" || v.DropClose == "" || len(v.DropOpen) > 16 || len(v.DropClose) > 16 {
				return nil, errors.New("ragel: invalid elision")
			}
			// Failure links allow self-overlapping terminators.
			for k := 1; k < len(v.DropClose); k++ {
				l := n.next[k-1]
				for l > 0 && v.DropClose[k] != v.DropClose[l] {
					l = n.next[l-1]
				}
				if v.DropClose[k] == v.DropClose[l] {
					l++
				}
				n.next[k] = l
			}
			modes++
		}
		if modes != 1 {
			return nil, errors.New("ragel: each view needs one transform")
		}
	}
	for j := len(p.nodes) - 1; j > 0; j-- {
		n := &p.nodes[j]
		bit := uint16(1) << uint(j)
		n.subtree |= bit
		parent := &p.nodes[n.Parent]
		parent.subtree |= n.subtree
		for k, f := range n.forks {
			if n.transforms(k) {
				// The parent gets the first chance to transform a symbol.
				// Descendants see its output, never the consumed symbol.
				parent.forks[k] |= bit
			} else {
				parent.forks[k] |= f
			}
		}
	}
	p.nodes[0].ancestors = 1
	for i := 1; i < len(p.nodes); i++ {
		n := &p.nodes[i]
		n.ancestors = 1<<i | p.nodes[n.Parent].ancestors
	}
	p.run = compileLanguageRun(p)
	p.initCandPrune()
	p.native = buildLangPlanNative(p)
	return p, nil
}

func pickRareByte4(m [4]uint64) int {
	const alnum0 = uint64(0x3ff) << '0'
	const alnum1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64))
	if m[3] != 0 {
		return 192 + 63 - bits.LeadingZeros64(m[3])
	}
	if m[2] != 0 {
		return 128 + 63 - bits.LeadingZeros64(m[2])
	}
	if na1 := m[1] &^ alnum1; na1 != 0 {
		return 64 + 63 - bits.LeadingZeros64(na1)
	}
	if na0 := m[0] &^ alnum0; na0 != 0 {
		return 63 - bits.LeadingZeros64(na0)
	}
	if m[1] != 0 {
		return 64 + 63 - bits.LeadingZeros64(m[1])
	}
	if m[0] != 0 {
		return 63 - bits.LeadingZeros64(m[0])
	}
	return -1
}

func pickRareByte2(m [2]uint64) int {
	return pickRareByte4([4]uint64{m[0], m[1], 0, 0})
}

func foldASCIIMask(m [4]uint64) [4]uint64 {
	const upperMask = uint64(0x3ffffff) << ('A' - 64)
	up := (m[1] >> ('A' - 64)) & 0x3ffffff
	return [4]uint64{
		m[0],
		(m[1] &^ upperMask) | (up << ('a' - 64)),
		m[2],
		m[3],
	}
}

func buildASCII128ReqDataflow(
	numStates int,
	startState int,
	foldCase bool,
	nextFn func(s, b int) int,
	outFn func(s int) uint64,
) (startMask, acceptMask [2]uint64, allHaveReq bool, reqs [][2]uint64, rareMask [2]uint64, rareList []uint16, rareOff [129]uint16) {
	if numStates <= startState {
		return
	}
	for b := 0; b < 128; b++ {
		t := nextFn(startState, b)
		if t != startState || outFn(t) != 0 {
			startMask[b>>6] |= uint64(1) << (b & 63)
		}
	}
	reachable := make([]bool, numStates)
	req := make([][2]uint64, numStates)
	reachable[startState] = true
	work := make([]int, 1, numStates)
	inWork := make([]bool, numStates)
	work[0] = startState
	inWork[startState] = true
	budget := numStates * 16
	if budget < 256 {
		budget = 256
	}
	steps := 0
	converged := true
	for len(work) > 0 {
		if steps >= budget {
			converged = false
			break
		}
		steps++
		s := work[0]
		work = work[1:]
		inWork[s] = false
		rs := req[s]
		for b := 0; b < 128; b++ {
			t := nextFn(s, b)
			if t == startState {
				continue
			}
			fb := b
			if foldCase {
				fb = int(asciiLowerLUT[b])
			}
			er := rs
			er[fb>>6] |= uint64(1) << (fb & 63)
			if !reachable[t] {
				reachable[t] = true
				req[t] = er
				if !inWork[t] {
					work = append(work, t)
					inWork[t] = true
				}
			} else {
				nr := [2]uint64{req[t][0] & er[0], req[t][1] & er[1]}
				if nr != req[t] {
					req[t] = nr
					if !inWork[t] {
						work = append(work, t)
						inWork[t] = true
					}
				}
			}
		}
	}
	for s := 0; s < numStates; s++ {
		if !reachable[s] && converged {
			continue
		}
		for b := 0; b < 128; b++ {
			t := nextFn(s, b)
			if outFn(t) != 0 {
				acceptMask[b>>6] |= uint64(1) << (b & 63)
			}
		}
	}
	if !converged {
		return
	}
	allHaveReq = true
	seen := make(map[[2]uint64]struct{})
	for s := 0; s < numStates; s++ {
		if !reachable[s] || outFn(s) == 0 {
			continue
		}
		r := req[s]
		if r[0]|r[1] == 0 {
			allHaveReq = false
			return
		}
		if _, dup := seen[r]; !dup {
			seen[r] = struct{}{}
			reqs = append(reqs, r)
		}
	}
	if len(reqs) == 0 {
		allHaveReq = true
		return
	}
	var buckets [128][]uint16
	for i, r := range reqs {
		b := pickRareByte2(r)
		if b < 0 || b >= 128 {
			allHaveReq = false
			return
		}
		rareMask[b>>6] |= uint64(1) << (b & 63)
		buckets[b] = append(buckets[b], uint16(i))
	}
	rareList = make([]uint16, 0, len(reqs))
	for b := 0; b < 128; b++ {
		rareOff[b] = uint16(len(rareList))
		rareList = append(rareList, buckets[b]...)
	}
	rareOff[128] = uint16(len(rareList))
	return
}

func (p *LanguagePlan) initCandPrune() {
	c := &p.cand
	// 1. Per-view ancestor transform byte masks.
	for k := 1; k < len(p.nodes); k++ {
		var fm [4]uint64
		for m := p.nodes[k].ancestors &^ 1; m != 0; m &= m - 1 {
			a := bits.TrailingZeros16(m)
			na := &p.nodes[a]
			for b := 0; b < 256; b++ {
				if na.transforms(b) {
					fm[b>>6] |= uint64(1) << (b & 63)
				}
			}
		}
		c.viewAncForkMask[k] = fm
	}
	// 2. LiteralMask terms starter & rarest-byte bucket filter.
	if m := p.terms; m != nil {
		for b := 0; b < 256; b++ {
			st, a, d := m.Step(0, byte(b))
			if st != 0 || a != 0 || d != 0 {
				c.termsStartMask[b>>6] |= uint64(1) << (b & 63)
			}
		}
		if len(m.needs) > 0 && len(m.needs) <= 65535 {
			var buckets [256][]uint16
			ok := true
			for i, nd := range m.needs {
				b := pickRareByte4(nd)
				if b < 0 {
					ok = false
					break
				}
				c.termsRareMask[b>>6] |= uint64(1) << (b & 63)
				buckets[b] = append(buckets[b], uint16(i))
			}
			if ok {
				c.termsRareList = make([]uint16, 0, len(m.needs))
				for b := 0; b < 256; b++ {
					c.termsRareOff[b] = uint16(len(c.termsRareList))
					c.termsRareList = append(c.termsRareList, buckets[b]...)
				}
				c.termsRareOff[256] = uint16(len(c.termsRareList))
			}
		}
	}
	// 3. Forms DFA folded-ASCII start/accept/dominator filter.
	if len(p.forms) > 0 {
		c.formsStartMask, c.formsAcceptMask, c.formsAllHaveReq, c.formsReqs, c.formsRareMask, c.formsRareList, c.formsRareOff =
			buildASCII128ReqDataflow(
				len(p.forms), 0, true,
				func(s, b int) int { return int(p.forms[s].next[b]) },
				func(s int) uint64 { return p.forms[s].output },
			)
	}
	// 4. Anchor classifier accept-byte filter.
	if q := p.anchor; q != nil {
		if len(q.output) < 2 || q.output[0] != 0 || q.output[1] != 0 {
			c.anchorAlwaysCanHit = true
		} else {
			for s := 1; s < len(q.next); s++ {
				for b := 0; b < 256; b++ {
					t := int(q.next[s][b])
					if t < len(q.output) && q.output[t] != 0 {
						c.anchorAcceptMask[b>>6] |= uint64(1) << (b & 63)
					}
				}
			}
		}
	}
	// 5. Prefix classifier exact-ASCII start/accept/dominator filter.
	if p.prefix != nil && p.prefix.Starts != nil {
		st := p.prefix.Starts
		c.prefixStartMask, c.prefixAcceptMask, c.prefixAllHaveReq, c.prefixReqs, c.prefixRareMask, c.prefixRareList, c.prefixRareOff =
			buildASCII128ReqDataflow(
				len(st.next), 1, false,
				func(s, b int) int { return int(st.next[s][b]) },
				func(s int) uint64 { return st.output[s] },
			)
	}
	// 6. RadixSeries exact lead bytes.
	if p.radix != nil {
		for _, b := range p.radix.leadBytes {
			c.radixReqMask[b>>6] |= uint64(1) << (b & 63)
		}
	}
	// 7. OctetSeries hex starter nibbles.
	if p.octets != nil && len(p.octets.Prefix) > 0 {
		setHexNib := func(dst *[2]uint64, nib byte) {
			if nib < 10 {
				b := '0' + nib
				dst[b>>6] |= uint64(1) << (b & 63)
			} else {
				lo := 'a' + (nib - 10)
				hi := 'A' + (nib - 10)
				dst[lo>>6] |= uint64(1) << (lo & 63)
				dst[hi>>6] |= uint64(1) << (hi & 63)
			}
		}
		setHexNib(&c.octetNeed0, p.octets.Prefix[0]>>4)
		setHexNib(&c.octetNeed1, p.octets.Prefix[0]&15)
	}
}

func (p *LanguagePlan) termsCanHit(mask, foldMask [4]uint64, n int) bool {
	m := p.terms
	if m == nil || n < m.minLen {
		return false
	}
	c := &p.cand
	if (mask[0]&c.termsStartMask[0])|(mask[1]&c.termsStartMask[1])|
		(mask[2]&c.termsStartMask[2])|(mask[3]&c.termsStartMask[3]) == 0 {
		return false
	}
	if (foldMask[0]&m.required[0]) != m.required[0] ||
		(foldMask[1]&m.required[1]) != m.required[1] ||
		(foldMask[2]&m.required[2]) != m.required[2] ||
		(foldMask[3]&m.required[3]) != m.required[3] {
		return false
	}
	if len(c.termsRareList) == 0 {
		return true
	}
	h0 := foldMask[0] & c.termsRareMask[0]
	h1 := foldMask[1] & c.termsRareMask[1]
	h2 := foldMask[2] & c.termsRareMask[2]
	h3 := foldMask[3] & c.termsRareMask[3]
	if h0|h1|h2|h3 == 0 {
		return false
	}
	checkWord := func(w uint64, base int) bool {
		for w != 0 {
			b := base + bits.TrailingZeros64(w)
			w &= w - 1
			for _, ni := range c.termsRareList[c.termsRareOff[b]:c.termsRareOff[b+1]] {
				nd := &m.needs[ni]
				if (foldMask[0]&nd[0]) == nd[0] && (foldMask[1]&nd[1]) == nd[1] &&
					(foldMask[2]&nd[2]) == nd[2] && (foldMask[3]&nd[3]) == nd[3] {
					return true
				}
			}
		}
		return false
	}
	return checkWord(h0, 0) || checkWord(h1, 64) || checkWord(h2, 128) || checkWord(h3, 192)
}

func (p *LanguagePlan) formsCanHit(mask, foldMask [4]uint64) bool {
	if len(p.forms) == 0 {
		return false
	}
	c := &p.cand
	if (mask[0]&c.formsStartMask[0])|(mask[1]&c.formsStartMask[1]) == 0 {
		return false
	}
	if (mask[0]&c.formsAcceptMask[0])|(mask[1]&c.formsAcceptMask[1]) == 0 {
		return false
	}
	if !c.formsAllHaveReq {
		return true
	}
	if len(c.formsReqs) == 0 {
		return false
	}
	h0 := foldMask[0] & c.formsRareMask[0]
	h1 := foldMask[1] & c.formsRareMask[1]
	if h0|h1 == 0 {
		return false
	}
	for h0 != 0 {
		b := bits.TrailingZeros64(h0)
		h0 &= h0 - 1
		for _, ri := range c.formsRareList[c.formsRareOff[b]:c.formsRareOff[b+1]] {
			r := &c.formsReqs[ri]
			if (foldMask[0]&r[0]) == r[0] && (foldMask[1]&r[1]) == r[1] {
				return true
			}
		}
	}
	for h1 != 0 {
		b := 64 + bits.TrailingZeros64(h1)
		h1 &= h1 - 1
		for _, ri := range c.formsRareList[c.formsRareOff[b]:c.formsRareOff[b+1]] {
			r := &c.formsReqs[ri]
			if (foldMask[0]&r[0]) == r[0] && (foldMask[1]&r[1]) == r[1] {
				return true
			}
		}
	}
	return false
}

func (p *LanguagePlan) anchorCanHit(mask [4]uint64, data []byte) bool {
	if p.anchor == nil {
		return false
	}
	c := &p.cand
	if c.anchorAlwaysCanHit {
		return true
	}
	if len(data) == 0 || p.anchor.next[1][data[0]] == 0 {
		return false
	}
	return (mask[0]&c.anchorAcceptMask[0])|(mask[1]&c.anchorAcceptMask[1])|
		(mask[2]&c.anchorAcceptMask[2])|(mask[3]&c.anchorAcceptMask[3]) != 0
}

func (p *LanguagePlan) prefixCanHit(mask [4]uint64) bool {
	if p.prefix == nil {
		return false
	}
	c := &p.cand
	if (mask[0]&c.prefixStartMask[0])|(mask[1]&c.prefixStartMask[1]) == 0 {
		return false
	}
	if (mask[0]&c.prefixAcceptMask[0])|(mask[1]&c.prefixAcceptMask[1]) == 0 {
		return false
	}
	if !c.prefixAllHaveReq {
		return true
	}
	if len(c.prefixReqs) == 0 {
		return false
	}
	h0 := mask[0] & c.prefixRareMask[0]
	h1 := mask[1] & c.prefixRareMask[1]
	if h0|h1 == 0 {
		return false
	}
	for h0 != 0 {
		b := bits.TrailingZeros64(h0)
		h0 &= h0 - 1
		for _, ri := range c.prefixRareList[c.prefixRareOff[b]:c.prefixRareOff[b+1]] {
			r := &c.prefixReqs[ri]
			if (mask[0]&r[0]) == r[0] && (mask[1]&r[1]) == r[1] {
				return true
			}
		}
	}
	for h1 != 0 {
		b := 64 + bits.TrailingZeros64(h1)
		h1 &= h1 - 1
		for _, ri := range c.prefixRareList[c.prefixRareOff[b]:c.prefixRareOff[b+1]] {
			r := &c.prefixReqs[ri]
			if (mask[0]&r[0]) == r[0] && (mask[1]&r[1]) == r[1] {
				return true
			}
		}
	}
	return false
}

func (p *LanguagePlan) radixCanHit(mask [4]uint64, n int) bool {
	if p.radix == nil || n < len(p.radix.leadBytes) {
		return false
	}
	rm := &p.cand.radixReqMask
	return (mask[0]&rm[0]) == rm[0] && (mask[1]&rm[1]) == rm[1] &&
		(mask[2]&rm[2]) == rm[2] && (mask[3]&rm[3]) == rm[3]
}

func (p *LanguagePlan) octetCanHit(mask [4]uint64, n int) bool {
	if p.octets == nil || n < 2*len(p.octets.Prefix) {
		return false
	}
	c := &p.cand
	return (mask[0]&c.octetNeed0[0])|(mask[1]&c.octetNeed0[1]) != 0 &&
		(mask[0]&c.octetNeed1[0])|(mask[1]&c.octetNeed1[1]) != 0
}

func (p *LanguagePlan) inlineCanHit(mask [4]uint64) bool {
	if p.inline == nil {
		return false
	}
	st := &p.inline.Start
	return (mask[0]&st[0])|(mask[1]&st[1])|(mask[2]&st[2])|(mask[3]&st[3]) != 0
}

func (p *LanguagePlan) directCanHit(head uint64, n int) bool {
	return p.records != nil && p.records.Direct != 0 && n >= 2 &&
		uint32(head&(head>>32))&p.records.Direct != 0
}

func (p *LanguagePlan) evalHead(data []byte) uint64 {
	var head uint64
	if len(data) >= 1 {
		head |= p.heads[0][data[0]]
	}
	if len(data) >= 2 {
		head |= p.heads[1][data[1]]
	}
	return head
}

func (p *LanguagePlan) liveAllowMask(allow uint16, mask [4]uint64, n int) uint16 {
	live := uint16(1)
	validNodes := uint16((uint32(1) << uint(len(p.nodes))) - 1)
	for m := (allow & validNodes) &^ 1; m != 0; m &= m - 1 {
		k := bits.TrailingZeros16(m)
		fm := &p.cand.viewAncForkMask[k]
		if (mask[0]&fm[0])|(mask[1]&fm[1])|(mask[2]&fm[2])|(mask[3]&fm[3]) != 0 ||
			(p.clipLeaves&(1<<k) != 0 && n > p.clipAt) {
			live |= p.nodes[k].ancestors
		}
	}
	return live
}

// canSkipRoot proves that view 0 produces zero automaton hits on data with
// exact byte-presence mask (apart from Bytes, Mask, and O(1) Head).
func (p *LanguagePlan) canSkipRoot(mask [4]uint64, data []byte, head uint64) bool {
	n := len(data)
	if n == 0 {
		return !p.cand.anchorAlwaysCanHit
	}
	foldMask := foldASCIIMask(mask)
	if p.termsCanHit(mask, foldMask, n) ||
		p.formsCanHit(mask, foldMask) ||
		p.anchorCanHit(mask, data) ||
		p.prefixCanHit(mask) ||
		p.directCanHit(head, n) ||
		p.radixCanHit(mask, n) ||
		p.octetCanHit(mask, n) ||
		p.inlineCanHit(mask) {
		return false
	}
	return true
}

// LanguageFacts contains only declared classes. Bytes is the number of
// committed output symbols. SourceBytes belongs to the original track.
type LanguageFacts struct {
	// Through is the half-open source end of the subscribed observation,
	// before transformation. SourceBytes still counts the complete track.
	Through int
	Binding BindingFacts
	Inline  InlineFacts
	// EscapeLeads records only escape codes consumed on the incoming
	// edge of this view. A literal escaped escape is its own code.
	EscapeLeads [4]uint64
	Ordered     uint64
	// FinalForms includes only forms ending at the final input octet.
	FinalForms uint64
	// Repeated contains terms seen at two or more distinct end positions.
	Repeated uint64
	Counted  CountedFacts
	HexRun   bool
	After    uint64
	// FirstAfter is the first selected output set. RepeatedAfter marks
	// continuations that succeeded at more than one distinct position.
	FirstAfter, RepeatedAfter uint64
	Embedded                  RadixCaptureFacts
	Scoped                    [2]uint64
	Radix                     RadixSeriesFacts
	Span                      LanguageSpanFacts
	Mask                      [4]uint64
	Terms                     [2]uint64
	Prefix                    uint64
	Head, Forms               uint64
	Bytes, SourceBytes        int
}

func (f LanguageFacts) Escaped(code byte) bool {
	return f.EscapeLeads[code>>6]&(uint64(1)<<(code&63)) != 0
}

func (f LanguageFacts) Has(b byte) bool { return f.Mask[b>>6]&(uint64(1)<<(b&63)) != 0 }

// AfterTerm activates a bounded successor machine on a shared lexical
// output. Limit is the end of the observed spelling prefix (zero is EOF).
// A later occurrence restarts that successor unless First is set.
// Completed outputs survive both a failure and a later activation.
type AfterTerm struct {
	// NonOverlapping keeps an active occurrence until its transition
	// fails. An inner spelling of the trigger cannot erase its prefix.
	NonOverlapping bool
	// RequireAny binds an additional term to this activation. A term
	// outside the continuation, or in a previous one, cannot qualify it.
	RequireAny uint64
	// OnMatch is emitted for any accepted prefix, including one that
	// did not meet RequireAny. It shares the same transition.
	OnMatch uint64
	// EndClass gives a completed dictionary token its own terminal in
	// this continuation only. Other views and subscribers retain the
	// original byte. NonASCII optionally folds octets outside the
	// classifier alphabet into one declared, nonzero class.
	EndClass           uint64
	Terminal, NonASCII byte
	Trigger            uint64
	Form               *ASCIIClassifier
	Limit              int
	Offset             uint8
	First              bool
}

type languageState struct {
	binding                  *refState
	instructions             operandPrefix
	counted                  lengthWordState
	qualifiedAfter           uint16
	octet                    octetPrefix
	values                   *spanValues
	reject                   uint64
	nextAfter                [16]uint16
	activeAfter, openedAfter uint16
	records                  recordWindow
	capture                  radixCaptureState
	inScope                  bool
	series                   radixSeriesState
	facts                    LanguageFacts
	remain                   uint64
	word, span, prefix       uint16
	prior                    uint64
	inSpan                   bool
	form                     DFAState
	anchor                   uint16
}
type languageFork struct {
	event languageTransition
	idle  bool
	fold  termFoldState
	languageState
	buf      [16]byte
	n, close uint8
	inside   bool
	links    uint16
}
type languageCursor struct {
	bulk                *languageRun
	available, identity uint16
	refBank             [16]*refState
	operandBank         [16]*operandScan
	octets              [16]*octetBody
	spans               [16]*spanValues
	bank                [48]*radixRecordScan
	plan                *LanguagePlan
	cells               []languageFork
	native              *langNativeState
	active              uint16
	allowMask           uint16
	forkAllow           uint16
	closed              bool
}

func (r *languageCursor) reset(p *LanguagePlan) {
	cells := r.cells
	if cap(cells) < len(p.nodes) {
		cells = make([]languageFork, len(p.nodes))
	} else {
		cells = cells[:len(p.nodes)]
		clear(cells[:1])
	}
	*r = languageCursor{refBank: r.refBank, operandBank: r.operandBank, octets: r.octets, spans: r.spans, bank: r.bank, plan: p, cells: cells, native: r.native, active: 1, allowMask: ^uint16(0), forkAllow: ^uint16(0)}
}
func (r *languageCursor) push(b byte) {
	if r != nil && !r.closed {
		r.emit(0, b)
	}
}

// pushSpan consumes a closed interval. Conditional branches are identified
// on the current transition. Do not find a common span in a separate walk.
func (r *languageCursor) pushSpan(src []byte) {
	if r == nil || r.closed {
		return
	}
	p, z := r.plan, &r.cells[0]
	r.bulk = p.run
	for len(src) > 0 {
		if len(src) >= 8 && (p.run == nil && z.links == 0 || z.idle) {
			n := 0
			if p.run != nil {
				n = r.passiveRoot(src, (^r.active)&r.forkAllow)
			} else if len(src) >= 48 && p.native != nil {
				n = r.runViewNative(0, src)
			}
			src = src[n:]
			if len(src) == 0 {
				return
			}
		}
		b := src[0]
		m := p.nodes[0].forks[b] & r.forkAllow &^ r.active
		if m != 0 {
			m = r.liveStarts(src, m)
		}
		r.emitStarts(0, b, m)
		src = src[1:]
	}
}

// One bounded lookahead distinguishes literal punctuation from a possible
// transform. A layered alternative still gets its own chance to consume
// the byte. On uncertainty, keep the declared incremental decoder.
func (r *languageCursor) liveStarts(src []byte, starts uint16) uint16 {
	p := r.plan
	b := src[0]
	for m := starts; m != 0; m &= m - 1 {
		k := bits.TrailingZeros16(m)
		n := &p.nodes[k]
		if n.ancestors&r.active != 1 || n.forks[b] != 0 && n.Escape == nil || n.Parent != 0 && p.records != nil && p.records.Views&(1<<k) != 0 {
			continue
		}
		// A parent may turn an ordinary byte into an operator, escape
		// or part of the opening sequence. Do not inspect across it.
		if n.Parent != 0 {
			window := max(8, len(n.DropOpen))
			up := n.ancestors &^ (1 << k)
			unsafe := false
			for _, x := range src[1:min(window, len(src))] {
				if p.nodes[0].forks[x]&up != 0 {
					unsafe = true
					break
				}
			}
			if unsafe {
				continue
			}
		}
		switch {
		case n.fold != nil:
			if n.fold.couldJoin(src) {
				continue
			}
		case n.DropOpen != "":
			if len(src) < len(n.DropOpen) || string(src[1:len(n.DropOpen)]) == n.DropOpen[1:] {
				continue
			}
		case n.Escape != nil:
			if len(src) < 2 || src[1] == '\\' || n.Escape.action[src[1]] != escapeLiteral {
				continue
			}
			// Nested translations can reuse a literal escape only if every
			// affected edge consumes it literally as well.
			if n.forks[b] != 0 {
				alias := p.literalEscapes(n.forks[b], src[1])
				if alias == 0 {
					continue
				}
				r.identity |= alias
			}
		case n.Percent != nil && b == '%':
			if len(src) < 3 || syntaxBytes[src[1]].hex|syntaxBytes[src[2]].hex < 16 {
				continue
			}
		default:
			continue
		}
		r.identity |= 1 << k
		starts &^= 1 << k
	}
	return starts
}

func (p *LanguagePlan) literalEscapes(mask uint16, code byte) uint16 {
	var same uint16
	for mask != 0 {
		k := bits.TrailingZeros16(mask)
		mask &= mask - 1
		n := &p.nodes[k]
		if n.Escape == nil || n.Escape.action[code] != escapeLiteral {
			return 0
		}
		same |= 1 << k
		mask |= n.forks['\\']
	}
	return same
}

func (r *languageCursor) emit(i int, b byte) {
	r.emitStarts(i, b, r.plan.nodes[i].forks[b]&r.forkAllow&^r.active)
}

// runRecordsOnly executes only Prefix + RadixRecords on view 0 for callers
// that need Base64/transport record evidence without full multi-feature automata.
func (r *languageCursor) runRecordsOnly(src []byte) {
	p := r.plan
	z := &r.cells[0]
	x := p.prefix
	rec := p.records
	for len(src) > 0 {
		if len(src) >= 16 && p.native != nil &&
			(z.records.scan == nil || (!z.records.scan.active && z.records.scan.live == 0)) &&
			(z.records.alias == nil || (!z.records.alias.active && z.records.alias.live == 0)) {
			if n := r.runPrefixRecordsNative(src); n > 0 {
				src = src[n:]
				if len(src) == 0 {
					break
				}
			}
		}
		b := src[0]
		at := z.facts.Bytes
		if at == 0 {
			z.prefix = 1
		}
		if z.remain != 0 {
			if x.Continue[b>>6]&(1<<(b&63)) == 0 {
				z.remain = 0
			} else {
				z.remain >>= 1
			}
		}
		if b < 128 {
			z.prefix = x.Starts.next[z.prefix][b]
		} else {
			z.prefix = 1
		}
		hits := x.Starts.output[z.prefix]
		r.observeRecords(0, &z.records, b, at, hits)
		z.remain |= hits
		z.facts.Prefix |= z.remain & 1
		z.facts.Bytes = at + 1
		src = src[1:]
	}
	if rec != nil {
		w := &z.records
		if q := w.direct; q != nil {
			q.finish(rec)
		}
		if q := w.alias; q != nil {
			q.finish(rec)
		}
		if q := w.scan; q != nil {
			q.finish(rec)
		}
	}
	r.closed = true
}

func (r *languageCursor) emitStarts(i int, b byte, mask uint16) {
	p, z := r.plan, &r.cells[i]
	// A child owns its path from the first nonidentity transition.
	for ; mask != 0; mask &= mask - 1 {
		k := bits.TrailingZeros16(mask)
		parent := p.nodes[k].Parent
		for r.active&(1<<parent) == 0 {
			parent = p.nodes[parent].Parent
		}
		if parent != i {
			continue
		}
		dst := &r.cells[k]
		*dst = languageFork{}
		if leaf := p.nodes[k].fold; leaf != nil {
			width := z.facts.Bytes
			dst.fold.input = width
			dst.fold.output = width
			dst.fold.word = z.word
			dst.fold.Terms = z.facts.Terms
			if width > leaf.OutputLimit || leaf.InputLimit > 0 && width > leaf.InputLimit {
				dst.fold.Status = Truncated
			}
			z.links |= 1 << k
			r.active |= 1 << k
			continue
		}
		dst.languageState = z.languageState
		dst.facts.EscapeLeads = [4]uint64{}
		r.bindFork(k, dst)
		// Reparent any already divergent children now below this fork.
		dst.links = z.links & p.nodes[k].subtree
		z.links = z.links&^dst.links | 1<<k
		r.active |= 1 << k
	}
	if z.links != 0 {
		for m := z.links; m != 0; m &= m - 1 {
			k := bits.TrailingZeros16(m)
			r.transform(k, b, false)
			if p.nodes[k].fold != nil && r.cells[k].fold.Status != 0 {
				z.links &^= 1 << k
			}
		}
	}
	if z.idle && !z.event.ready && r.bulk.one(z, i, b) {
		if i == 0 && z.facts.Bytes == p.clipAt {
			r.sealPrefixes(z)
		}
		return
	}
	event := z.event
	z.event.ready = false
	f := &z.facts
	if p.octets != nil && p.octets.Views&(1<<i) != 0 {
		r.octet(i, &z.octet, f.Bytes, b)
	}
	records := p.records != nil && p.records.Views&(1<<i) != 0
	if x := p.prefix; x != nil && (f.Prefix == 0 || records) {
		if f.Bytes == 0 {
			z.prefix = 1
		}
		if z.remain != 0 {
			if x.Continue[b>>6]&(1<<(b&63)) == 0 {
				z.remain = 0
			} else {
				z.remain >>= 1
			}
		}
		if event.ready {
			z.prefix = event.prefix
		} else if b < 128 {
			z.prefix = x.Starts.next[z.prefix][b]
		} else {
			z.prefix = 1
		}
		hits := x.Starts.output[z.prefix]
		if records {
			r.observeRecords(i, &z.records, b, f.Bytes, hits)
		}
		if q := x.Capture; q != nil {
			z.capture.put(q, &f.Embedded, b, hits)
			hits &^= q.Open | q.Again
		}
		z.remain |= hits
		f.Prefix |= z.remain & 1
	}
	if p.radix != nil && z.series.phase != donePart {
		if z.series.phase == seekPart {
			z.series.history = z.series.history<<8 | uint64(b)
			if z.series.history&p.radix.leadMask == p.radix.lead {
				z.series.matchLead(p.radix, &f.Radix, f.Bytes)
			}
		} else {
			z.series.put(p.radix, &f.Radix, b, f.Bytes)
		}
	}
	if f.Bytes < 2 {
		f.Head |= p.heads[f.Bytes][b]
	}
	if records && p.records.Direct != 0 && (f.Bytes == 1 || z.records.direct != nil) {
		r.directRecord(i, &z.records, f.Bytes, f.Head, b)
	}
	f.Bytes++
	f.Mask[b>>6] |= uint64(1) << (b & 63)
	if q := p.inline; q != nil && q.Views&(1<<i) != 0 && (b >= 128 || z.instructions.run != nil || z.instructions.width != 0 || q.Start[b>>6]&(1<<(b&63)) != 0) {
		r.observeInstruction(i, b, false)
	}
	if p.terms != nil {
		var a, c uint64
		if event.ready {
			z.word = event.word
			values := p.terms.output[event.word>>(p.terms.outputShift&literalShiftMask)]
			a, c = values[0], values[1]
		} else {
			z.word, a, c = p.terms.Step(z.word, b)
		}
		f.Repeated |= f.Terms[0] & a
		f.Terms[0] |= a
		f.Terms[1] |= c
		if p.counted != nil {
			z.counted.put(p.counted, b, a, f.Bytes, &f.Counted)
		}
		prior := z.activeAfter
		var accepted uint64
		if prior != 0 || p.triggers&a != 0 {
			accepted = z.observeAfter(p, a, b)
		}
		if p.binding != nil && (z.binding != nil || prior&p.binding.lanes != 0) {
			r.refStep(i, b, a, c, accepted, prior)
		}
		if sc := p.scope; sc != nil {
			if z.inScope {
				if sc.End[b>>6]&(1<<(b&63)) != 0 {
					z.inScope = false
				} else {
					f.Scoped[0] |= a
					f.Scoped[1] |= c
				}
			}
			if sc.Begin[b>>6]&(1<<(b&63)) != 0 {
				z.inScope = true
			}
		}
		if v := p.span.Values; v != nil && v.Views&(1<<i) != 0 {
			r.spanSymbol(i, z, b, a)
		}
		if p.span.Whole != nil && (z.inSpan || a&p.span.After != 0) {
			z.observeSpan(&p.span, a, b)
		}
	}
	if len(p.forms) > 0 || p.anchor != nil {
		var out uint64
		if len(p.forms) > 0 {
			if event.ready {
				z.form = DFAState(event.form)
			} else if b < 128 {
				z.form = p.forms[z.form].next[b]
			} else {
				z.form = 0
			}
			out = p.forms[z.form].output
		}
		if q := p.anchor; q != nil && (f.Bytes == 1 || z.anchor != 0) {
			if f.Bytes == 1 {
				z.anchor = 1
			}
			z.anchor = q.next[z.anchor][b]
			out |= q.output[z.anchor]
		}
		if z.prior != 0 {
			z.prior &^= p.clearOrder[b]
		}
		if out&(p.ends|p.openers) != 0 {
			for k, x := range p.orders {
				ready := f.Forms&x.First != 0
				current := out&x.First != 0
				if x.FirstThrough != 0 || x.Reset != [4]uint64{} {
					ready = z.prior&(1<<k) != 0
					current = current && (x.FirstThrough == 0 || f.Bytes <= x.FirstThrough)
					if current {
						z.prior |= 1 << k
					}
				}
				if out&x.Last != 0 && (ready || x.Coincident && current) {
					f.Ordered |= 1 << k
				}
			}
		}
		f.Forms |= out
	}
	if r.bulk != nil {
		z.idle = p.canRun(z)
	}
	if i == 0 && p.clipAt == f.Bytes {
		r.sealPrefixes(z)
	}
}

// A leaf that has not diverged yet takes a fork of the source facts at
// the boundary. A transformed leaf keeps its decoder state, including
// unfinished escapes, until finish drains its own pending events.
// No later event (even a new opener) reaches this leaf.
func (r *languageCursor) sealPrefixes(z *languageFork) {
	m := r.plan.clipLeaves & r.forkAllow
	z.links &^= m
	for v := m &^ r.active; v != 0; v &= v - 1 {
		k := bits.TrailingZeros16(v)
		dst := &r.cells[k]
		*dst = languageFork{}
		dst.languageState = z.languageState
		dst.facts.EscapeLeads = [4]uint64{}
		r.bindFork(k, dst)
	}
	r.active |= m
}

func (r *languageCursor) transform(i int, b byte, end bool) {
	n, s := &r.plan.nodes[i], &r.cells[i]
	if n.fold != nil {
		s.foldStep(n.fold, r.plan.terms, b, end)
		return
	}
	if !end {
		if n.Omit != [4]uint64{} {
			if n.Omit[b>>6]&(1<<(b&63)) == 0 {
				r.emit(i, b)
			}
			return
		}
		if s.inside {
			for s.close > 0 && n.DropClose[s.close] != b {
				s.close = n.next[s.close-1]
			}
			if n.DropClose[s.close] == b {
				s.close++
			}
			if int(s.close) == len(n.DropClose) {
				s.inside = false
				s.close = 0
			}
			return
		}
		if s.n == 0 {
			if n.Escape != nil && b != '\\' || n.DropOpen != "" && n.DropOpen[0] != b {
				r.emit(i, b)
				return
			}
			if n.Percent != nil && b != '%' {
				r.emit(i, byte(n.Percent.literal[b]))
				return
			}
		}
		s.buf[s.n] = b
		s.n++
	}
	for s.n != 0 {
		a := s.buf[:s.n]
		take, out := 1, a[0]
		switch {
		case n.Escape != nil && a[0] == '\\':
			want := 2
			if len(a) > 1 {
				switch n.Escape.action[a[1]] {
				case escapePair:
					want = 4
				case escapeUnit:
					want = 6
				}
			}
			if !end && len(a) < want {
				return
			}
			var dst [1]byte
			_, _, _, used := n.Escape.decode(dst[:0], a, nil, nil, 0)
			out, take = dst[0], used
			if used > 1 {
				k := a[1]
				s.facts.EscapeLeads[k>>6] |= 1 << (k & 63)
			}
		case n.Percent != nil:
			if a[0] == '%' {
				if !end && len(a) < 3 {
					return
				}
				if x, ok := escapeOctet(a[1:]); ok {
					out, take = byte(n.Percent.escaped[x]), 3
				}
			} else {
				out = byte(n.Percent.literal[a[0]])
			}
		case n.DropOpen != "":
			same := true
			for j := range a {
				if a[j] != n.DropOpen[j] {
					same = false
					break
				}
			}
			if same && len(a) < len(n.DropOpen) && !end {
				return
			}
			if same && len(a) == len(n.DropOpen) {
				s.inside = true
				s.n = 0
				return
			}
		}
		s.n -= uint8(take)
		copy(s.buf[:s.n], a[take:])
		r.emit(i, out)
	}
}
func (r *languageCursor) finish() {
	if r == nil || r.closed {
		return
	}
	for i := 1; i < len(r.cells); i++ {
		if r.active&(1<<i) != 0 {
			r.transform(i, 0, true)
		}
	}
	if p := r.plan.inline; p != nil {
		for v := p.Views & r.active; v != 0; v &= v - 1 {
			r.observeInstruction(bits.TrailingZeros16(v), 0, true)
		}
	}
	if p := r.plan.span.Values; p != nil {
		for active := p.Views & r.active; active != 0; active &= active - 1 {
			z := &r.cells[bits.TrailingZeros16(active)]
			if q := z.values; q != nil && q.count > 0 {
				q.finish(&q.rows[q.count-1], z.facts.Bytes)
			}
		}
	}
	if p := r.plan.records; p != nil {
		for active := p.Views & r.active; active != 0; active &= active - 1 {
			z := &r.cells[bits.TrailingZeros16(active)].records
			if q := z.direct; q != nil {
				q.finish(p)
			}
			if q := z.alias; q != nil {
				q.finish(p)
			}
			if q := z.scan; q != nil {
				q.finish(p)
			}
		}
	}
	// A decoder that has only seen literal transitions shares all of
	// its parent's results. Preserve per-view record accounting without
	// replaying the prefix or starting an additional codec.
	if p := r.plan.records; p != nil {
		for m := p.Views & r.identity & r.forkAllow &^ r.active; m != 0; m &= m - 1 {
			k := bits.TrailingZeros16(m)
			j := r.plan.nodes[k].Parent
			for r.active&(1<<j) == 0 {
				j = r.plan.nodes[j].Parent
			}
			src := &r.cells[j]
			if src.records.scan == nil && src.records.alias == nil && src.records.direct == nil {
				continue
			}
			dst := &r.cells[k]
			*dst = languageFork{languageState: src.languageState}
			dst.facts.EscapeLeads = [4]uint64{}
			if r.plan.octets != nil && r.plan.octets.Views&(1<<k) == 0 {
				dst.octet.matched = nil
			}
			r.active |= 1 << k
		}
	}
	r.closed = true
}
func (r *languageCursor) facts(i int, width int) (LanguageFacts, bool) {
	if r == nil || !r.closed || i < 0 || i >= len(r.cells) || r.cells[0].facts.Bytes != width {
		return LanguageFacts{}, false
	}
	if r.plan.nodes[i].fold != nil {
		return LanguageFacts{}, false
	}
	subscribed := i
	for r.active&(1<<i) == 0 {
		i = r.plan.nodes[i].Parent
	}
	z := &r.cells[i]
	f := z.facts
	if subscribed != i {
		f.EscapeLeads = [4]uint64{}
	}
	if len(r.plan.forms) > 0 {
		f.FinalForms = r.plan.forms[z.form].output
	}
	if q := r.plan.anchor; q != nil {
		f.FinalForms |= q.output[z.anchor]
	}
	f.HexRun = z.octet.matched != nil
	// An elided identity decoder can still narrow the set of subscribers.
	if subscribed != i && r.plan.octets != nil && r.identity&r.plan.nodes[subscribed].ancestors&^r.plan.octets.Views != 0 {
		f.HexRun = false
	}
	if z.inSpan {
		f.Span.add(r.plan.span.Whole.output[z.span])
	}
	if r.plan.inline != nil && r.plan.inline.Views&(1<<subscribed) == 0 {
		f.Inline = InlineFacts{}
	}
	f.SourceBytes = width
	f.Through = width
	if limit := r.plan.nodes[subscribed].InputLimit; limit > 0 {
		f.Through = min(width, limit)
	}
	return f, true
}

// Language returns the committed reductions of one declared path. Unknown
// tracks or a source width mismatch never produce a negative certificate.
func (a FlowActions) Language(t TrackKind, i int) (LanguageFacts, bool) {
	n, ok := a.languageWidth(t, i)
	if !ok {
		return LanguageFacts{}, false
	}
	return a.state.lang[t].facts(i, n)
}
func (a FlowActions) languageWidth(t TrackKind, view int) (int, bool) {
	if a.Status() != 0 || a.state.partitioned || a.state.plan.languages == nil || t > TrackDecoded {
		return 0, false
	}
	a.state.ensureLanguage(t, view)
	n := a.state.cursor
	if t == TrackDecoded {
		if !a.state.lane.Stats.HasDecoded {
			return 0, false
		}
		n = a.state.lane.Stats.NormLen
	}
	return n, true
}

// LanguageSpan matches a sequence after a term, ending before any stop,
// before a replacement activation or at EOF. The opener and the stop are
// excluded. Only the selected language outcomes survive past each span.
type LanguageSpan struct {
	Values *SpanValues
	After  uint64
	Stops  [4]uint64
	Whole  *ASCIIClassifier
	// A nonzero byte maps high input symbols to a declared ASCII class.
	HighAs byte
}
type LanguageSpanFacts struct {
	Terms     uint64
	Count     int
	All, Some uint64
}

func (f *LanguageSpanFacts) add(v uint64) {
	if f.Count == 0 {
		f.All = v
	} else {
		f.All &= v
	}
	f.Some |= v
	f.Count++
}
func (z *languageState) observeSpan(s *LanguageSpan, hit uint64, b byte) {
	if z.inSpan {
		if s.Stops[b>>6]&(1<<(b&63)) != 0 || hit&s.After != 0 {
			z.facts.Span.add(s.Whole.output[z.span])
			z.inSpan = false
		} else {
			if b >= 128 && s.HighAs != 0 {
				b = s.HighAs
			}
			z.facts.Span.Terms |= hit
			z.span = s.Whole.next[z.span][b]
		}
	}
	if hit&s.After != 0 {
		z.inSpan = true
		z.span = 1
	}
}

// LanguageHead treats bit k in Starts as a prefix that still requires
// k consecutive symbols in Continue. Pending widths share one bounded
// bitset instead of multiplying the classifier's states.
type LanguageHead struct {
	Capture  *RadixCapture
	Starts   *ASCIIClassifier
	Continue [4]uint64
}

// LanguageScope also retains terminal outputs occurring strictly between
// a begin symbol and its next end symbol. This is a conservative endpoint
// condition. Consumers requiring the entire word inside the scope must
// separately validate its start.
type LanguageScope struct{ Begin, End [4]uint64 }

func (z *languageState) observeAfter(p *LanguagePlan, hit uint64, b byte) uint64 {
	f := &z.facts
	// Dispatch the union of currently live and newly triggered nodes.
	// Expressions sharing a trigger retain declaration order and receive
	// each symbol once, including a hit on the last active transition.
	var out uint64
	lanes := z.activeAfter
	for m := hit & p.triggers; m != 0; m &= m - 1 {
		lanes |= p.openAfter[bits.TrailingZeros64(m)]
	}
	for ; lanes != 0; lanes &= lanes - 1 {
		j := bits.TrailingZeros16(lanes)
		x := &p.after[j]
		bit := uint16(1) << j
		if x.Limit != 0 && f.Bytes > x.Limit {
			z.activeAfter &^= bit
			continue
		}
		if z.activeAfter&bit != 0 {
			var next uint16
			key := b
			if hit&x.EndClass != 0 {
				key = x.Terminal
			} else if key >= 128 && x.NonASCII != 0 {
				key = x.NonASCII
			}
			if key < 128 {
				next = x.Form.next[z.nextAfter[j]][key]
			}
			z.nextAfter[j] = next
			if next == 0 {
				z.activeAfter &^= bit
			} else {
				if x.Form.output[next] != 0 {
					out |= x.OnMatch
				}
				if hit&x.RequireAny != 0 {
					z.qualifiedAfter |= bit
				}
				if x.RequireAny == 0 || z.qualifiedAfter&bit != 0 {
					out |= x.Form.output[next] << x.Offset
				}
			}
		}
		if x.Trigger&hit != 0 && (!x.NonOverlapping || z.activeAfter&bit == 0) && (!x.First || z.openedAfter&bit == 0) {
			z.qualifiedAfter &^= bit
			z.openedAfter |= bit
			z.activeAfter |= bit
			z.nextAfter[j] = 1
		}
	}
	if out != 0 {
		if f.FirstAfter == 0 {
			f.FirstAfter = out & p.firstAfter
		}
		f.RepeatedAfter |= f.After & out
		f.After |= out
	}
	return out
}

// bindFork detaches mutable subordinate state. Immutable declarations are
// shared between continuations. Neither cursor can mutate the other.
func (r *languageCursor) bindFork(k int, dst *languageFork) {
	if from := dst.binding; from != nil {
		dst.binding = r.refStateAt(k)
		dst.binding.fork(from)
	}
	p := r.plan
	if p.inline != nil {
		if p.inline.Views&(1<<k) == 0 {
			dst.instructions = operandPrefix{}
			dst.facts.Inline = InlineFacts{}
		} else if parent := dst.instructions.run; parent != nil {
			dst.instructions.run = r.operandSlot(k)
			*dst.instructions.run = *parent
		}
	}
	if p.records != nil {
		r.forkRecords(k, &dst.records)
	}
	if q := dst.octet.matched; q != nil {
		dst.octet.matched = nil
		if p.octets.Views&(1<<k) != 0 {
			dst.octet.matched = r.octetLane(k)
			*dst.octet.matched = *q
		}
	}
	if q := dst.values; q != nil {
		dst.values = nil
		if p.span.Values.Views&(1<<k) != 0 {
			dst.values = r.spanLane(k)
			*dst.values = *q
		}
	}

}
