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
}
type languageNode struct {
	fold *termFoldPlan
	LanguageView
	// include all descendants in the activation set until a path
	// diverges. A newly forked path borrows its parent's prior reduction.
	forks     [256]uint16
	passMask  [4]uint64
	forkMask  [4]uint64
	subtree   uint16
	ancestors uint16
	next      [16]uint8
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
			switch {
			case n.fold != nil && n.fold.starts(byte(k)), n.Omit[k>>6]&(1<<(k&63)) != 0, n.Escape != nil && k == '\\', n.Percent != nil && n.Percent.literal[k] != uint16(k), n.DropOpen != "" && k == int(n.DropOpen[0]):
				// The parent gets the first chance to transform a symbol.
				// Descendants see its output, never the consumed symbol.
				parent.forks[k] |= bit
			default:
				parent.forks[k] |= f
			}
		}
	}
	p.nodes[0].ancestors = 1
	for j := 1; j < len(p.nodes); j++ {
		anc := uint16(1) << uint(j)
		for cur := p.nodes[j].Parent; ; {
			anc |= uint16(1) << uint(cur)
			if cur == 0 {
				break
			}
			cur = p.nodes[cur].Parent
		}
		p.nodes[j].ancestors = anc
		for k := 0; k < 256; k++ {
			if p.nodes[0].forks[k]&anc != 0 {
				p.nodes[j].forkMask[k>>6] |= uint64(1) << (k & 63)
			}
		}
		n := &p.nodes[j]
		if n.fold == nil {
			for b := 0; b < 256; b++ {
				pass := true
				switch {
				case n.DropOpen != "":
					pass = b != int(n.DropOpen[0])
				case n.Omit != [4]uint64{}:
					pass = n.Omit[b>>6]&(uint64(1)<<uint(b&63)) == 0
				case n.Escape != nil:
					pass = b != '\\'
				case n.Percent != nil:
					pass = b != '%' && n.Percent.literal[b] == uint16(b)
				}
				if pass {
					n.passMask[b>>6] |= uint64(1) << uint(b&63)
				}
			}
		}
	}
	p.native = buildLangPlanNative(p)
	return p, nil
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
	fold termFoldState
	languageState
	buf      [16]byte
	n, close uint8
	inside   bool
	links    uint16
}
type languageCursor struct {
	refBank      [16]*refState
	operandBank  [16]*operandScan
	octets       [16]*octetBody
	spans        [16]*spanValues
	bank         [48]*radixRecordScan
	plan         *LanguagePlan
	cells        []languageFork
	native       *langNativeState
	active       uint16
	allowMask    uint16
	computedMask uint16
	closed       bool
}

func (r *languageCursor) reset(p *LanguagePlan) {
	cells := r.cells
	if cap(cells) < len(p.nodes) {
		cells = make([]languageFork, len(p.nodes))
	} else {
		cells = cells[:len(p.nodes)]
		clear(cells)
	}
	*r = languageCursor{refBank: r.refBank, operandBank: r.operandBank, octets: r.octets, spans: r.spans, bank: r.bank, plan: p, cells: cells, native: r.native, active: 1, allowMask: ^uint16(0)}
}
func (r *languageCursor) push(b byte) {
	if r != nil && !r.closed {
		r.emit(0, b)
	}
}
func (r *languageCursor) pushSpan(src []byte) {
	if r == nil || r.closed || len(src) == 0 {
		return
	}
	z0 := &r.cells[0]
	i := 0
	for i < len(src) {
		rem := len(src) - i
		if rem >= 48 {
			if z0.links == 0 {
				if k := r.runViewNative(0, src[i:]); k > 0 {
					i += k
					continue
				}
			} else if k := r.tryPassThroughSpan(src[i:]); k > 0 {
				i += k
				continue
			}
		}
		r.emit(0, src[i])
		i++
	}
}

func (r *languageCursor) tryPassThroughSpan(src []byte) int {
	p := r.plan
	if p.native == nil {
		return 0
	}
	var views [16]int
	var foldViews [16]int
	nv, nfv := 0, 0
	combinedPass := [4]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
	queue := r.cells[0].links
	for queue != 0 {
		k := bits.TrailingZeros16(queue)
		queue &^= 1 << uint(k)
		nd := &p.nodes[k]
		cell := &r.cells[k]
		if nd.fold != nil {
			if cell.fold.Status == 0 {
				foldViews[nfv] = k
				nfv++
			}
			continue
		}
		if cell.n != 0 || cell.inside {
			return 0
		}
		combinedPass[0] &= nd.passMask[0]
		combinedPass[1] &= nd.passMask[1]
		combinedPass[2] &= nd.passMask[2]
		combinedPass[3] &= nd.passMask[3]
		views[nv] = k
		nv++
		queue |= cell.links
	}
	limit := len(src)
	if p.clipAt > 0 && r.cells[0].facts.Bytes < p.clipAt {
		if toClip := p.clipAt - r.cells[0].facts.Bytes - 1; toClip < limit {
			limit = toClip
		}
	}
	if limit < 48 {
		return 0
	}
	unactive := ^r.active
	if r.allowMask != 0 {
		unactive &= r.allowMask
	}
	k := 0
	for k < limit {
		b := src[k]
		if combinedPass[b>>6]&(uint64(1)<<uint(b&63)) == 0 {
			break
		}
		if p.nodes[0].forks[b]&unactive != 0 {
			break
		}
		bad := false
		for j := 0; j < nv; j++ {
			if p.nodes[views[j]].forks[b]&unactive != 0 {
				bad = true
				break
			}
		}
		if bad {
			break
		}
		k++
	}
	if k < 48 {
		return 0
	}
	chunk := src[:k]
	for j := 0; j < nfv; j++ {
		fv := foldViews[j]
		nd := &p.nodes[fv]
		cell := &r.cells[fv]
		for _, b := range chunk {
			cell.foldStep(nd.fold, p.terms, b, false)
			if cell.fold.Status != 0 {
				r.cells[nd.Parent].links &^= 1 << uint(fv)
				break
			}
		}
	}
	r.emitFlatSpan(0, chunk)
	for j := 0; j < nv; j++ {
		r.emitFlatSpan(views[j], chunk)
	}
	return k
}

func (r *languageCursor) emitFlatSpan(viewIdx int, chunk []byte) {
	i := 0
	for i < len(chunk) {
		if len(chunk)-i >= 48 {
			if k := r.runViewNative(viewIdx, chunk[i:]); k > 0 {
				i += k
				continue
			}
		}
		savedLinks := r.cells[viewIdx].links
		r.cells[viewIdx].links = 0
		r.emit(viewIdx, chunk[i])
		r.cells[viewIdx].links |= savedLinks
		i++
	}
}
func (r *languageCursor) emit(i int, b byte) {
	p, z := r.plan, &r.cells[i]
	// A child owns its path from the first nonidentity transition.
	for mask := p.nodes[i].forks[b] & r.allowMask &^ r.active; mask != 0; mask &= mask - 1 {
		k := bits.TrailingZeros16(mask)
		parent := p.nodes[k].Parent
		for r.active&(1<<parent) == 0 {
			parent = p.nodes[parent].Parent
		}
		if parent != i {
			continue
		}
		dst := &r.cells[k]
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
			r.transform(bits.TrailingZeros16(m), b, false)
		}
	}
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
		if b < 128 {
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
	if p.radix != nil {
		z.series.put(p.radix, &f.Radix, b, f.Bytes)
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
		next, a, c := p.terms.Step(z.word, b)
		z.word = next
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
			if b < 128 {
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
	if i == 0 && p.clipAt == f.Bytes {
		r.sealPrefixes(z)
	}
}

// A leaf that has not diverged yet takes a fork of the source facts at
// the boundary. A transformed leaf keeps its decoder state, including
// unfinished escapes, until finish drains its own pending events.
// No later event (even a new opener) reaches this leaf.
func (r *languageCursor) sealPrefixes(z *languageFork) {
	m := r.plan.clipLeaves & r.allowMask
	z.links &^= m
	for v := m &^ r.active; v != 0; v &= v - 1 {
		k := bits.TrailingZeros16(v)
		dst := &r.cells[k]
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

// runRootOnly evaluates only root view 0 without forking or running any
// transformed child views, producing bit-identical facts for view 0.
func (r *languageCursor) runRootOnly(data []byte) {
	p, z := r.plan, &r.cells[0]
	f := &z.facts
	needOctets := p.octets != nil && p.octets.Views&1 != 0
	records := p.records != nil && p.records.Views&1 != 0
	directRec := records && p.records.Direct != 0
	prefix := p.prefix
	radix := p.radix
	inline := p.inline
	needInline := inline != nil && inline.Views&1 != 0
	terms := p.terms
	counted := p.counted
	binding := p.binding
	scope := p.scope
	spanVal := p.span.Values
	needSpanVal := spanVal != nil && spanVal.Views&1 != 0
	spanWhole := p.span.Whole
	forms := p.forms
	hasForms := len(forms) > 0
	anchor := p.anchor
	hasFormsOrAnchor := hasForms || anchor != nil
	endsOrOpeners := p.ends | p.openers

	var termFast []uint16
	var termAlpha *[256]byte
	var termOut [][2]uint64
	var termOutShift uint8
	fastTerms := terms != nil && len(terms.fastTrans) > 0 && terms.rowShift == 0
	if fastTerms {
		termFast = terms.fastTrans
		termAlpha = &terms.alpha
		termOut = terms.output
		termOutShift = terms.outputShift & literalShiftMask
	}
	var pfxNext [][256]uint16
	var pfxOut []uint64
	if prefix != nil {
		pfxNext = prefix.Starts.next
		pfxOut = prefix.Starts.output
	}
	m0, m1, m2, m3 := f.Mask[0], f.Mask[1], f.Mask[2], f.Mask[3]
	nBytes := f.Bytes
	savedAllow := r.allowMask
	r.allowMask = 1
	for idx := 0; idx < len(data); {
		if p.native != nil && len(data)-idx >= 48 {
			f.Bytes = nBytes
			f.Mask[0], f.Mask[1], f.Mask[2], f.Mask[3] = m0, m1, m2, m3
			if k := r.runViewNative(0, data[idx:]); k > 0 {
				nBytes = f.Bytes
				m0, m1, m2, m3 = f.Mask[0], f.Mask[1], f.Mask[2], f.Mask[3]
				idx += k
				continue
			}
		}
		b := data[idx]
		idx++
		if needOctets {
			f.Bytes = nBytes
			r.octet(0, &z.octet, nBytes, b)
		}
		if prefix != nil && (f.Prefix == 0 || records) {
			if nBytes == 0 {
				z.prefix = 1
			}
			if z.remain != 0 {
				if prefix.Continue[b>>6]&(1<<(b&63)) == 0 {
					z.remain = 0
				} else {
					z.remain >>= 1
				}
			}
			if b < 128 {
				z.prefix = pfxNext[z.prefix][b]
			} else {
				z.prefix = 1
			}
			hits := pfxOut[z.prefix]
			if records {
				f.Bytes = nBytes
				r.observeRecords(0, &z.records, b, nBytes, hits)
			}
			if q := prefix.Capture; q != nil {
				z.capture.put(q, &f.Embedded, b, hits)
				hits &^= q.Open | q.Again
			}
			z.remain |= hits
			f.Prefix |= z.remain & 1
		}
		if radix != nil {
			z.series.put(radix, &f.Radix, b, nBytes)
		}
		if nBytes < 2 {
			f.Head |= p.heads[nBytes][b]
		}
		if directRec && (nBytes == 1 || z.records.direct != nil) {
			f.Bytes = nBytes
			r.directRecord(0, &z.records, nBytes, f.Head, b)
		}
		nBytes++
		bit := uint64(1) << (b & 63)
		if b < 128 {
			if b < 64 {
				m0 |= bit
			} else {
				m1 |= bit
			}
		} else if b < 192 {
			m2 |= bit
		} else {
			m3 |= bit
		}
		if needInline && (b >= 128 || z.instructions.run != nil || z.instructions.width != 0 || inline.Start[b>>6]&bit != 0) {
			f.Bytes = nBytes
			r.observeInstruction(0, b, false)
		}
		if terms != nil {
			var a, c uint64
			if fastTerms {
				x := termFast[int(z.word)|int(termAlpha[b])]
				st := x & 0x7fff
				z.word = st
				if x >= 0x8000 {
					v := &termOut[st>>termOutShift]
					a, c = v[0], v[1]
				}
			} else {
				z.word, a, c = terms.Step(z.word, b)
			}
			if a|c != 0 {
				f.Repeated |= f.Terms[0] & a
				f.Terms[0] |= a
				f.Terms[1] |= c
			}
			if counted != nil {
				if a == 0 && z.counted.body.phase == 0 && z.counted.begin == 0 {
					z.counted.preceding = (z.counted.preceding << 1) | ((counted.Boundary[b>>6] >> (b & 63)) & 1)
				} else {
					z.counted.put(counted, b, a, nBytes, &f.Counted)
				}
			}
			prior := z.activeAfter
			var accepted uint64
			if prior != 0 || p.triggers&a != 0 {
				accepted = z.observeAfter(p, a, b)
			}
			if binding != nil && (z.binding != nil || prior&binding.lanes != 0) {
				f.Bytes = nBytes
				r.refStep(0, b, a, c, accepted, prior)
			}
			if scope != nil {
				if z.inScope {
					if scope.End[b>>6]&bit != 0 {
						z.inScope = false
					} else if a|c != 0 {
						f.Scoped[0] |= a
						f.Scoped[1] |= c
					}
				}
				if scope.Begin[b>>6]&bit != 0 {
					z.inScope = true
				}
			}
			if needSpanVal {
				if z.values == nil && a&p.span.After == 0 {
					z.reject = z.reject<<1 | ((spanVal.Before[b>>6] >> (b & 63)) & 1)
				} else {
					f.Bytes = nBytes
					r.spanSymbol(0, z, b, a)
				}
			}
			if spanWhole != nil && (z.inSpan || a&p.span.After != 0) {
				z.observeSpan(&p.span, a, b)
			}
		}
		if hasFormsOrAnchor {
			var out uint64
			if hasForms {
				if b < 128 {
					z.form = forms[z.form].next[b]
				} else {
					z.form = 0
				}
				out = forms[z.form].output
			}
			if anchor != nil && (nBytes == 1 || z.anchor != 0) {
				if nBytes == 1 {
					z.anchor = 1
				}
				z.anchor = anchor.next[z.anchor][b]
				out |= anchor.output[z.anchor]
			}
			if z.prior != 0 {
				z.prior &^= p.clearOrder[b]
			}
			if out != 0 {
				if out&endsOrOpeners != 0 {
					for k, x := range p.orders {
						ready := f.Forms&x.First != 0
						current := out&x.First != 0
						if x.FirstThrough != 0 || x.Reset != [4]uint64{} {
							ready = z.prior&(1<<k) != 0
							current = current && (x.FirstThrough == 0 || nBytes <= x.FirstThrough)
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
		}
	}
	r.allowMask = savedAllow
	f.Bytes = nBytes
	f.Mask[0], f.Mask[1], f.Mask[2], f.Mask[3] = m0, m1, m2, m3
	r.finish()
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
