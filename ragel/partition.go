package ragel

import "errors"

// PartitionSpec describes soft and hard boundaries over one surface.
// Column width can choose either of two spacing policies, without
// restarting the lexer when the longer threshold is reached.
type PartitionSpec struct {
	SafePrefix                                               int // minimum retained width before backing up a hard cut
	PlainStop                                                uint16
	Surface                                                  SurfaceSpec
	Target, WideTarget, WideAfter, Short, MaxParts           int
	ParagraphMin, Backtrack, DepthLimit                      int
	Fence, Indent, Padding, Whitespace, Protected, DeepPairs string
	MaxIndent, MinRun                                        int
	Open, Close, AfterOpen                                   string
	Statement, Separator, RelaxClose, RelaxSpace, CR, Inline byte
}
type PartitionPlan struct {
	retainPrimary bool
	PartitionSpec
	table          *surfaceTable
	native         *partitionPlanNative
	flags          [256]uint16
	plainSafeMask  [4]uint64
	plainNoCutMask [4]uint64
	ahead          int
}

const (
	partRun uint16 = 1 << iota
	partIndent
	partPadding
	partSpace
	partProtected
	partDeep
	partOpenTail
	partPlainStep
	partQuotedStep
)

// CompilePartitions validates the maximum lookahead and compiles byte
// membership sets. Surface marker IDs belong to the parent lexer.
func CompilePartitions(s PartitionSpec) (*PartitionPlan, error) {
	if s.Target <= 0 || s.Short < 0 || s.Short > s.Target || s.WideTarget < s.Target || s.WideAfter < s.Target ||
		s.WideTarget > 65536 || s.MaxParts <= 0 || s.MaxParts > 65536 || s.ParagraphMin <= 0 ||
		s.SafePrefix < 0 || s.SafePrefix > s.Target || s.Backtrack < 0 || s.Backtrack >= s.Target || s.DepthLimit < 0 || s.MinRun < 2 || s.MaxIndent < 0 ||
		s.MaxIndent > 32 || s.MinRun > 32-s.MaxIndent || len(s.Close) > 32 || len(s.Open) > 31 ||
		(len(s.Close) == 0) != (len(s.Open) == 0) {
		return nil, errors.New("ragel: invalid partition bounds")
	}
	s.Surface.Markers, s.Surface.Interior = 0, 0
	table, err := compileSurface(&s.Surface, &grammarLexicon{})
	if err != nil {
		return nil, err
	}
	p := &PartitionPlan{PartitionSpec: s, table: table, ahead: max(3, s.MaxIndent+s.MinRun, len(s.Open)+1, len(s.Close))}
	for i, set := range []string{s.Fence, s.Indent, s.Padding, s.Whitespace, s.Protected, s.DeepPairs, s.AfterOpen} {
		for j := 0; j < len(set); j++ {
			p.flags[set[j]] |= 1 << i
		}
	}
	if p.PlainStop != 0 {
		for j, f := range table.Flags {
			if f&p.PlainStop == 0 {
				p.flags[j] |= partPlainStep
			}
		}
	}
	// Inside a quoted plain run these bytes leave all lexical state
	// unchanged. Escape and line boundaries still go through step.
	for b, fl := range table.flags {
		if fl&surfaceQuote == 0 && byte(b) != table.LineEnd && byte(b) != table.Escape {
			p.flags[b] |= partQuotedStep
		}
	}
	var open0Lo byte
	if len(p.Open) > 0 {
		open0Lo = p.Open[0] | 32
	}
	hasLineOpen := len(table.LineOpen) == 2
	hasBlockOpen := len(table.BlockOpen) == 2
	for b := 0; b < 256; b++ {
		fl := p.flags[b]
		bb := byte(b)
		plainSafe := p.PlainStop != 0 &&
			fl&partPlainStep != 0 &&
			table.Flags[b]&p.PlainStop == 0 &&
			fl&partRun == 0 &&
			(len(p.Open) == 0 || bb|32 != open0Lo) &&
			bb != table.LineEnd &&
			table.flags[b]&surfaceQuote == 0 &&
			table.paren[b] == 0 &&
			(!hasLineOpen || bb != table.LineOpen[0]) &&
			(!hasBlockOpen || bb != table.BlockOpen[0])
		if plainSafe {
			bit := uint64(1) << (uint(b) & 63)
			p.plainSafeMask[b>>6] |= bit
			if bb != p.Statement && bb != p.Separator &&
				bb != p.RelaxClose && bb != p.RelaxSpace {
				p.plainNoCutMask[b>>6] |= bit
			}
		}
	}
	p.native = buildPartitionPlanNative(p)
	return p, nil
}

type PartitionKind uint8

const (
	PartPlain PartitionKind = iota
	PartRun
	PartBlock
	PartParagraph
	PartStatement
)

type Partition struct {
	Start, End int
	Kind       PartitionKind
	Enclosed   bool
}
type PartitionFacts struct {
	Status    GrammarStatus
	Unclosed  bool
	Imbalance int
	parts     []Partition
}

func (s PartitionFacts) Count() int { return len(s.parts) }
func (s PartitionFacts) At(i int) (Partition, bool) {
	if i < 0 || i >= len(s.parts) {
		return Partition{}, false
	}
	return s.parts[i], true
}

type partitionCuts struct {
	explicit            bool
	parts               []Partition
	target, start, skip int
	overflow            bool
}

func (v *partitionCuts) emit(limit, end int, kind PartitionKind, enclosed bool) {
	if end <= v.start {
		return
	}
	if v.explicit || len(v.parts) < limit {
		v.parts = append(v.parts, Partition{v.start, end, kind, enclosed})
	} else {
		v.overflow = true
	}
	v.start = end
}

// Each width has its own boundary state after the first possible split.
// A tentative
// closing run records a checkpoint of the *cuts* only. A non-padding tail
// invalidates that close without replaying either the run or its prefix.
type boundaryState struct {
	escapeCut                                 int
	skipped                                   bool
	plain                                     bool
	plan                                      *PartitionPlan
	cuts, checkpoint                          partitionCuts
	safe, size, skip, depth, deep, excess     int
	nest                                      [8]int
	lineStart, line, block, escaped, enclosed bool
	quote, marker                             byte
	opening, closing, tail                    bool
	count, runStart                           int
}

type partitionCursor struct {
	// One envelope belongs to the unbroken parent, shared by all cut
	// policies. Neither skipped tokens nor the wide fork duplicate it.
	anchors       *intervalReader
	plan          *PartitionPlan
	at            int
	primary, wide boundaryState
	forked        bool
	facts         PartitionFacts
	nativeParts   partitionPartsBuf
}

func (c *partitionCursor) reset(p *PartitionPlan) {
	x, y, np := c.primary.cuts.parts[:0], c.wide.cuts.parts[:0], c.nativeParts.reset()
	*c = partitionCursor{plan: p, nativeParts: np}
	c.primary = boundaryState{plan: p, lineStart: true, cuts: partitionCuts{parts: x, target: p.Target}}
	c.wide.cuts.parts = y
}

func (c *partitionCursor) advance(src []byte, final bool) {
	end := len(src)
	// A closed input no longer needs speculative cuts for both widths.
	// Keep the common frontier through the exact width transition on
	// wide inputs. A source subscriber may still need the primary lane.
	if final && (end <= c.plan.WideAfter || c.plan.Target == c.plan.WideTarget) {
		c.primary.advanceClosedBuf(src, c.at, c.anchors, &c.nativeParts)
		c.at = end
		return
	}
	if !final {
		end -= c.plan.ahead - 1
	}
	for c.at < end {
		// While waiting for a width-sensitive transition both policies
		// have the same state. After the fork a closed wide parent with
		// no primary subscriber needs only the wide continuation.
		if final && c.forked && !c.plan.retainPrimary {
			c.wide.advanceClosedBuf(src, c.at, c.anchors, &c.nativeParts)
			c.at = end
			return
		}
		i := c.at
		c.at++
		if c.anchors != nil {
			c.anchors.capture(src[i], i+1)
		}
		// The prefix is common until a width-dependent transition is
		// reachable. The second policy then needs only the boundary state.
		if !c.forked && c.plan.Target != c.plan.WideTarget && i+1-c.primary.cuts.start >= c.plan.Target {
			c.forked = true
			dst := c.wide.cuts.parts[:0]
			c.wide = c.primary
			c.wide.cuts.parts = append(dst, c.primary.cuts.parts...)
			c.wide.cuts.target = c.plan.WideTarget
			if c.wide.closing {
				c.wide.checkpoint.parts = c.wide.cuts.parts[:len(c.wide.checkpoint.parts)]
				c.wide.checkpoint.target = c.plan.WideTarget
			}
		}
		safe := c.plan.flags[src[i]]&partProtected == 0
		if !c.forked || !final && i < c.plan.WideAfter || c.plan.retainPrimary {
			if safe {
				c.primary.safe = i + 1
			}
			if i >= c.primary.skip {
				c.primary.step(i, src)
			}
		}
		if c.forked {
			if safe {
				c.wide.safe = i + 1
			}
			if i >= c.wide.skip {
				c.wide.step(i, src)
			}
		}
	}
}

// advanceClosed fuses the plain self-loop with the last eligible
// split position. The width boundary is tested before each transition.
func (c *boundaryState) advanceClosed(src []byte, i int, anchors *intervalReader) {
	c.advanceClosedBuf(src, i, anchors, nil)
}

func (c *boundaryState) advanceClosedBuf(src []byte, i int, anchors *intervalReader, nativeBuf *partitionPartsBuf) {
	if anchors != nil && i < len(src) {
		anchors.captureClosed(src, i)
	}
	if nativeBuf != nil && c.advanceClosedNative(src, i, nativeBuf) {
		return
	}
	p := c.plan
	for i < len(src) {
		if c.plain && !c.line && !c.block && !c.closing && !c.escaped && c.escapeCut == 0 && i >= c.skip && i >= c.cuts.start {
			stop, allowed := c.cuts.start+c.cuts.target, partPlainStep
			if c.quote != 0 {
				// The symbol completing the double-width interval owns the cut.
				stop += c.cuts.target - 1
				allowed = partQuotedStep
			}
			end := min(len(src), stop)
			for i < end {
				b := src[i]
				flags := p.flags[b]
				if flags&allowed == 0 {
					break
				}
				i++
				if flags&partProtected == 0 {
					c.safe = i
				}
			}
			if i == len(src) {
				break
			}
		}
		if p.flags[src[i]]&partProtected == 0 {
			c.safe = i + 1
		}
		if i >= c.skip {
			c.step(i, src)
		}
		i++
	}
}

func (r *partitionCursor) plain(n int, short SurfaceFacts) bool {
	return n <= r.plan.Short && short.Committed && !short.Marked
}

func (r *partitionCursor) finish(src []byte, short SurfaceFacts) {
	p, n := r.plan, len(src)
	if r.plain(n, short) {
		v := &r.primary.cuts
		v.parts = v.parts[:0]
		v.start = 0
		v.emit(p.MaxParts, n, PartPlain, false)
		r.facts = PartitionFacts{parts: v.parts, Unclosed: short.Unclosed, Imbalance: short.Imbalance}
		return
	}
	r.advance(src, true)
	c := &r.primary
	if n > p.WideAfter && r.forked {
		c = &r.wide
	}
	if c.closing && c.count >= c.size {
		c.closeRun(n)
	}
	v := &c.cuts
	k := PartPlain
	switch {
	case c.marker != 0:
		k = PartRun
	case c.enclosed:
		k = PartBlock
	case v.start != 0:
		k = PartParagraph
	}
	fenced := c.marker != 0 || c.enclosed
	v.emit(p.MaxParts, n, k, fenced)
	r.facts = PartitionFacts{parts: v.parts, Unclosed: !fenced && c.quote != 0, Imbalance: c.depth + c.excess}
	if v.overflow {
		r.facts.Status = Overflow
	}
}

func (c *boundaryState) emit(end int, k PartitionKind, fenced bool) {
	c.cuts.emit(c.plan.MaxParts, end, k, fenced)
}

func (c *boundaryState) closeRun(end int) {
	c.cuts = c.checkpoint
	c.emit(end, PartRun, true)
	c.marker, c.quote = 0, 0
	c.escaped, c.closing, c.lineStart = false, false, true
}

func (c *boundaryState) run(i int, src []byte) bool {
	p := c.plan
	b := src[i]
	if !c.opening && !c.closing {
		if !c.lineStart || c.enclosed || c.quote != 0 && c.quote != p.Inline ||
			p.flags[b]&(partRun|partIndent) == 0 {
			return false
		}
		j := i
		for j < len(src) && j-i < p.MaxIndent && p.flags[src[j]]&partIndent != 0 {
			j++
		}
		if len(src)-j < p.MinRun || p.flags[src[j]]&partRun == 0 {
			return false
		}
		for k := 1; k < p.MinRun; k++ {
			if src[j+k] != src[j] {
				return false
			}
		}
		if c.marker == 0 {
			c.emit(i, PartParagraph, false)
			c.skipped = true
			c.opening, c.marker = true, src[j]
			c.quote, c.escaped = 0, false
		} else if c.marker == src[j] {
			c.closing = true
			c.checkpoint = c.cuts
		} else {
			return false
		}
		c.runStart, c.count, c.tail = j, 0, false
	}
	if i < c.runStart {
		return c.opening
	}
	if !c.tail && b == c.marker {
		c.count++
		return c.opening
	}
	c.tail = true
	if b == p.Surface.LineEnd {
		if c.opening {
			c.opening, c.lineStart, c.size = false, true, c.count
			return true
		}
		if c.count >= c.size {
			c.closeRun(i + 1)
			return true
		}
		c.closing = false
	} else if c.closing && p.flags[b]&partPadding == 0 {
		c.closing = false
	}
	return c.opening
}

func partFold(src []byte, lit string) bool {
	if len(src) < len(lit) {
		return false
	}
	for i := 0; i < len(lit); i++ {
		x, y := src[i], lit[i]
		if x != y && (x|32 != y|32 || x|32 < 'a' || x|32 > 'z') {
			return false
		}
	}
	return true
}
func partAlpha(x byte) bool { return 'a' <= x|32 && x|32 <= 'z' }
func (c *boundaryState) step(i int, src []byte) {
	p := c.plan
	t := p.table
	b := src[i]
	lf := b == t.LineEnd
	if c.line {
		if lf {
			c.line, c.lineStart = false, true
			if !c.enclosed {
				if i+1-c.cuts.start >= c.cuts.target {
					c.emit(i+1, PartStatement, false)
				}
			}
		}
		return
	}
	if c.block {
		if len(t.BlockClose) == 2 && b == t.BlockClose[0] && i+1 < len(src) && src[i+1] == t.BlockClose[1] {
			c.block, c.skip = false, i+2
		} else if lf {
			c.lineStart = true
		}
		return
	}
	v := &c.cuts
	if i < v.start {
		return
	}
	// A block keyword is admitted at a token boundary, not within a
	// pending plain token. Delimiters still drive the ordinary lexer.
	plain := c.plain
	c.plain = false
	if !plain && c.run(i, src) {
		c.escapeCut = 0
		return
	}
	if c.escapeCut != 0 {
		v.emit(p.MaxParts, c.escapeCut, PartStatement, false)
		c.escapeCut = 0
	}
	if !plain && c.marker == 0 && c.quote == 0 && p.Open != "" && len(src)-i >= max(len(p.Open)+1, len(p.Close)) {
		if !c.enclosed && partFold(src[i:], p.Open) && p.flags[src[i+len(p.Open)]]&partOpenTail != 0 {
			c.emit(i, PartParagraph, false)
			c.enclosed = true
		} else if c.enclosed && partFold(src[i:], p.Close) {
			c.skipped = true
			c.skip = i + len(p.Close)
			c.emit(c.skip, PartBlock, true)
			c.enclosed = false
			return
		}
	}
	if p.PlainStop != 0 && c.quote == 0 && i-v.start < v.target && t.Flags[b]&p.PlainStop == 0 &&
		(plain || !c.lineStart || p.flags[b]&partRun == 0 && (len(p.Open) == 0 || b != p.Open[0])) && !c.closing {
		c.plain = true
		return
	}
	quoted := c.quote != 0
	if quoted {
		if lf {
			c.lineStart = true
		}
		if c.escaped {
			c.escaped = false
			// The escape and its follower are indivisible. Reaching
			// the width here closes before the next symbol. Deferring
			// to that symbol would charge it to the previous interval.
			if i+1-v.start >= 2*v.target && i+1 < len(src) {
				k := PartStatement
				if c.marker != 0 {
					k = PartRun
				}
				end := i + 1
				if (p.SafePrefix == 0 || end-v.start > p.Backtrack+p.SafePrefix) && end-c.safe <= p.Backtrack && c.safe > v.start {
					end = c.safe
				}
				// A following run opener owns the boundary at this
				// position. Keep the width tentative for one symbol.
				if c.marker == 0 && !c.enclosed && c.lineStart && c.quote == p.Inline {
					c.escapeCut = end
				} else {
					v.emit(p.MaxParts, end, k, c.marker != 0 || c.enclosed)
				}
			}
			return
		}
		if b == t.Escape {
			c.escaped = true
			return
		}
		// A candidate run at the end of ordinary quoted text cannot
		// begin a fresh line, even if an earlier escaped newline left
		// the start-of-line state pending.
		c.plain = !lf && t.flags[b]&surfaceQuote == 0
		if b == c.quote || lf && (c.marker == 0 || c.quote != p.Inline) {
			c.quote = 0
		}
	} else {
		if lf {
			c.lineStart = true
		} else if p.flags[b]&partSpace == 0 {
			c.lineStart = false
		}
		if c.marker == 0 && i+1 < len(src) {
			if len(t.LineOpen) == 2 && b == t.LineOpen[0] && src[i+1] == t.LineOpen[1] && (i == 0 || src[i-1] != t.ExceptBeforeLine) {
				c.line, c.skip = true, i+2
				return
			}
			if len(t.BlockOpen) == 2 && b == t.BlockOpen[0] && src[i+1] == t.BlockOpen[1] {
				c.block, c.skip = true, i+2
				return
			}
		}
		if t.flags[b]&surfaceQuote != 0 && (b != p.Inline || c.marker == 0) {
			infix := b == t.Infix && i > 0 && i+1 < len(src) && partAlpha(src[i-1]) && partAlpha(src[i+1]) &&
				(t.flags[src[i-1]]&surfacePrefix == 0 || i > 1 && partAlpha(src[i-2]))
			if !infix {
				c.quote = b
			}
		} else if m := t.paren[b]; m != 0 {
			if m > 0 {
				c.nest[m-1]++
				c.depth++
				if p.flags[b]&partDeep != 0 {
					c.deep++
				}
			} else if c.nest[-m-1] > 0 {
				c.nest[-m-1]--
				c.depth--
				if p.flags[b]&partDeep != 0 {
					c.deep--
				}
			} else {
				c.excess++
			}
		}
	}
	paragraph := 0
	fenced := c.marker != 0 || c.enclosed
	if lf && !fenced && (!quoted || c.depth == 0) && i+1 < len(src) {
		if src[i+1] == t.LineEnd {
			paragraph = i + 2
		} else if i+2 < len(src) && src[i+1] == p.CR && src[i+2] == t.LineEnd {
			paragraph = i + 3
		}
	}
	{
		n := i + 1 - v.start
		if paragraph != 0 && n >= min(v.target/2, p.ParagraphMin) {
			v.emit(p.MaxParts, paragraph, PartParagraph, false)
			return
		}
		if n < v.target {
			return
		}
		k := PartStatement
		if c.marker != 0 {
			k = PartRun
		}
		if !quoted {
			switch {
			case b == p.Statement && (c.depth <= p.DepthLimit || n >= v.target+v.target/4):
			case lf:
				if c.marker == 0 && c.deep == 0 {
					k = PartParagraph
				}
			case (b == p.Separator || b == p.Statement) && i > v.start && t.paren[src[i-1]] < 0:
				k = PartStatement
			case n >= v.target+v.target*2/5 && (b == p.Separator || b == p.RelaxClose || b == p.RelaxSpace && c.depth == 0):
				k = PartStatement
			default:
				if n < 2*v.target {
					return
				}
			}
		} else if n < 2*v.target {
			return
		}
		end := i + 1
		if n >= 2*v.target && end < len(src) && (p.SafePrefix == 0 || end-v.start > p.Backtrack+p.SafePrefix) && end-c.safe <= p.Backtrack && c.safe > v.start {
			end = c.safe
			// A protected suffix already consumed after the chosen cut
			// continues an ordinary token in the next section.
			if !quoted && end < i+1 {
				c.plain = true
			}
		}
		v.emit(p.MaxParts, end, k, fenced)
	}
}

// Partitions borrows immutable, view-relative intervals until the next
// field. It never exposes source text or the action workspace.
func (a FlowActions) Partitions() PartitionFacts {
	if a.state == nil || a.state.plan == nil || a.state.plan.parts == nil {
		return PartitionFacts{Status: Invalid}
	}
	if a.state.status != 0 {
		return PartitionFacts{Status: a.state.status}
	}
	if a.state.plainPartReady {
		return a.state.plainFacts
	}
	if a.state.parts == nil {
		return PartitionFacts{Status: Invalid}
	}
	return a.state.parts.facts
}
