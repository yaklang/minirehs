package minirehs

import (
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

// Compile-time A/B switch. Published databases contain only immutable plans.
var roseChainEnabled = true

// Each slot is an OR. Keep the existing primary set and select just one
// additional factor with at most two alternatives. The primary OR still
// schedules verification, so auxiliary hits never dispatch a rule themselves.
type chainSpec struct {
	pattern        int
	prefix         bool // left slot must start at byte zero
	factors        [2][]string
	minGap, maxGap int32
	head, tail     int32 // outside the first/last literal for existence only
}

func concatTerms(re *syntax.Regexp, terms *[]*syntax.Regexp) {
	switch re.Op {
	case syntax.OpConcat, syntax.OpCapture:
		for _, sub := range re.Sub {
			concatTerms(sub, terms)
		}
	default:
		*terms = append(*terms, re)
	}
}

func sameFactor(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, lit := range a {
		if !slices.Contains(b, lit) {
			return false
		}
	}
	return true
}

// Count required runes, each of which consumes at least one original byte.
// This bound also holds for invalid UTF-8 and width-changing Unicode folds.
func chainMinBytes(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpCharClass:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return chainMinBytes(re.Sub[0])
	case syntax.OpRepeat:
		return int(min(int64(litWindowCap), int64(re.Min)*int64(chainMinBytes(re.Sub[0]))))
	case syntax.OpConcat:
		n := 0
		for _, sub := range re.Sub {
			n = min(litWindowCap, n+chainMinBytes(sub))
		}
		return n
	case syntax.OpAlternate:
		n := litWindowCap
		for _, sub := range re.Sub {
			n = min(n, chainMinBytes(sub))
		}
		return n
	}
	return 0
}

// For existence a leading/trailing optional term can take zero copies. Only
// trim at the outer edge: an optional term between required terms can be
// essential. Callers applying these bounds exclude assertion and text anchors.
func chainOuterWidth(terms []*syntax.Regexp, prefix bool, residue int) int32 {
	for len(terms) > 0 {
		i := 0
		if !prefix {
			i = len(terms) - 1
		}
		re := terms[i]
		if re.Op != syntax.OpStar && re.Op != syntax.OpQuest && !(re.Op == syntax.OpRepeat && re.Min == 0) {
			break
		}
		if prefix {
			terms = terms[1:]
		} else {
			terms = terms[:i]
		}
	}
	w, ok := sumWidthRange(terms, 0, len(terms))
	if residue < 0 || !ok || w > litWindowCap-residue {
		return -1
	}
	return int32(w + residue)
}

func extractOrderedChainPlan(re *syntax.Regexp, cp *compiledPattern, minLen int) (chainSpec, bool) {
	var plan chainSpec
	if re == nil || len(cp.literals) == 0 || len(cp.literals) > 64 {
		return plan, false
	}
	var terms []*syntax.Regexp
	concatTerms(re, &terms)
	type candidate struct {
		pos, residue int
		lits         []string
	}
	var primary, second candidate
	for i, term := range terms {
		// A factor inside a term need not cover the entire term. Its other
		// bytes can occur on either side, so include the full residual width.
		factors := extractRequiredLiteralFactors(term, minLen)
		for _, lits := range factors {
			if len(lits) > max(2, len(cp.literals)) {
				continue
			}
			c := candidate{pos: i, lits: lits, residue: -1}
			if w, ok := maxByteWidth(term); ok && w <= litWindowCap {
				c.residue = w - minLiteralLen(lits)
			}
			if sameFactor(lits, cp.literals) {
				if primary.lits == nil {
					primary = c
				}
				continue
			}
			if len(lits) > 2 || minLiteralLen(lits) < 2 {
				continue
			}
			if second.lits == nil || minLiteralLen(lits) > minLiteralLen(second.lits) {
				second = c
			}
		}
	}
	if primary.lits == nil || second.lits == nil || primary.pos == second.pos {
		return plan, false
	}
	a, b := primary, second
	if a.pos > b.pos {
		a, b = b, a
	}
	gap := terms[a.pos+1 : b.pos]
	plan.pattern = cp.idx
	plan.factors = [2][]string{a.lits, b.lits}
	for _, sub := range gap {
		plan.minGap = int32(min(litWindowCap, int(plan.minGap)+chainMinBytes(sub)))
	}
	plan.maxGap = -1
	if w, ok := sumWidthRange(gap, 0, len(gap)); ok && a.residue >= 0 && b.residue >= 0 && w <= litWindowCap-a.residue-b.residue {
		plan.maxGap = int32(w + a.residue + b.residue)
	}
	plan.head = chainOuterWidth(terms[:a.pos], true, a.residue)
	plan.tail = chainOuterWidth(terms[b.pos+1:], false, b.residue)
	plan.prefix = terms[0].Op == syntax.OpBeginText && plan.head == 0
	return plan, true
}

type chainPlan struct {
	pattern                    int32
	start                      int32 // offset into chainIndex.slots
	prefix                     bool
	split, count               uint8
	minGap, maxGap, head, tail int32
}
type chainIndex struct {
	slots                []int32
	historyFor           []int32 // one-based only for literals used by finite-gap joins
	histories            int
	plans                []chainPlan
	byPattern, byLiteral []int32  // one-based, zero = no chain/unused literal
	literals             []string // only participating literals
}

func buildChainIndex(li *literalIndex, specs []chainSpec, n int) chainIndex {
	var c chainIndex
	if len(specs) == 0 {
		return c
	}
	ids := make(map[string]int, len(li.literals))
	shortest := 4 // Teddy chooses min(4, shortest literal).
	for id, s := range li.literals {
		ids[s] = id
		shortest = min(shortest, len(s))
	}
	// Above the indexed-confirmation threshold, keep the original SIMD mask
	// and hash-length set. A new secondary may reuse an existing fingerprint.
	// Below it, never cross into a different confirmation order.
	base := len(li.literals)
	prefixes := make(map[string]bool)
	var lengths [17]bool
	indexed := base > 256 && shortest >= 2
	if indexed {
		for _, lit := range li.literals {
			prefixes[lit[:shortest]] = true
			lengths[min(len(lit), 16)] = true
		}
	}
	slots := make(map[string]int32)
	for _, spec := range specs {
		additions := 0
		eligible := true
		for k, lits := range spec.factors {
			if k == 0 && spec.prefix {
				continue
			}
			for _, lit := range lits {
				if _, ok := ids[lit]; ok {
					continue
				}
				additions++
				if len(lit) < shortest || indexed && (!prefixes[lit[:shortest]] || !lengths[min(len(lit), 16)]) {
					eligible = false
				}
			}
		}
		if !eligible || (shortest >= 2 && base <= 256 && len(li.literals)+additions > 256) {
			continue
		}
		if c.plans == nil {
			c.byPattern = make([]int32, n)
			c.byLiteral = make([]int32, len(li.literals))
		}
		p := chainPlan{start: int32(len(c.slots)), prefix: spec.prefix, pattern: int32(spec.pattern), split: uint8(len(spec.factors[0])), minGap: spec.minGap, maxGap: spec.maxGap, head: spec.head, tail: spec.tail}
		for k, factor := range spec.factors {
			for _, lit := range factor {
				slot, ok := slots[lit]
				if !ok {
					slot = int32(len(c.literals))
					c.literals = append(c.literals, lit)
					c.historyFor = append(c.historyFor, 0)
					slots[lit] = slot
				}
				if k != 0 || !spec.prefix {
					id, ok := ids[lit]
					if !ok {
						id = len(li.literals)
						ids[lit] = id
						li.literals = append(li.literals, lit)
						li.litToPat = append(li.litToPat, nil)
						c.byLiteral = append(c.byLiteral, 0)
					}
					c.byLiteral[id] = slot + 1
					if p.maxGap >= 0 && c.historyFor[slot] == 0 {
						c.histories++
						c.historyFor[slot] = int32(c.histories)
					}
				}
				c.slots = append(c.slots, slot)
				p.count++
			}
		}
		c.plans = append(c.plans, p)
		c.byPattern[p.pattern] = int32(len(c.plans))
	}
	li.chainPrefixes = len(c.plans) > 0
	return c
}

type chainHitRange struct {
	gen    uint32
	bounds [2]int32
}

type chainEnds struct {
	unordered bool
	ends      []int32
}
type chainResult struct {
	gen    uint32
	lo, hi int32
}
type chainScratch struct {
	endCapacity uint64
	gen         uint32
	ranges      []chainHitRange
	lists       []chainEnds
	results     []chainResult
}

func (s *chainScratch) reserve(c *chainIndex) {
	if len(s.ranges) < len(c.literals) {
		s.ranges = make([]chainHitRange, len(c.literals))
	}
	if len(s.lists) < c.histories {
		s.lists = make([]chainEnds, c.histories)
		s.endCapacity = 0
	}
	if len(s.results) < len(c.plans) {
		s.results = make([]chainResult, len(c.plans))
	}
}

func (s *chainScratch) collect(c *chainIndex, hits []litHit) {
	s.reserve(c)
	s.gen++
	if s.gen == 0 {
		clear(s.ranges)
		clear(s.results)
		s.gen = 1
	}
	for _, h := range hits {
		if uint(h.litID) >= uint(len(c.byLiteral)) {
			continue
		}
		id := c.byLiteral[h.litID]
		if id == 0 {
			continue
		}
		slot := id - 1
		r := &s.ranges[slot]
		fresh := r.gen != s.gen
		r.gen = s.gen
		history := c.historyFor[slot]
		if history == 0 {
			// With no upper gap bound, the earliest left and latest right
			// are a witness exactly when any feasible pair exists.
			if fresh {
				r.bounds = [2]int32{h.end, h.end}
			} else {
				r.bounds[0] = min(r.bounds[0], h.end)
				r.bounds[1] = max(r.bounds[1], h.end)
			}
			continue
		}
		l := &s.lists[history-1]
		if fresh {
			l.unordered = false
			l.ends = l.ends[:0]
		}
		if n := len(l.ends); n > 0 && h.end < l.ends[n-1] {
			l.unordered = true
		}
		old := cap(l.ends)
		l.ends = append(l.ends, h.end)
		s.endCapacity += uint64(cap(l.ends) - old)
	}
}

func (s *chainScratch) positions(c *chainIndex, slot int32) []int32 {
	history := c.historyFor[slot]
	if history == 0 {
		return s.ranges[slot].bounds[:]
	}
	l := &s.lists[history-1]
	if l.unordered {
		slices.Sort(l.ends)
		l.unordered = false
	}
	return l.ends
}

// The two-pointer join finds the earliest first and latest last hit of *all*
// feasible pairs in linear time (never enumerate the Cartesian product).
// Sorting only touched, complete factors leaves callback event order intact.
func (s *chainScratch) check(c *chainIndex, id int32, data []byte) *chainResult {
	n := len(data)
	r := &s.results[id]
	if r.gen == s.gen {
		return r
	}
	*r = chainResult{gen: s.gen, lo: int32(n), hi: -1}
	p := &c.plans[id]
	slots := c.slots[p.start:][:p.count]
	for _, a := range slots[:p.split] {
		left := &s.ranges[a]
		var fixed [1]int32
		if p.prefix {
			lit := c.literals[a]
			if !chainPrefix(data, lit) {
				continue
			}
			fixed[0] = int32(len(lit))
		} else if left.gen != s.gen {
			continue
		}
		for _, b := range slots[p.split:] {
			right := &s.ranges[b]
			if right.gen != s.gen {
				continue
			}
			var ends []int32
			if p.prefix {
				ends = fixed[:]
			} else {
				ends = s.positions(c, a)
			}
			first, last, ok := chainPair(ends, s.positions(c, b), len(c.literals[b]), p.minGap, p.maxGap)
			if !ok {
				continue
			}
			lo, hi := 0, n
			if p.head >= 0 {
				lo = max(0, int(first)-len(c.literals[a])-int(p.head))
			}
			if p.tail >= 0 {
				hi = int(min(int64(n), int64(last)+int64(p.tail)))
			}
			r.lo = min(r.lo, int32(lo))
			r.hi = max(r.hi, int32(hi))
		}
	}
	return r
}

func chainPair(left, right []int32, rightWidth int, minGap, maxGap int32) (int32, int32, bool) {
	last := right[len(right)-1]
	if int64(last)-int64(rightWidth)-int64(left[0]) < int64(minGap) {
		return 0, 0, false
	}
	if maxGap < 0 {
		return left[0], last, true
	}
	var first int32
	last = -1
	i := 0
	for _, end := range right {
		start := int64(end) - int64(rightWidth)
		for i < len(left) && start-int64(left[i]) > int64(maxGap) {
			i++
		}
		if i == len(left) {
			break
		}
		if start-int64(left[i]) >= int64(minGap) {
			if last < 0 {
				first = left[i]
			}
			last = end
		}
	}
	return first, last, last >= 0
}

func (d *mvsDB) canClampChain(idx int32) bool {
	n := d.nfas[idx]
	return !d.reportLoc && !d.gate[idx] && n != nil && !n.hasAssert && !n.anchoredStart && !n.requireEnd
}

// Expand artificial edges to decoded-rune boundaries. A partial UTF-8
// sequence would introduce a RuneError that was absent in the whole record.
func chainRuneSpan(data []byte, lo, hi int) (int, int) {
	lo, _ = chainRuneEdge(data, lo)
	_, hi = chainRuneEdge(data, hi)
	return lo, hi
}

// A stray continuation byte is already a one-byte RuneError. Look back
// at most three bytes, even if the whole input is malformed.
func chainRuneEdge(data []byte, cut int) (int, int) {
	if cut > 0 && cut < len(data) && !utf8.RuneStart(data[cut]) {
		for start := cut - 1; start >= max(0, cut-utf8.UTFMax+1); start-- {
			if utf8.RuneStart(data[start]) {
				_, n := utf8.DecodeRune(data[start:])
				if start+n > cut {
					return start, start + n
				}
				break
			}
		}
	}
	return cut, cut
}

// Indexed literals already use ASCII-only lower casing. This also works for
// UTF-8 literals because it leaves all non-ASCII bytes unchanged.
func chainPrefix(data []byte, lit string) bool {
	if len(data) < len(lit) {
		return false
	}
	for i := 0; i < len(lit); i++ {
		v := data[i]
		if v >= 'A' && v <= 'Z' {
			v += 'a' - 'A'
		}
		if v != lit[i] {
			return false
		}
	}
	return true
}
