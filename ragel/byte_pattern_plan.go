package ragel

import (
	"bytes"
	"errors"
)

// BytePattern declares one literal pattern for BytePatternPlan.
// ID must be in [0, 63]. When FoldASCII is true, ASCII letters A-Z and a-z
// match equivalently; all other bytes (including NUL and high bytes) match
// verbatim.
type BytePattern struct {
	ID        int
	Bytes     []byte
	Text      string
	FoldASCII bool
}

// BytePatternSpec configures a compiled multi-pattern byte matcher.
type BytePatternSpec struct {
	Patterns []BytePattern
}

// BytePatternPlan is an immutable, domain-neutral compiled multi-pattern byte
// automaton supporting single-pass scanning, earliest-offset search, prefix,
// suffix, exact matching, and independent non-overlapping per-ID counting.
type BytePatternPlan struct {
	exact      *byteAC
	folded     *byteAC
	exactPre   *byteTrie
	foldedPre  *byteTrie
	exactSuf   *byteTrie
	foldedSuf  *byteTrie
	maxLen     int
	patCount   int
	idCount    int
}

type byteACOut struct {
	id     uint8
	patIdx uint16
	length uint16
}

type byteAC struct {
	fold       bool
	alpha      [256]uint8
	width      int
	trans      []uint32
	outMask    []uint64
	outStart   []uint32
	outCount   []uint16
	outs       []byteACOut
	maxLen     int
	minLen     int
	singleLead int // >= 0 when every pattern starts with the same exact byte (non-folded)
}

type byteTrie struct {
	fold     bool
	alpha    [256]uint8
	width    int
	trans    []uint32
	mask     []uint64
	maxDepth int
}

type compiledPat struct {
	id     uint8
	patIdx uint16
	data   []byte
}

// CompileBytePatternPlan compiles a nonempty set of byte patterns into compact
// Aho-Corasick and prefix/suffix trie tables.
func CompileBytePatternPlan(spec BytePatternSpec) (*BytePatternPlan, error) {
	if len(spec.Patterns) == 0 || len(spec.Patterns) > 512 {
		return nil, errors.New("ragel: invalid byte pattern count")
	}
	var exactPats, foldedPats []compiledPat
	totalBytes := 0
	maxLen := 0
	maxID := 0
	for i, pat := range spec.Patterns {
		if pat.ID < 0 || pat.ID > 63 {
			return nil, errors.New("ragel: byte pattern ID out of range [0,63]")
		}
		raw := pat.Bytes
		if len(raw) == 0 {
			raw = []byte(pat.Text)
		}
		if len(raw) == 0 {
			return nil, errors.New("ragel: empty byte pattern")
		}
		totalBytes += len(raw)
		if totalBytes > 16384 {
			return nil, errors.New("ragel: byte pattern total length exceeds 16384")
		}
		if len(raw) > maxLen {
			maxLen = len(raw)
		}
		if pat.ID+1 > maxID {
			maxID = pat.ID + 1
		}
		cp := make([]byte, len(raw))
		if pat.FoldASCII {
			for j, c := range raw {
				cp[j] = asciiLowerLUT[c]
			}
			foldedPats = append(foldedPats, compiledPat{id: uint8(pat.ID), patIdx: uint16(i), data: cp})
		} else {
			copy(cp, raw)
			exactPats = append(exactPats, compiledPat{id: uint8(pat.ID), patIdx: uint16(i), data: cp})
		}
	}
	p := &BytePatternPlan{
		maxLen:   maxLen,
		patCount: len(spec.Patterns),
		idCount:  maxID,
	}
	if len(exactPats) > 0 {
		p.exact = buildByteAC(exactPats, false)
		p.exactPre = buildByteTrie(exactPats, false, false)
		p.exactSuf = buildByteTrie(exactPats, false, true)
	}
	if len(foldedPats) > 0 {
		p.folded = buildByteAC(foldedPats, true)
		p.foldedPre = buildByteTrie(foldedPats, true, false)
		p.foldedSuf = buildByteTrie(foldedPats, true, true)
	}
	return p, nil
}

func buildByteAlphabet(pats []compiledPat, fold bool) ([256]uint8, int) {
	var used [256]bool
	for _, pat := range pats {
		for _, c := range pat.data {
			if fold {
				c = asciiLowerLUT[c]
			}
			used[c] = true
		}
	}
	var alpha [256]uint8
	next := uint8(1)
	for b := 0; b < 256; b++ {
		if !used[b] {
			continue
		}
		alpha[b] = next
		next++
	}
	if fold {
		for b := byte('A'); b <= 'Z'; b++ {
			alpha[b] = alpha[b+32]
		}
	}
	return alpha, int(next)
}

func buildByteAC(pats []compiledPat, fold bool) *byteAC {
	alpha, width := buildByteAlphabet(pats, fold)
	type acNode struct {
		next []uint32
		fail uint32
		outs []byteACOut
	}
	nodes := []acNode{{next: make([]uint32, width)}}
	minLen, maxLen := len(pats[0].data), 0
	singleLead := int(pats[0].data[0])
	if fold {
		singleLead = -1
	}
	for _, pat := range pats {
		if len(pat.data) < minLen {
			minLen = len(pat.data)
		}
		if len(pat.data) > maxLen {
			maxLen = len(pat.data)
		}
		if !fold && int(pat.data[0]) != singleLead {
			singleLead = -1
		}
		cur := uint32(0)
		for _, c := range pat.data {
			cls := alpha[c]
			nxt := nodes[cur].next[cls]
			if nxt == 0 {
				nxt = uint32(len(nodes))
				nodes = append(nodes, acNode{next: make([]uint32, width)})
				nodes[cur].next[cls] = nxt
			}
			cur = nxt
		}
		nodes[cur].outs = append(nodes[cur].outs, byteACOut{
			id:     pat.id,
			patIdx: pat.patIdx,
			length: uint16(len(pat.data)),
		})
	}

	// BFS to populate failure links and complete DFA transitions.
	queue := make([]uint32, 0, len(nodes))
	for c := 1; c < width; c++ {
		if nxt := nodes[0].next[c]; nxt != 0 {
			nodes[nxt].fail = 0
			queue = append(queue, nxt)
		}
	}
	for qh := 0; qh < len(queue); qh++ {
		u := queue[qh]
		fail := nodes[u].fail
		if len(nodes[fail].outs) > 0 {
			nodes[u].outs = append(nodes[u].outs, nodes[fail].outs...)
		}
		for c := 1; c < width; c++ {
			v := nodes[u].next[c]
			if v != 0 {
				nodes[v].fail = nodes[fail].next[c]
				queue = append(queue, v)
			} else {
				nodes[u].next[c] = nodes[fail].next[c]
			}
		}
	}

	numStates := len(nodes)
	trans := make([]uint32, numStates*width)
	outMask := make([]uint64, numStates)
	outStart := make([]uint32, numStates)
	outCount := make([]uint16, numStates)
	var outs []byteACOut
	for st := 0; st < numStates; st++ {
		copy(trans[st*width:(st+1)*width], nodes[st].next)
		if len(nodes[st].outs) > 0 {
			outStart[st] = uint32(len(outs))
			outCount[st] = uint16(len(nodes[st].outs))
			var m uint64
			for _, o := range nodes[st].outs {
				m |= uint64(1) << o.id
				outs = append(outs, o)
			}
			outMask[st] = m
		}
	}
	return &byteAC{
		fold:       fold,
		alpha:      alpha,
		width:      width,
		trans:      trans,
		outMask:    outMask,
		outStart:   outStart,
		outCount:   outCount,
		outs:       outs,
		maxLen:     maxLen,
		minLen:     minLen,
		singleLead: singleLead,
	}
}

func buildByteTrie(pats []compiledPat, fold, reverse bool) *byteTrie {
	alpha, width := buildByteAlphabet(pats, fold)
	type trieNode struct {
		next []uint32
		mask uint64
	}
	// State 0 is sink; state 1 is root.
	nodes := []trieNode{
		{next: make([]uint32, width)},
		{next: make([]uint32, width)},
	}
	maxDepth := 0
	for _, pat := range pats {
		if len(pat.data) > maxDepth {
			maxDepth = len(pat.data)
		}
		cur := uint32(1)
		n := len(pat.data)
		for i := 0; i < n; i++ {
			var c byte
			if reverse {
				c = pat.data[n-1-i]
			} else {
				c = pat.data[i]
			}
			cls := alpha[c]
			nxt := nodes[cur].next[cls]
			if nxt == 0 {
				nxt = uint32(len(nodes))
				nodes = append(nodes, trieNode{next: make([]uint32, width)})
				nodes[cur].next[cls] = nxt
			}
			cur = nxt
		}
		nodes[cur].mask |= uint64(1) << pat.id
	}
	trans := make([]uint32, len(nodes)*width)
	mask := make([]uint64, len(nodes))
	for i := range nodes {
		copy(trans[i*width:(i+1)*width], nodes[i].next)
		mask[i] = nodes[i].mask
	}
	return &byteTrie{
		fold:     fold,
		alpha:    alpha,
		width:    width,
		trans:    trans,
		mask:     mask,
		maxDepth: maxDepth,
	}
}

func (a *byteAC) scanBytes(b []byte) uint64 {
	if a == nil || len(b) < a.minLen {
		return 0
	}
	var hits uint64
	width := uint32(a.width)
	st := uint32(0)
	if a.singleLead >= 0 {
		lead := byte(a.singleLead)
		for i := 0; i < len(b); {
			if st == 0 {
				rel := bytes.IndexByte(b[i:], lead)
				if rel < 0 {
					return hits
				}
				i += rel
			}
			st = a.trans[st*width+uint32(a.alpha[b[i]])]
			hits |= a.outMask[st]
			i++
		}
		return hits
	}
	for i := 0; i < len(b); i++ {
		st = a.trans[st*width+uint32(a.alpha[b[i]])]
		hits |= a.outMask[st]
	}
	return hits
}

func (a *byteAC) scanString(s string) uint64 {
	if a == nil || len(s) < a.minLen {
		return 0
	}
	var hits uint64
	width := uint32(a.width)
	st := uint32(0)
	for i := 0; i < len(s); i++ {
		st = a.trans[st*width+uint32(a.alpha[s[i]])]
		hits |= a.outMask[st]
	}
	return hits
}

func (a *byteAC) hasAnyBytes(b []byte) bool {
	if a == nil || len(b) < a.minLen {
		return false
	}
	width := uint32(a.width)
	st := uint32(0)
	if a.singleLead >= 0 {
		lead := byte(a.singleLead)
		for i := 0; i < len(b); {
			if st == 0 {
				rel := bytes.IndexByte(b[i:], lead)
				if rel < 0 {
					return false
				}
				i += rel
			}
			st = a.trans[st*width+uint32(a.alpha[b[i]])]
			if a.outMask[st] != 0 {
				return true
			}
			i++
		}
		return false
	}
	for i := 0; i < len(b); i++ {
		st = a.trans[st*width+uint32(a.alpha[b[i]])]
		if a.outMask[st] != 0 {
			return true
		}
	}
	return false
}

func (a *byteAC) hasAnyString(s string) bool {
	if a == nil || len(s) < a.minLen {
		return false
	}
	width := uint32(a.width)
	st := uint32(0)
	for i := 0; i < len(s); i++ {
		st = a.trans[st*width+uint32(a.alpha[s[i]])]
		if a.outMask[st] != 0 {
			return true
		}
	}
	return false
}

func (a *byteAC) findFirstBytes(b []byte) (int, int) {
	if a == nil || len(b) < a.minLen {
		return -1, -1
	}
	width := uint32(a.width)
	st := uint32(0)
	bestStart := -1
	bestID := -1
	lead := byte(0)
	useLead := a.singleLead >= 0
	if useLead {
		lead = byte(a.singleLead)
	}
	for i := 0; i < len(b); {
		if bestStart >= 0 && i-a.maxLen+1 >= bestStart {
			break
		}
		if st == 0 && useLead {
			rel := bytes.IndexByte(b[i:], lead)
			if rel < 0 {
				break
			}
			i += rel
			if bestStart >= 0 && i-a.maxLen+1 >= bestStart {
				break
			}
		}
		st = a.trans[st*width+uint32(a.alpha[b[i]])]
		if cnt := a.outCount[st]; cnt != 0 {
			base := a.outStart[st]
			for k := uint32(0); k < uint32(cnt); k++ {
				o := a.outs[base+k]
				start := i - int(o.length) + 1
				if bestStart < 0 || start < bestStart || (start == bestStart && int(o.id) < bestID) {
					bestStart = start
					bestID = int(o.id)
				}
			}
		}
		i++
	}
	return bestStart, bestID
}

func (a *byteAC) findFirstString(s string) (int, int) {
	if a == nil || len(s) < a.minLen {
		return -1, -1
	}
	width := uint32(a.width)
	st := uint32(0)
	bestStart := -1
	bestID := -1
	for i := 0; i < len(s); i++ {
		if bestStart >= 0 && i-a.maxLen+1 >= bestStart {
			break
		}
		st = a.trans[st*width+uint32(a.alpha[s[i]])]
		if cnt := a.outCount[st]; cnt != 0 {
			base := a.outStart[st]
			for k := uint32(0); k < uint32(cnt); k++ {
				o := a.outs[base+k]
				start := i - int(o.length) + 1
				if bestStart < 0 || start < bestStart || (start == bestStart && int(o.id) < bestID) {
					bestStart = start
					bestID = int(o.id)
				}
			}
		}
	}
	return bestStart, bestID
}

func (a *byteAC) countEachBytes(b []byte, counts []int, lastEnd []int) int {
	if a == nil || len(b) < a.minLen {
		return 0
	}
	total := 0
	width := uint32(a.width)
	st := uint32(0)
	lead := byte(0)
	useLead := a.singleLead >= 0
	if useLead {
		lead = byte(a.singleLead)
	}
	for i := 0; i < len(b); {
		if st == 0 && useLead {
			rel := bytes.IndexByte(b[i:], lead)
			if rel < 0 {
				return total
			}
			i += rel
		}
		st = a.trans[st*width+uint32(a.alpha[b[i]])]
		if cnt := a.outCount[st]; cnt != 0 {
			base := a.outStart[st]
			for k := uint32(0); k < uint32(cnt); k++ {
				o := a.outs[base+k]
				start := i - int(o.length) + 1
				slot := int(o.patIdx)
				if slot < len(lastEnd) {
					if start >= lastEnd[slot] {
						lastEnd[slot] = i + 1
						total++
						if int(o.id) < len(counts) {
							counts[o.id]++
						}
					}
				}
			}
		}
		i++
	}
	return total
}

func (t *byteTrie) matchPrefixBytes(b []byte) uint64 {
	if t == nil || len(b) == 0 {
		return 0
	}
	limit := len(b)
	if limit > t.maxDepth {
		limit = t.maxDepth
	}
	width := uint32(t.width)
	st := uint32(1)
	var out uint64
	for i := 0; i < limit; i++ {
		st = t.trans[st*width+uint32(t.alpha[b[i]])]
		if st == 0 {
			return out
		}
		out |= t.mask[st]
	}
	return out
}

func (t *byteTrie) matchPrefixString(s string) uint64 {
	if t == nil || len(s) == 0 {
		return 0
	}
	limit := len(s)
	if limit > t.maxDepth {
		limit = t.maxDepth
	}
	width := uint32(t.width)
	st := uint32(1)
	var out uint64
	for i := 0; i < limit; i++ {
		st = t.trans[st*width+uint32(t.alpha[s[i]])]
		if st == 0 {
			return out
		}
		out |= t.mask[st]
	}
	return out
}

func (t *byteTrie) matchSuffixBytes(b []byte) uint64 {
	if t == nil || len(b) == 0 {
		return 0
	}
	limit := len(b)
	if limit > t.maxDepth {
		limit = t.maxDepth
	}
	width := uint32(t.width)
	st := uint32(1)
	var out uint64
	n := len(b)
	for i := 0; i < limit; i++ {
		st = t.trans[st*width+uint32(t.alpha[b[n-1-i]])]
		if st == 0 {
			return out
		}
		out |= t.mask[st]
	}
	return out
}

func (t *byteTrie) matchSuffixString(s string) uint64 {
	if t == nil || len(s) == 0 {
		return 0
	}
	limit := len(s)
	if limit > t.maxDepth {
		limit = t.maxDepth
	}
	width := uint32(t.width)
	st := uint32(1)
	var out uint64
	n := len(s)
	for i := 0; i < limit; i++ {
		st = t.trans[st*width+uint32(t.alpha[s[n-1-i]])]
		if st == 0 {
			return out
		}
		out |= t.mask[st]
	}
	return out
}

func (t *byteTrie) matchExactBytes(b []byte) uint64 {
	if t == nil || len(b) == 0 || len(b) > t.maxDepth {
		return 0
	}
	width := uint32(t.width)
	st := uint32(1)
	for i := 0; i < len(b); i++ {
		st = t.trans[st*width+uint32(t.alpha[b[i]])]
		if st == 0 {
			return 0
		}
	}
	return t.mask[st]
}

func (t *byteTrie) matchExactString(s string) uint64 {
	if t == nil || len(s) == 0 || len(s) > t.maxDepth {
		return 0
	}
	width := uint32(t.width)
	st := uint32(1)
	for i := 0; i < len(s); i++ {
		st = t.trans[st*width+uint32(t.alpha[s[i]])]
		if st == 0 {
			return 0
		}
	}
	return t.mask[st]
}

// Scan returns the bitmask of all pattern IDs occurring anywhere in b.
func (p *BytePatternPlan) Scan(b []byte) uint64 {
	if p == nil || len(b) == 0 {
		return 0
	}
	return p.exact.scanBytes(b) | p.folded.scanBytes(b)
}

// ScanString returns the bitmask of all pattern IDs occurring anywhere in s.
func (p *BytePatternPlan) ScanString(s string) uint64 {
	if p == nil || len(s) == 0 {
		return 0
	}
	return p.exact.scanString(s) | p.folded.scanString(s)
}

// HasAny reports whether at least one declared pattern occurs anywhere in b.
func (p *BytePatternPlan) HasAny(b []byte) bool {
	if p == nil || len(b) == 0 {
		return false
	}
	return p.exact.hasAnyBytes(b) || p.folded.hasAnyBytes(b)
}

// HasAnyString reports whether at least one declared pattern occurs anywhere in s.
func (p *BytePatternPlan) HasAnyString(s string) bool {
	if p == nil || len(s) == 0 {
		return false
	}
	return p.exact.hasAnyString(s) || p.folded.hasAnyString(s)
}

// MatchPrefix returns the bitmask of all declared patterns matching at offset 0 of b.
func (p *BytePatternPlan) MatchPrefix(b []byte) uint64 {
	if p == nil || len(b) == 0 {
		return 0
	}
	return p.exactPre.matchPrefixBytes(b) | p.foldedPre.matchPrefixBytes(b)
}

// MatchPrefixString returns the bitmask of all declared patterns matching at offset 0 of s.
func (p *BytePatternPlan) MatchPrefixString(s string) uint64 {
	if p == nil || len(s) == 0 {
		return 0
	}
	return p.exactPre.matchPrefixString(s) | p.foldedPre.matchPrefixString(s)
}

// MatchSuffix returns the bitmask of all declared patterns matching at the end of b.
func (p *BytePatternPlan) MatchSuffix(b []byte) uint64 {
	if p == nil || len(b) == 0 {
		return 0
	}
	return p.exactSuf.matchSuffixBytes(b) | p.foldedSuf.matchSuffixBytes(b)
}

// MatchSuffixString returns the bitmask of all declared patterns matching at the end of s.
func (p *BytePatternPlan) MatchSuffixString(s string) uint64 {
	if p == nil || len(s) == 0 {
		return 0
	}
	return p.exactSuf.matchSuffixString(s) | p.foldedSuf.matchSuffixString(s)
}

// MatchExact returns the bitmask of all declared patterns equal to the full slice b.
func (p *BytePatternPlan) MatchExact(b []byte) uint64 {
	if p == nil || len(b) == 0 {
		return 0
	}
	return p.exactPre.matchExactBytes(b) | p.foldedPre.matchExactBytes(b)
}

// MatchExactString returns the bitmask of all declared patterns equal to the full string s.
func (p *BytePatternPlan) MatchExactString(s string) uint64 {
	if p == nil || len(s) == 0 {
		return 0
	}
	return p.exactPre.matchExactString(s) | p.foldedPre.matchExactString(s)
}

// FindFirst locates the earliest starting occurrence of any declared pattern in b.
// Returns (-1, -1) when no pattern matches.
func (p *BytePatternPlan) FindFirst(b []byte) (int, int) {
	if p == nil || len(b) == 0 {
		return -1, -1
	}
	s1, id1 := p.exact.findFirstBytes(b)
	s2, id2 := p.folded.findFirstBytes(b)
	if s1 < 0 {
		return s2, id2
	}
	if s2 < 0 || s1 < s2 || (s1 == s2 && id1 <= id2) {
		return s1, id1
	}
	return s2, id2
}

// FindFirstString locates the earliest starting occurrence of any declared pattern in s.
// Returns (-1, -1) when no pattern matches.
func (p *BytePatternPlan) FindFirstString(s string) (int, int) {
	if p == nil || len(s) == 0 {
		return -1, -1
	}
	s1, id1 := p.exact.findFirstString(s)
	s2, id2 := p.folded.findFirstString(s)
	if s1 < 0 {
		return s2, id2
	}
	if s2 < 0 || s1 < s2 || (s1 == s2 && id1 <= id2) {
		return s1, id1
	}
	return s2, id2
}

// CountEach counts independent greedy non-overlapping occurrences of each pattern
// into counts[id] (when counts is non-nil) and returns the total across all patterns.
func (p *BytePatternPlan) CountEach(b []byte, counts []int) int {
	if p == nil || len(b) == 0 {
		return 0
	}
	var stack [64]int
	lastEnd := stack[:]
	if p.patCount > len(stack) {
		lastEnd = make([]int, p.patCount)
	} else {
		lastEnd = lastEnd[:p.patCount]
	}
	total := p.exact.countEachBytes(b, counts, lastEnd)
	total += p.folded.countEachBytes(b, counts, lastEnd)
	return total
}

// CountTotal returns the sum of independent non-overlapping occurrences of all patterns in b.
func (p *BytePatternPlan) CountTotal(b []byte) int {
	return p.CountEach(b, nil)
}

// CountByte counts occurrences of a single literal byte in b without allocations.
func CountByte(b []byte, target byte) int {
	n := 0
	for i := 0; i < len(b); {
		rel := bytes.IndexByte(b[i:], target)
		if rel < 0 {
			return n
		}
		n++
		i += rel + 1
	}
	return n
}

// EqualFoldASCII reports whether two byte slices match under ASCII case folding.
func EqualFoldASCII(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

// EqualFoldASCIIString reports whether two strings match under ASCII case folding.
func EqualFoldASCIIString(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

// HasPrefixBytes reports whether b begins with the runtime byte slice prefix.
func HasPrefixBytes(b, prefix []byte) bool {
	return len(b) >= len(prefix) && bytes.Equal(b[:len(prefix)], prefix)
}

// HasSuffixBytes reports whether b ends with the runtime byte slice suffix.
func HasSuffixBytes(b, suffix []byte) bool {
	return len(b) >= len(suffix) && bytes.Equal(b[len(b)-len(suffix):], suffix)
}

// HasPrefixString reports whether s begins with the runtime string prefix.
func HasPrefixString(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// HasSuffixString reports whether s ends with the runtime string suffix.
func HasSuffixString(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}

// IndexBytes locates the first occurrence of runtime needle inside haystack.
func IndexBytes(haystack, needle []byte) int {
	nLen := len(needle)
	if nLen == 0 {
		return 0
	}
	if nLen == 1 {
		return bytes.IndexByte(haystack, needle[0])
	}
	if nLen > len(haystack) {
		return -1
	}
	first := needle[0]
	limit := len(haystack) - nLen + 1
	for i := 0; i < limit; {
		rel := bytes.IndexByte(haystack[i:limit], first)
		if rel < 0 {
			return -1
		}
		pos := i + rel
		if bytes.Equal(haystack[pos+1:pos+nLen], needle[1:]) {
			return pos
		}
		i = pos + 1
	}
	return -1
}
