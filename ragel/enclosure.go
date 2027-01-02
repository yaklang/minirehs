package ragel

import "math/bits"

func trimASCIISpace(b []byte) []byte {
	s, e := 0, len(b)
	for s < e && (b[s] == ' ' || b[s] == '\t' || b[s] == '\n' || b[s] == '\r' || b[s] == '\v' || b[s] == '\f') {
		s++
	}
	for e > s && (b[e-1] == ' ' || b[e-1] == '\t' || b[e-1] == '\n' || b[e-1] == '\r' || b[e-1] == '\v' || b[e-1] == '\f') {
		e--
	}
	return b[s:e]
}

func hasPrefixFoldASCII(b []byte, prefix string) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if asciiLowerLUT[b[i]] != asciiLowerLUT[prefix[i]] {
			return false
		}
	}
	return true
}

func isProseDelimitedCell(cell []byte) bool {
	highBytes := 0
	for _, c := range cell {
		if c >= 0x80 {
			highBytes++
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == ' ' || c == '\t' || c == '.' || c == ',' || c == '_' {
			continue
		}
		return false
	}
	return highBytes >= 18
}

func (p *Program) finishTrackEnclosures(tr *trackRuntime, view []byte, mask *[4]uint64) {
	if tr == nil || p == nil || len(view) == 0 || len(tr.lastEncl) == 0 {
		return
	}
	if mask != nil && mask[0]&(1<<';') == 0 && mask[1]&(1<<('['-64)|1<<('`'-64)|1<<('|'-64)) == 0 {
		return
	}
	nc := len(tr.unfencedHits)
	if nc <= DirtyChainWords*64 {
		for cw := 0; cw < DirtyChainWords; cw++ {
			for m := tr.dirtyChainMask[cw]; m != 0; {
				bit := bits.TrailingZeros64(m)
				m &= m - 1
				cid := (cw << 6) + bit
				if cid >= nc {
					break
				}
				if tr.unfencedHits[cid] != 0 {
					tr.evalChainEnclosures(p, cid, view, mask)
				}
			}
		}
		return
	}
	for cid := 0; cid < nc; cid++ {
		if tr.unfencedHits[cid] != 0 {
			tr.evalChainEnclosures(p, cid, view, mask)
		}
	}
}

func (p *Program) finishDecodedRawEnclosures(sc *Scratch, raw []byte, rawMask *[4]uint64) {
	if sc == nil || p == nil || len(raw) == 0 {
		return
	}
	if rawMask != nil && rawMask[0]&(1<<';') == 0 && rawMask[1]&(1<<('['-64)|1<<('`'-64)|1<<('|'-64)) == 0 {
		return
	}
	dtr := sc.decTrack.trackRuntime
	if dtr == nil || len(dtr.rawEncl) == 0 {
		return
	}
	nc := len(dtr.unfencedHits)
	if nc <= DirtyChainWords*64 {
		for cw := 0; cw < DirtyChainWords; cw++ {
			for m := dtr.dirtyChainMask[cw]; m != 0; {
				bit := bits.TrailingZeros64(m)
				m &= m - 1
				cid := (cw << 6) + bit
				if cid >= nc {
					break
				}
				if dtr.unfencedHits[cid] != 0 && dtr.unfencedSpanFrom[cid] >= 0 && dtr.unfencedSpanTo[cid] > dtr.unfencedSpanFrom[cid] {
					rf, rt := sc.NormRawRange(int(dtr.unfencedSpanFrom[cid]), int(dtr.unfencedSpanTo[cid]))
					dtr.rawEncl[cid], dtr.rawCellClasses[cid] = evalSpanEnclosure(p, raw, int32(rf), int32(rt), rawMask)
				}
			}
		}
		return
	}
	for cid := 0; cid < nc; cid++ {
		if dtr.unfencedHits[cid] != 0 && dtr.unfencedSpanFrom[cid] >= 0 && dtr.unfencedSpanTo[cid] > dtr.unfencedSpanFrom[cid] {
			rf, rt := sc.NormRawRange(int(dtr.unfencedSpanFrom[cid]), int(dtr.unfencedSpanTo[cid]))
			dtr.rawEncl[cid], dtr.rawCellClasses[cid] = evalSpanEnclosure(p, raw, int32(rf), int32(rt), rawMask)
		}
	}
}

func (tr *trackRuntime) evalChainEnclosures(p *Program, cid int, view []byte, mask *[4]uint64) {
	encl, classes := evalSpanEnclosure(p, view, tr.unfencedSpanFrom[cid], tr.unfencedSpanTo[cid], mask)
	tr.lastEncl[cid] = encl
	tr.cellClasses[cid] = classes
	if tr.firstUnfSpanFrom[cid] == tr.unfencedSpanFrom[cid] && tr.firstUnfSpanTo[cid] == tr.unfencedSpanTo[cid] {
		tr.firstEncl[cid] = encl
		return
	}
	if tr.firstUnfSpanFrom[cid] >= 0 && tr.firstUnfSpanTo[cid] > tr.firstUnfSpanFrom[cid] {
		tr.firstEncl[cid], _ = evalSpanEnclosure(p, view, tr.firstUnfSpanFrom[cid], tr.firstUnfSpanTo[cid], mask)
	}
}

func evalSpanEnclosure(p *Program, b []byte, relFrom, relTo int32, mask *[4]uint64) (uint16, uint64) {
	if relFrom < 0 || int(relTo) > len(b) || relTo <= relFrom {
		return 0, 0
	}
	var encl uint16
	from := int(relFrom)
	to := int(relTo)

	// 1. HTML entity semicolon at start of span
	if from >= 3 && b[from] == ';' && (mask == nil || mask[0]&(1<<'&') != 0) {
		for k := from - 1; k >= 0 && k >= from-8; k-- {
			c := b[k]
			if c == '&' {
				if from-k >= 3 {
					encl |= EnclEntitySemi
				}
				break
			}
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '#') {
				break
			}
		}
	}

	// 2. Pipe table row prefix on current line
	if mask == nil || mask[1]&(1<<('|'-64)) != 0 {
		ls := from
		for ls > 0 && b[ls-1] != '\n' {
			ls--
		}
		for ls < len(b) && (b[ls] == ' ' || b[ls] == '\t') {
			ls++
		}
		if ls < len(b) && b[ls] == '|' {
			encl |= EnclPipeRow
		}
	}

	// 3. Inline backticks enclosure
	if mask == nil || mask[1]&(1<<('`'-64)) != 0 {
		leftIdx := -1
		if b[from] == '`' {
			leftIdx = from
		} else {
			nlCount := 0
			for i := from - 1; i >= 0 && i >= from-220; i-- {
				if b[i] == '\n' {
					nlCount++
					if nlCount > 1 || (i > 0 && b[i-1] == '\n') {
						break
					}
				}
				if b[i] == '`' {
					leftIdx = i
					break
				}
			}
		}
		if leftIdx >= 0 && !(leftIdx > 0 && (b[leftIdx-1] == ';' || b[leftIdx-1] == '|' || b[leftIdx-1] == '&')) {
			encl |= EnclOpenBacktick
			hasRight := b[to-1] == '`' && to-1 > leftIdx
			if !hasRight {
				nlCount := 0
				for i := to; i < len(b) && i <= to+220; i++ {
					if b[i] == '\n' {
						nlCount++
						if nlCount > 1 || (i+1 < len(b) && b[i+1] == '\n') {
							break
						}
					}
					if b[i] == '`' {
						hasRight = true
						break
					}
				}
			}
			if hasRight {
				encl |= EnclCloseBacktick
			}
		}
	}

	// 4. Markdown link title [...](url)
	if from > 0 && to < len(b) && (mask == nil || (mask[1]&(1<<('['-64)) != 0 && mask[1]&(1<<(']'-64)) != 0 && mask[0]&(1<<'(') != 0)) {
		hasBracketOpen := false
		for i := from - 1; i >= 0 && i >= from-180 && b[i] != '\n'; i-- {
			if b[i] == ']' {
				break
			}
			if b[i] == '[' {
				hasBracketOpen = true
				break
			}
		}
		if hasBracketOpen {
			encl |= EnclOpenBracket
			for i := to; i+3 < len(b) && i <= to+180 && b[i] != '\n'; i++ {
				if b[i] == '[' {
					break
				}
				if b[i] == ']' && b[i+1] == '(' {
					rest := trimASCIISpace(b[i+2:])
					if len(rest) > 0 {
						encl |= EnclCloseLink
						for _, bad := range p.enclBadLinks {
							if hasPrefixFoldASCII(rest, bad) {
								encl |= EnclLinkUnsafe
								break
							}
						}
					}
					break
				}
			}
		}
	}

	// 5. Enclosing inline cell (`...` or |...|) or span fallback — only needed
	// when the span sits inside a backtick, pipe-table row, or link enclosure.
	if encl&(EnclOpenBacktick|EnclPipeRow|EnclOpenBracket) == 0 {
		return encl, 0
	}
	spanFrom, spanTo := from, to
	foundDelim := false
	if encl&EnclOpenBacktick != 0 {
		for i := from - 1; i >= 0 && i >= from-240 && b[i] != '\n'; i-- {
			if b[i] == '`' {
				for j := to; j < len(b) && j <= to+240 && b[j] != '\n'; j++ {
					if b[j] == '`' && j > i+1 {
						spanFrom, spanTo = i+1, j
						foundDelim = true
						break
					}
				}
				break
			}
		}
	}
	foundTableCell := false
	if !foundDelim && (mask == nil || mask[1]&(1<<('|'-64)) != 0) {
		startLeft := from - 1
		if b[from] == '|' {
			startLeft = from
		}
		for i := startLeft; i >= 0 && i >= from-240 && b[i] != '\n'; i-- {
			if b[i] == '|' {
				for j := to; j < len(b) && j <= to+240 && b[j] != '\n'; j++ {
					if b[j] == '|' && j > i+1 {
						spanFrom, spanTo = i+1, j
						foundTableCell = true
						break
					}
				}
				break
			}
		}
	}
	if foundDelim {
		encl |= EnclCellBacktick
	} else if foundTableCell {
		encl |= EnclCellPipe
	}
	trimmed := trimASCIISpace(b[spanFrom:spanTo])
	if foundTableCell && b[from] == '|' && isProseDelimitedCell(trimmed) {
		encl |= EnclCellProse
	}
	if len(trimmed) < 6 {
		encl |= EnclCellUnder6
	}
	if len(trimmed) > 32 {
		encl |= EnclCellOver32
	}
	for _, c := range trimmed {
		if c == '\'' || c == '"' {
			encl |= EnclCellQuote
		}
		switch c {
		case '$', ';', '|', '&', '<', '>', '(', ')', '{', '}', '@', '=', '/', ':', '\n':
			encl |= EnclCellSubshell
		}
	}
	var cellClasses uint64
	if p != nil && p.enclCellPlan != nil && len(trimmed) > 0 {
		r := p.enclCellPlan.Start(nil)
		r.Feed(trimmed, true, nil)
		cellClasses = uint64(r.Classes)
	}
	return encl, cellClasses
}
