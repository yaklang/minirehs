package ragel

import "bytes"

// HeaderName reports the first literal delimiter and the trimmed name,
// without discarding malformed or oversized names. Raw borrows the input.
// Lower borrows scratch for short names. Valid describes the original
// untrimmed spelling, not the normalized spelling. No spelling or hash
// is retained in the plan.
type HeaderName struct {
	Delimiter  int
	Raw, Lower []byte
	Valid      bool
	Hash       uint64
}

// Header reads a single HTTP field name. The configured token alphabet
// validates and folds ASCII. A malformed byte never restarts the scan.
// An optional hash uses the same prefix as Prefix. For compatibility,
// invalid short names receive ASCII folding; long names and hashes
// of non-ASCII names use Unicode lowercase. Scratch must not alias data.
func (p *FoldedTokenPlan) Header(data, scratch []byte, hash bool) HeaderName {
	return p.header(data, scratch, hash, nil)
}

// A line-bound reader stops an unfinished name at the first LF. The
// standalone Header API has always accepted a preframed field.
type headerBreak struct {
	end, start int
	nul        bool
}

func (p *FoldedTokenPlan) header(data, scratch []byte, hash bool, line *headerBreak) HeaderName {
	pos := 0
	h := p.seed
	for pos < len(data) && pos < len(scratch) {
		b := data[pos]
		x := p.fold[b]
		if x == 0 {
			break
		}
		scratch[pos] = x
		if hash {
			h = (h ^ uint64(x)) * 0x100000001b3
		}
		pos++
	}
	if pos < len(data) && data[pos] == p.delim {
		if pos == 0 {
			return HeaderName{}
		}
		if !hash {
			h = 0
		}
		return HeaderName{Delimiter: pos, Raw: data[:pos], Lower: scratch[:pos], Valid: true, Hash: h}
	}
	return p.finishHeader(data, scratch, pos, h, hash, line)
}

func (p *FoldedTokenPlan) finishHeader(data, scratch []byte, i int, h uint64, hash bool, line *headerBreak) HeaderName {
	start, end := 0, i
	trimmed := h
	valid, high := true, false
	for ; i < len(data); i++ {
		b := data[i]
		if b == p.delim {
			break
		}
		if line != nil {
			if b == '\n' {
				line.end = i
				return HeaderName{Delimiter: -1}
			}
			line.nul = line.nul || b == 0
		}
		c := p.fold[b]
		if c == 0 {
			valid = false
			c = b
			if c >= 'A' && c <= 'Z' {
				c |= 32
			}
		}
		space := b == ' ' || b == '\t' || b == '\n' || b == '\r'
		if space && i == start {
			start++
			end = start
			continue
		}
		high = high || b >= 128
		if i-start < len(scratch) {
			scratch[i-start] = c
		}
		if hash {
			h = (h ^ uint64(c)) * 0x100000001b3
		}
		if !space {
			end = i + 1
			trimmed = h
		}
	}
	if i == len(data) {
		return HeaderName{Delimiter: -1}
	}
	if i == 0 {
		return HeaderName{}
	}
	if line != nil {
		line.start = start
	}
	out := HeaderName{Delimiter: i, Raw: data[start:end], Valid: valid}
	if end-start > len(scratch) {
		out.Lower = bytes.ToLower(out.Raw)
	} else {
		out.Lower = scratch[:end-start]
	}
	if hash {
		out.Hash = trimmed
		if high {
			lower := out.Lower
			if end-start <= len(scratch) {
				lower = bytes.ToLower(out.Raw)
			}
			out.Hash = p.seed
			for _, b := range lower {
				out.Hash = (out.Hash ^ uint64(b)) * 0x100000001b3
			}
		}
	}
	return out
}
