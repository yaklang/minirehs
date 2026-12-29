package morpheme

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// At most one atom per input byte in either lane. Each reduction
// consumes an operator or delimiter, with at most one additional
// composite per atom. This also fits the byte and derived-view budgets.
const maxLimitProofBytes = 16384

// Count possible word operators without assuming whitespace tokenization.
// Every occurrence needs all of its letters. Summing the rarest letter
// count per spelling can only overestimate, even across different scopes.
func limitWordOperators(st *ragel.StreamStats, room int) bool {
	for k := range identifierClasses {
		spec := &identifierClasses[k]
		if spec.op == OpNone {
			continue
		}
		count := room + 1
		for i := 0; i < len(spec.words); i++ {
			b := spec.words[i]
			if b == '|' {
				room -= count
				count = room + 1
			} else {
				count = min(count, int(st.Freq[b])+int(st.Freq[b-'a'+'A']))
			}
		}
		room -= count
		if room < 0 {
			return false
		}
	}
	return true
}

// StatsProveLimits uses only a complete physical field's existing byte
// masks, counts and delimiters. False is inconclusive, not an overflow.
// This proof applies only to the default declared transport budget.
func StatsProveLimits(size int, mode InputMode, st *ragel.StreamStats) bool {
	if mode < ModeQuery || mode > ModeHTTPField || st == nil || size < 0 ||
		st.BytesTotal != size || size > maxLimitProofBytes || st.HighBytes != 0 ||
		st.NullBytes != 0 || st.LexUnclosedQuote || st.RawBracketImb != 0 ||
		st.ZeroSignalCertified || st.FastScalarCertified {
		return false
	}
	m0, m1 := st.RawByteMask[0], st.RawByteMask[1]
	const ctrl = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
	if size != 0 && m0|m1 == 0 || st.RawByteMask[2]|st.RawByteMask[3] != 0 ||
		m0&(1<<'/') != 0 && (m0&(1<<'*') != 0 || st.Freq['/'] == 0) ||
		m0&(ctrl|1<<'\''|1<<'"') != 0 ||
		m1&(1<<(127-64)|1<<('`'-64)|1<<('~'-64)) != 0 ||
		mode == ModeJSON && m1&(1<<('\\'-64)) != 0 ||
		(mode == ModeQuery || mode == ModeForm) && m0&(1<<'%'|1<<'+') != 0 {
		return false
	}

	// RawMaxBracketNest is a per-kind maximum. Counts cannot establish
	// the order of mixed kinds, or which delimiters a comment would hide.
	round := m0&(1<<'('|1<<')') != 0
	square := m1&(1<<('['-64)|1<<(']'-64)) != 0
	brace := m1&(1<<('{'-64)|1<<('}'-64)) != 0
	depth := st.RawMaxBracketNest
	if round || square || brace {
		if depth <= 0 || depth > 4 || round && square || brace && (round || square || depth > 1) ||
			m0&(1<<'<'|1<<';') != 0 || st.Freq['/'] > 1 {
			return false
		}
	} else if depth != 0 {
		return false
	}
	// One word per alphanumeric run, including a possible numeric
	// prefix. Each other byte can contribute at most one more shift.
	separators := size - st.Alphas - st.Digits
	if separators >= 0 && 2*separators+1 < MaxExprStackDepth/2 {
		return true
	}

	// Some upstream modes defer the histogram. A missing frequency
	// cannot be used as evidence that an operator is absent.
	total := 0
	for i, mask := range st.RawByteMask[:2] {
		for ; mask != 0; mask &= mask - 1 {
			total += int(st.Freq[i*64+bits.TrailingZeros64(mask)])
		}
	}
	if total != size {
		return false
	}

	// A group can retain its owner plus one opener. Completed siblings
	// collapse into a single value. Charge every possible operator (even
	// a compound's second byte) and its left value across all groups.
	punc := int(st.Freq['<']) + int(st.Freq['!']) + int(st.Freq['.']) +
		int(st.Freq['+']) + int(st.Freq['-']) + int(st.Freq['*']) + int(st.Freq['/']) +
		int(st.Freq['%']) + int(st.Freq['=']) + int(st.Freq['>']) + int(st.Freq['^']) +
		int(st.Freq['&']) + int(st.Freq['|']) + int(st.Freq[':'])
	room := MaxExprStackDepth/2 - 1 - depth - punc
	return room >= 0 && (st.Alphas/2 <= room || limitWordOperators(st, room))
}

// ProveFieldLimits checks the original transport once. Normalized bytes
// alone do not bound the raw prefix before the first committed escape.
// Keep the scratch and fallback parameters for existing callers.
func ProveFieldLimits(raw []byte, mode InputMode, st *ragel.StreamStats, _ *ragel.Scratch, words *IdentifierField, _ bool) bool {
	return st != nil && st.BytesTotal == len(raw) && words.ProveLimits(raw, mode, st)
}
