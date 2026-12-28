package morpheme

import "github.com/yaklang/minirehs/ragel"

// StatsProveLimits uses only a complete physical field's existing byte
// masks, counts and delimiters. False is inconclusive, not an overflow.
// This proof applies only to the default declared transport budget.
func StatsProveLimits(size int, mode InputMode, st *ragel.StreamStats) bool {
	if mode != ModeQuery && mode != ModeForm && mode != ModeJSON && mode != ModeHTTPField {
		return false
	}
	if st == nil || size < 0 || st.BytesTotal != size || size > 262144 {
		return false
	}
	if size-st.Alphas-st.Digits < 7 {
		return true
	}
	const riskyUTF8Lead3 = uint64(1)<<(0xc2-192) | uint64(1)<<(0xc5-192) |
		uint64(1)<<(0xce-192) | uint64(1)<<(0xcf-192) | uint64(1)<<(0xd0-192) | uint64(1)<<(0xd1-192) |
		uint64(1)<<(0xe2-192) | uint64(1)<<(0xe3-192) | uint64(1)<<(0xef-192) | uint64(1)<<(0xf3-192)
	cleanUTF8 := st.HighBytes == 0 || (st.ValidUTF8 && st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 && st.RawByteMask[3]&riskyUTF8Lead3 == 0)
	if cleanUTF8 && st.URLEncBytes == 0 && st.Backslashes == 0 && st.HTMLEntCount == 0 {
		const unaryOrDot0 = 1<<'+' | 1<<'-' | 1<<'!' | 1<<'.'
		const notLetters1 = (uint64(1) << ('n' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('t' - 64))
		const ctrl0 = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
		noEscForMode := (mode != ModeQuery && mode != ModeForm || st.RawByteMask[0]&(1<<'%'|1<<'+') == 0) &&
			(mode != ModeJSON || st.RawByteMask[1]&(1<<('\\'-64)) == 0)
		if st.RawByteMask[0]&(1<<'('|1<<'<') == 0 && st.RawByteMask[1]&(1<<('['-64)|1<<('{'-64)) == 0 {
			if st.Symbols+st.Slashes < 8 {
				return true
			}
			if st.RawByteMask[0]&(unaryOrDot0|ctrl0) == 0 && st.RawByteMask[1]&(1<<(127-64)) == 0 &&
				noEscForMode &&
				((st.RawByteMask[1]|(st.RawByteMask[1]>>32))&notLetters1) != notLetters1 &&
				st.RawByteMask[0]&(1<<':'|1<<'&'|1<<'>') == 0 &&
				st.RawByteMask[1]&(1<<('|'-64)|1<<('^'-64)) == 0 {
				return true
			}
		} else if size <= 32768 && st.NullBytes == 0 && noEscForMode &&
			st.RawMaxBracketNest <= 4 && st.RawBracketImb == 0 && !st.LexUnclosedQuote &&
			st.QuotesSingle == 0 &&
			st.RawByteMask[0]&(1<<'('|1<<'<'|1<<'+'|1<<'-'|1<<'!'|1<<'*'|1<<'&'|1<<'>'|1<<';'|ctrl0) == 0 &&
			st.RawByteMask[1]&(1<<('|'-64)|1<<('^'-64)|1<<('~'-64)|1<<(127-64)) == 0 &&
			((st.RawByteMask[1]|(st.RawByteMask[1]>>32))&notLetters1) != notLetters1 {
			return true
		}
		if size <= 16384 && st.NullBytes == 0 && noEscForMode &&
			st.RawByteMask[0]&ctrl0 == 0 && st.RawByteMask[1]&(1<<(127-64)) == 0 {
			// Bound total stack-pushing punctuation bytes (delimiters + unary/binary ops)
			// plus possible keyword-operator tokens. Harmless symbols (@,$,#,?,,,;,_,",',~)
			// never push operators onto the shift-reduce stack.
			stackPunc := int(st.Freq['(']) + int(st.Freq['[']) + int(st.Freq['{']) + int(st.Freq['<']) +
				int(st.Freq['!']) + int(st.Freq['.']) + int(st.Freq['+']) + int(st.Freq['-']) +
				int(st.Freq['*']) + int(st.Freq['/']) + int(st.Freq['%']) + int(st.Freq['=']) +
				int(st.Freq['>']) + int(st.Freq['^']) + int(st.Freq['&']) + int(st.Freq['|']) +
				int(st.Freq[':'])
			if stackPunc < 8 && (st.Spaces+st.WeirdSpaces == 0 || ((st.RawByteMask[1]|(st.RawByteMask[1]>>32))&notLetters1) != notLetters1 && stackPunc+st.Spaces+st.WeirdSpaces < 8) {
				return true
			}
		}
	}
	if st.SingleLayerURL && st.NullBytes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		st.Backslashes == 0 && st.HTMLEntCount == 0 && st.NormByteMask[0]&(1<<'%') == 0 &&
		st.NormByteMask[0]&(1<<'('|1<<'<') == 0 && st.NormByteMask[1]&(1<<('['-64)|1<<('{'-64)) == 0 &&
		st.NormSymbols+st.NormSlashes < 8 && st.Symbols+st.Slashes-int(st.Freq['%']) < 8 &&
		st.RawByteMask[0]&(1<<'('|1<<'<') == 0 && st.RawByteMask[1]&(1<<('['-64)|1<<('{'-64)) == 0 {
		return true
	}
	return false
}

// ProveFieldLimits selects a compatible normalized spelling, otherwise
// the declared transport. If the caller will run the exact reducer on
// failure, do not run a second speculative proof over the wire. Callers
// that need the full admission mask may request both independent proofs.
func ProveFieldLimits(raw []byte, mode InputMode, st *ragel.StreamStats, sc *ragel.Scratch, words *IdentifierField, exactNext bool) bool {
	if st == nil || st.BytesTotal != len(raw) {
		return false
	}
	if sc != nil && sc.Stats.BytesTotal == len(raw) && st.HasDecoded && st.NullBytes == 0 {
		form := (mode == ModeQuery || mode == ModeForm) &&
			(st.URLEncBytes > 0 || st.QueryPlusDecoded) &&
			(st.SingleLayerURL || st.URLEncBytes == 0 && st.QueryPlusDecoded) &&
			st.Backslashes == 0 && len(raw)-st.NormLen == 2*(st.URLEncBytes/3) && st.NormByteMask[0]&(1<<'%') == 0
		record := mode == ModeJSON && st.Backslashes > 0 && st.URLEncBytes == 0 && st.HexUniEsc == 0 &&
			st.HTMLEntCount == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 && st.NormByteMask[1]&(1<<('\\'-64)) == 0
		if form || record {
			if norm := sc.NormBytes(); len(norm) == st.NormLen {
				if DeclaredFieldCannotOverflowASCII(norm, ModeHTTPField) {
					return true
				}
				if exactNext {
					return false
				}
			}
		}
	}
	return words.ProveLimits(raw, mode, st)
}
