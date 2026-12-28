package ragel

import (
	"bytes"
	"unicode/utf8"
)

// HeaderLineSpec declares caller-owned header names and line-transition rules
// for recognizing embedded line-break + header transitions inside a scalar value.
type HeaderLineSpec struct {
	MinBytes                int
	MaxBytes                int
	AllowXPrefix            bool
	KnownHeaders            []string
	RepeatedAllowedHeaders  []string
	RepeatedAllowedPrefixes []string
	MailHeaders             []string
	MailMultiHeaders        []string
	MailAddrHeader          string
	AuthHeaders             []string
}

type HeaderLinePlan struct {
	minBytes     int
	maxBytes     int
	allowXPrefix bool
	known        []string
	repAllowed   []string
	repPrefixes  []string
	mailHdrs     []string
	mailMulti    []string
	mailAddr     string
	authHdrs     []string
}

func CompileHeaderLinePlan(spec HeaderLineSpec) *HeaderLinePlan {
	p := &HeaderLinePlan{
		minBytes:     spec.MinBytes,
		maxBytes:     spec.MaxBytes,
		allowXPrefix: spec.AllowXPrefix,
		known:        lineCloneLower(spec.KnownHeaders),
		repAllowed:   lineCloneLower(spec.RepeatedAllowedHeaders),
		repPrefixes:  lineCloneLower(spec.RepeatedAllowedPrefixes),
		mailHdrs:     lineCloneLower(spec.MailHeaders),
		mailMulti:    lineCloneLower(spec.MailMultiHeaders),
		authHdrs:     lineCloneLower(spec.AuthHeaders),
	}
	if spec.MailAddrHeader != "" {
		b := []byte(spec.MailAddrHeader)
		for i := range b {
			b[i] = asciiLowerLUT[b[i]]
		}
		p.mailAddr = string(b)
	}
	if p.minBytes <= 0 {
		p.minBytes = 5
	}
	if p.maxBytes <= 0 {
		p.maxBytes = 512
	}
	return p
}

// EvalTrack checks ctx's active track for a header line transition without exposing bytes.
func (p *HeaderLinePlan) EvalTrack(ctx *ActionCtx) bool {
	if p == nil || ctx == nil {
		return false
	}
	return p.EvalBytes(ctx.trackBuf)
}

// IsKnownName reports whether name matches a declared header name.
func (p *HeaderLinePlan) IsKnownName(name []byte, allowShortX bool) bool {
	if p == nil {
		return false
	}
	return p.isKnownName(name, allowShortX)
}

// ValidValueLine reports whether val is a printable single-line header value.
func (p *HeaderLinePlan) ValidValueLine(val []byte) bool {
	return hlValidValueLine(val)
}

// HasURLPrefix reports whether b begins with an http(s) URL or key=http(s) URL.
func (p *HeaderLinePlan) HasURLPrefix(b []byte) bool {
	return hlHasURLPrefix(b)
}

func hlIsAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func hlIsDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func hlIsWord(c byte) bool {
	return hlIsAlpha(c) || hlIsDigit(c) || c == '_'
}

func hlSkipHWS(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

func hlTrimScalar(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && trimWSLUT[b[i]] {
		i++
	}
	for j > i && trimWSLUT[b[j-1]] {
		j--
	}
	return b[i:j]
}

func hlTakeOperand(b []byte, sep byte) ([]byte, []byte, bool) {
	i := bytes.IndexByte(b, sep)
	if i < 0 {
		return b, nil, false
	}
	return b[:i], b[i+1:], true
}

func hlEqFoldBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

func hlStartsBytes(b []byte, prefix string) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}

func (p *HeaderLinePlan) isKnownName(name []byte, allowShortX bool) bool {
	if allowShortX && p.allowXPrefix && len(name) == 1 && (name[0] == 'X' || name[0] == 'x') {
		return true
	}
	if len(name) < 2 || len(name) > 48 || !hlIsAlpha(name[0]) {
		return false
	}
	if p.allowXPrefix && len(name) >= 3 && name[0]|32 == 'x' && name[1] == '-' {
		dash := true
		for _, c := range name[2:] {
			if !hlIsAlpha(c) && !hlIsDigit(c) && (c != '-' || dash) {
				return false
			}
			dash = c == '-'
		}
		return !dash
	}
	for i := 0; i < len(p.known); i++ {
		if lineSliceEqualFold(name, p.known[i]) {
			return true
		}
	}
	return false
}

func (p *HeaderLinePlan) isRepeatedAllowed(name []byte) bool {
	name = hlSkipHWS(name)
	for i := 0; i < len(p.repPrefixes); i++ {
		if lineSliceHasPrefixFold(name, p.repPrefixes[i]) {
			return p.isKnownName(name, false)
		}
	}
	for i := 0; i < len(p.repAllowed); i++ {
		if lineSliceEqualFold(name, p.repAllowed[i]) {
			return true
		}
	}
	return false
}

func (p *HeaderLinePlan) isMailName(name []byte) bool {
	name = hlSkipHWS(name)
	for i := 0; i < len(p.mailHdrs); i++ {
		if lineSliceEqualFold(name, p.mailHdrs[i]) {
			return true
		}
	}
	return false
}

func (p *HeaderLinePlan) isAuthName(name []byte) bool {
	for i := 0; i < len(p.authHdrs); i++ {
		if lineSliceEqualFold(name, p.authHdrs[i]) {
			return true
		}
	}
	return false
}

func hlHasURLPrefix(b []byte) bool {
	if lineSliceHasPrefixFold(b, "http://") || lineSliceHasPrefixFold(b, "https://") {
		return true
	}
	limit := len(b)
	if limit > 32 {
		limit = 32
	}
	if eq := bytes.IndexByte(b[:limit], '='); eq >= 0 {
		rest := b[eq+1:]
		return lineSliceHasPrefixFold(rest, "http://") || lineSliceHasPrefixFold(rest, "https://")
	}
	return false
}

func hlValidValueLine(val []byte) bool {
	for len(val) > 0 && (val[len(val)-1] == '\n' || val[len(val)-1] == '\r') {
		val = val[:len(val)-1]
	}
	val = hlSkipHWS(val)
	if len(val) == 0 || !utf8.Valid(val) {
		return false
	}
	for _, c := range val {
		if c < 32 && c != '\t' || c == 127 {
			return false
		}
	}
	return true
}

func hlCompactToken(b []byte) bool {
	if len(b) < 1 || len(b) > 32 || !hlIsAlpha(b[0]) {
		return false
	}
	for _, c := range b[1:] {
		if !hlIsAlpha(c) && !hlIsDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

func (p *HeaderLinePlan) quotedFilenameBreak(b []byte) bool {
	for i := 0; i+10 < len(b) && i < 96; i++ {
		if (b[i]|32) == 'f' && lineSliceHasPrefixFold(b[i:], `filename="`) {
			q := i + 10
			for j := q; j < len(b) && j < 192; j++ {
				if b[j] == '"' {
					return false
				}
				if (b[j] == '\r' || b[j] == '\n') && j > q {
					nxt := j + 1
					if b[j] == '\r' && nxt < len(b) && b[nxt] == '\n' {
						nxt++
					}
					tail := b[nxt:]
					if len(tail) > 0 && tail[len(tail)-1] == '"' {
						tail = tail[:len(tail)-1]
					}
					if len(tail) == 0 {
						return false
					}
					for len(tail) > 0 {
						ln, rem, _ := hlTakeOperand(tail, '\n')
						tail = rem
						name, val, ok := hlTakeOperand(ln, ':')
						if !ok || !p.isKnownName(name, false) || !hlValidValueLine(val) {
							return false
						}
					}
					return true
				}
			}
		}
	}
	return false
}

func (p *HeaderLinePlan) afterBreak(b []byte) (rest []byte, unusual bool, brkIdx int, authFold bool, ok bool) {
	header := uint8(0)
	isURL := hlHasURLPrefix(b)
	sawWideSpace := false
	for i := 0; i < len(b) && i <= 128; i++ {
		c := b[i]
		switch {
		case c == '\r' || c == '\n':
			brkIdx = i
			if header != 0 {
				if header == 1 {
					hname, hval, _ := hlTakeOperand(b[:i], ':')
					nxt := i + 1
					if c == '\r' && nxt < len(b) && b[nxt] == '\n' {
						nxt++
					}
					if p.isAuthName(hname) {
						if nxt < len(b) && (b[nxt] == ' ' || b[nxt] == '\t') {
							folded := hlTrimScalar(b[nxt:])
							if bytes.IndexByte(folded, ':') < 0 && len(folded) >= 4 && bytes.IndexByte(folded, '\n') < 0 && bytes.IndexByte(folded, '\r') < 0 {
								return nil, false, brkIdx, true, true
							}
							return folded, false, brkIdx, false, true
						}
						if c == '\r' && i+1 < len(b) && b[i+1] == '\n' && bytes.IndexByte(hval, '<') < 0 {
							if n2, _, has2 := hlTakeOperand(b[nxt:], ':'); has2 && p.isRepeatedAllowed(n2) {
								return b[nxt:], false, brkIdx, false, true
							}
						}
					}
					if p.isMailName(hname) {
						if n2, v2, has2 := hlTakeOperand(b[nxt:], ':'); has2 {
							n2t := hlTrimScalar(n2)
							firstLine2, _, _ := hlTakeOperand(v2, '\n')
							isMulti := false
							for mi := 0; mi < len(p.mailMulti); mi++ {
								if lineSliceEqualFold(n2t, p.mailMulti[mi]) {
									isMulti = true
									break
								}
							}
							if isMulti || (p.mailAddr != "" && lineSliceEqualFold(n2t, p.mailAddr) && bytes.IndexByte(firstLine2, ',') >= 0 && lineCountByte(firstLine2, '@') >= 2) {
								return b[nxt:], false, brkIdx, false, true
							}
						}
					}
				}
				return nil, false, 0, false, false
			}
			if c == '\r' && i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
			return b[i+1:], sawWideSpace, brkIdx, false, true
		case c == '\v' || c == '\f':
			if header == 2 {
				return nil, false, 0, false, false
			}
			return b[i+1:], true, i, false, true
		case c >= 0x80:
			switch {
			case hlStartsBytes(b[i:], "\u0085"):
				return b[i+2:], true, i, false, true
			case hlStartsBytes(b[i:], "\u2028"), hlStartsBytes(b[i:], "\u2029"):
				return b[i+3:], true, i, false, true
			case hlStartsBytes(b[i:], "\u3000"):
				sawWideSpace = true
				i += 2
				continue
			}
			return nil, false, 0, false, false
		case c == ':' && header == 0 && !isURL:
			if p.isKnownName(b[:i], false) {
				header = 1
			} else if hlCompactToken(b[:i]) {
				header = 2
			} else {
				return nil, false, 0, false, false
			}
		case header != 0:
			if c < ' ' && c != '\t' || c == 127 {
				return nil, false, 0, false, false
			}
		case !(hlIsWord(c) || c == '-' || c == '.' || c == '~' || c == '/' || c == '@' || c == '=' || c == '+' || c == '?' || c == '&' || c == '%' || (isURL && c == ':')):
			return nil, false, 0, false, false
		}
	}
	return nil, false, 0, false, false
}

func (p *HeaderLinePlan) validLines(rem []byte, allowShortX bool) bool {
	hdrs := 0
	var firstName []byte
	for len(rem) > 0 {
		var ln []byte
		nl := -1
		for i := 0; i < len(rem); i++ {
			if rem[i] == '\r' || rem[i] == '\n' {
				nl = i
				break
			}
		}
		if nl >= 0 {
			ln = rem[:nl]
			nxt := nl + 1
			if rem[nl] == '\r' && nxt < len(rem) && rem[nxt] == '\n' {
				nxt++
			}
			rem = rem[nxt:]
		} else {
			ln, rem = rem, nil
		}
		if len(ln) == 0 && len(rem) == 0 && hdrs > 0 {
			break
		}
		name, val, ok := hlTakeOperand(ln, ':')
		if !ok || !p.isKnownName(name, allowShortX) || !hlValidValueLine(val) {
			return false
		}
		tName := hlSkipHWS(name)
		if hdrs == 0 {
			firstName = tName
		} else if hlEqFoldBytes(tName, firstName) && !p.isRepeatedAllowed(tName) {
			return false
		}
		hdrs++
		if hdrs > 3 {
			return false
		}
	}
	return hdrs >= 1
}

// EvalBytes reports whether b contains a complete embedded line-break header transition.
func (p *HeaderLinePlan) EvalBytes(b []byte) bool {
	if p == nil || len(b) < p.minBytes || len(b) > p.maxBytes {
		return false
	}
	if p.quotedFilenameBreak(b) {
		return true
	}
	rest, unusual, brkIdx, authFold, ok := p.afterBreak(b)
	if !ok {
		return false
	}
	if authFold {
		return true
	}
	for unusual && (hlStartsBytes(rest, "\u0085") || hlStartsBytes(rest, "\u2028") || hlStartsBytes(rest, "\u2029")) {
		if hlStartsBytes(rest, "\u0085") {
			rest = rest[2:]
		} else {
			rest = rest[3:]
		}
	}
	rs := rest
	for len(rs) > 0 && (rs[0] == '\r' || rs[0] == '\n') {
		rs = rs[1:]
	}
	if (hlStartsBytes(rs, "HTTP/1.1 ") || hlStartsBytes(rs, "HTTP/1.0 ")) && len(rs) >= 12 && rs[9] >= '1' && rs[9] <= '5' {
		return true
	}
	return p.validLines(rest, unusual && brkIdx > 0)
}
