package ragel

import (
	"errors"
	"math/bits"
)

// AuthoritySpec is a bounded reader for an authority following a captured
// separator, including one embedded within a larger text field. Stops are
// in addition to control bytes <= space. BracketStops replaces Stops inside
// an initial bracketed address. Angle brackets outside a bracketed address
// are provisional until the last user delimiter is known.
//
// WordContains applies to the entire authority and to the hostname
// separately. WordExact and WordSuffix apply to the name only. Labels
// optionally classifies the spelling after two leading backslashes.
type AuthoritySpec struct {
	Stops, BracketStops string
	Words               []Word
	Labels              *ASCIIClassifier
}

type AuthorityPlan struct {
	stops  [256]uint8
	terms  *LiteralMask
	byID   [64]Word
	labels *ASCIIClassifier
}

func CompileAuthority(s AuthoritySpec) (*AuthorityPlan, error) {
	if len(s.Words) > 64 || s.Labels != nil && len(s.Labels.next) < 2 {
		return nil, errors.New("ragel: invalid authority declaration")
	}
	p := &AuthorityPlan{labels: s.Labels}
	for i := 0; i <= ' '; i++ {
		p.stops[i] = 3
	}
	for i := 0; i < len(s.Stops); i++ {
		p.stops[s.Stops[i]] |= 1
	}
	for i := 0; i < len(s.BracketStops); i++ {
		p.stops[s.BracketStops[i]] |= 2
	}
	var l []LiteralBit
	for _, w := range s.Words {
		id := int(w.ID) - 1
		if uint(id) >= 64 || p.byID[id].ID != 0 || !w.FoldASCII || w.Class == 0 || w.Match != WordExact && w.Match != WordSuffix && w.Match != WordContains {
			return nil, errors.New("ragel: invalid authority word")
		}
		p.byID[id] = w
		l = append(l, LiteralBit{Bit: id, Text: w.Text})
	}
	if len(l) != 0 {
		m, err := CompileLiteralMask(l)
		if err != nil {
			return nil, err
		}
		p.terms = m
	}
	return p, nil
}

// AuthorityFacts refers to the committed folded span [0, End). RawStart
// and RawEnd exclude leading slashes. A seed denotes one synthetic leading
// backslash, supplied by the separator. Host and NameEnd exclude user info,
// a decimal port and a trailing root dot. Close is the first closing bracket
// of that host. Missing positions are -1. A stopped reader met a delimiter.
// Overflow means that only a bounded prefix fits the caller's storage.
type AuthorityFacts struct {
	GrammarSpan
	Seen, Leading, Host, NameEnd, Close, LastDot int
	Terms, Name                                  Class
	Labels                                       uint64
	Numbers                                      IPv4Numbers
	Status                                       GrammarStatus
	Stop                                         byte
	Stopped, Seed, Abandoned, Angle, Backslash   bool
}

type authorityName struct {
	// The current terminal set and number reader exclude a pending final
	// dot, which becomes interior only when another byte is committed.
	end                                        int
	terminal, contained, dotTerm, dotContained Class
	dot                                        bool
	number                                     IPv4NumberReader
}

type authorityPrefix struct {
	leading, start, close, dot int
	row                        int
	terms                      Class
	label                      uint16
	backslash                  bool
	name, port                 authorityName
	colon                      int
}

func (a *authorityPrefix) observe(p *AuthorityPlan, b byte, i int) {
	if b == '\\' {
		a.backslash = true
	}
	if b == '\\' && a.leading == i {
		a.leading++
	}
	if b == '.' {
		a.dot = i
	}
	if m := p.labels; m != nil && a.leading == 2 && i >= 2 && a.label != 0 {
		a.label = m.next[a.label][b]
	}
	if a.colon >= 0 && b-'0' > 9 {
		a.colon = -1
	}
	if b == ':' {
		a.colon = i
		a.port = a.name
	}
	if b == '@' || i < a.leading {
		a.name = authorityName{end: i + 1}
		a.start, a.close = i+1, -1
	} else {
		if b == ']' && a.close < 0 {
			a.close = i
		}
		n := &a.name
		if n.dot {
			if n.number.f.Status&Invalid == 0 {
				n.number.push('.')
			}
			n.end, n.terminal = i, n.dotTerm
			n.contained |= n.dotContained
			n.dotTerm, n.dotContained = 0, 0
		}
		n.dot = b == '.'
		if !n.dot {
			n.end = i + 1
			n.terminal = 0
			if n.number.f.Status&Invalid == 0 {
				n.number.push(b)
			}
		}
	}
	if p.terms != nil {
		row, ids, _ := p.terms.step(a.row, b)
		a.row = int(row)
		if ids != 0 {
			a.projectTerms(p, ids, i)
		}
	}
}

func (a *authorityPrefix) projectTerms(p *AuthorityPlan, ids uint64, i int) {
	for ids != 0 {
		w := &p.byID[bits.TrailingZeros64(ids)]
		if w.Match == WordContains {
			a.terms |= w.Class
		}
		width := i + 1 - a.start
		if len(w.Text) <= width {
			terminal, seen := &a.name.terminal, &a.name.contained
			if a.name.dot {
				terminal, seen = &a.name.dotTerm, &a.name.dotContained
			}
			switch w.Match {
			case WordContains:
				*seen |= w.Class
			case WordExact:
				if len(w.Text) == width {
					*terminal |= w.Class
				}
			case WordSuffix:
				*terminal |= w.Class
			}
		}
		ids &= ids - 1
	}
}

// AuthorityReader retains two bounded states until user info is resolved.
// When an angle is a delimiter, suffix input is discarded by selecting
// the earlier state, with no replay of the preceding bytes.
type AuthorityReader struct {
	p                          *AuthorityPlan
	dst                        []byte
	a, before                  authorityPrefix
	f                          AuthorityFacts
	offset, angle, lastAt      int
	bracket, seenSlash, closed bool
}

func (p *AuthorityPlan) Start(dst []byte, seed bool) AuthorityReader {
	a := authorityPrefix{dot: -1, close: -1, colon: -1, label: 1}
	r := AuthorityReader{p: p, dst: dst, a: a, angle: -1, lastAt: -1}
	if seed {
		r.f.Seed = true
		r.seenSlash = true
		if len(dst) == 0 {
			r.f.Status |= Overflow
		} else {
			dst[0] = '\\'
			r.a.observe(p, '\\', 0)
			r.f.Seen = 1
		}
	}
	return r
}

// Feed processes up to the first stop or EOF. Stopped and Stop identify
// the delimiter. Further calls after either condition return Invalid.
// Exhausting spelling storage still consumes through the field boundary.
func (r *AuthorityReader) Feed(data []byte, final bool) GrammarStatus {
	if r.closed || r.p == nil {
		return Invalid
	}
	f := &r.f
	for _, c := range data {
		n := f.Seen
		if f.Seed && r.offset == 0 && c == '/' {
			f.Abandoned = true
			f.Status |= Invalid
			r.stop(c)
			return f.Status
		}
		if n == 0 && !f.Seed && f.Status&Overflow == 0 && c == '/' {
			r.offset++
			f.RawStart = r.offset
			continue
		}
		if n == 0 && !f.Seed && f.Status&Overflow == 0 && c == '[' {
			r.bracket = true
		}
		if r.bracket {
			if c == ']' {
				r.bracket = false
			} else if r.p.stops[c]&2 != 0 {
				r.stop(c)
				return f.Status
			}
		} else {
			if r.p.stops[c]&1 != 0 {
				r.stop(c)
				return f.Status
			}
			switch c {
			case '\\':
				r.seenSlash = true
			case '@':
				r.lastAt = n
			case '<', '>':
				if r.angle < 0 {
					r.angle = n
					r.before = r.a
				}
			}
		}
		if n < len(r.dst) {
			c = asciiLowerLUT[c]
			r.dst[n] = c
			r.a.observe(r.p, c, n)
			f.Seen++
		} else {
			f.Status |= Overflow
		}
		r.offset++
	}
	if final {
		r.finish()
		return f.Status
	}
	status := f.Status | Partial
	if r.bracket || r.angle >= 0 && r.lastAt < r.angle {
		status |= Pending
	}
	return status
}

func (r *AuthorityReader) stop(c byte) {
	r.f.Stopped, r.f.Stop = true, c
	r.finish()
}

func (r *AuthorityReader) finish() {
	r.closed = true
	f := &r.f
	a := &r.a
	f.Angle = r.angle >= 0
	f.End = f.Seen
	if f.Angle && r.lastAt < r.angle {
		a = &r.before
		f.End = r.angle
	}
	f.RawEnd = f.RawStart + f.End
	if f.Seed && f.End != 0 {
		f.RawEnd--
	}
	f.Backslash = r.seenSlash && a.backslash
	f.Leading, f.Host, f.Close, f.LastDot = a.leading, a.start, a.close, a.dot
	f.Terms = a.terms
	if a.leading == 2 && r.p.labels != nil {
		f.Labels = r.p.labels.output[a.label]
	}
	n := &a.name
	if a.colon >= 0 && a.colon+1 < f.End {
		n = &a.port
	}
	f.NameEnd = n.end
	f.Name = n.terminal | n.contained
	f.Numbers = n.number.Facts()
}

func (r *AuthorityReader) Facts() AuthorityFacts {
	if r.closed {
		return r.f
	}
	f := r.f
	f.Status |= Partial
	if r.bracket || r.angle >= 0 && r.lastAt < r.angle {
		f.Status |= Pending
	}
	return f
}
func (p *AuthorityPlan) Read(b, dst []byte, seed bool) AuthorityFacts {
	r := p.Start(dst, seed)
	r.Feed(b, true)
	return r.f
}

// ReadTrackSpan evaluates the authority plan on [start, end) of ctx's active track
// without exposing the raw track slice to callers.
func (p *AuthorityPlan) ReadTrackSpan(ctx *ActionCtx, start, end int, dst []byte, seed bool) AuthorityFacts {
	if p == nil || ctx == nil {
		return AuthorityFacts{Abandoned: true}
	}
	tb := ctx.trackBuf
	if start < 0 {
		start = 0
	}
	if start > len(tb) {
		start = len(tb)
	}
	if end < start {
		end = start
	}
	if end > len(tb) {
		end = len(tb)
	}
	return p.Read(tb[start:end], dst, seed)
}
