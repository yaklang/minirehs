package ragel

import "errors"

// MarkedWordsSpec declares a quoted word-list grammar. There are two
// independent projections: ordinary rows and an optionally doubled
// separator between a classified head, a selector and an opaque tail.
// A failed row does not invalidate a different projection of the field.
type MarkedWordsSpec struct {
	Space, Break, Pair, Quote string
	// NoEscape is a quote under which no marking byte is allowed.
	// Mark has a doubled form; Alternate cannot begin a later word.
	Mark, Alternate, NoEscape, MarkedSpace, HeadLead byte
	// Allowed governs unmarked row input. Escapable controls quoting
	// of a single byte by either marker.
	Allowed, Escapable [256]bool
	// Head and Selector are bit sets from the word classifier. A
	// matching pair permits doubled marks in subsequent operands.
	Words          *ASCIIClassifier
	Head, Selector uint64
}

const (
	mwPlain byte = iota
	mwSpace
	mwBreak
	mwPair
	mwQuote
	mwMark
	mwInvalid
)

type MarkedWordsPlan struct {
	spec  MarkedWordsSpec
	class [256]byte
}

func CompileMarkedWords(s MarkedWordsSpec) (*MarkedWordsPlan, error) {
	bad := errors.New("ragel: invalid marked word declaration")
	if s.Words == nil || len(s.Words.next) < 2 || s.Head == 0 || s.Selector == 0 ||
		s.Mark == s.Alternate || s.Escapable[s.Mark] || s.Escapable[s.MarkedSpace] {
		return nil, bad
	}
	p := &MarkedWordsPlan{spec: s}
	for i, ok := range s.Allowed {
		if !ok {
			p.class[i] = mwInvalid
		}
	}
	for k, group := range [...]string{s.Space, s.Break, s.Pair, s.Quote, string([]byte{s.Mark, s.Alternate})} {
		for i := 0; i < len(group); i++ {
			c := group[i]
			if c == 0 || p.class[c] != mwPlain || s.Escapable[c] {
				return nil, bad
			}
			p.class[c] = byte(k + 1)
		}
	}
	if s.NoEscape == 0 || p.class[s.NoEscape] != mwQuote || p.class[s.MarkedSpace] != mwSpace ||
		p.class[s.HeadLead] != mwPlain {
		return nil, bad
	}
	return p, nil
}

// MarkedWord indexes both the caller's spelling and the compact Text.
// A quotation may belong to the source span without producing text.
type MarkedWord struct {
	Start, End, RawStart, RawEnd uint16
	Marks                        uint16
}

type MarkedRow struct {
	Words  [12]MarkedWord
	Count  int
	Mark   byte
	Nested bool
}

// MarkedWords has independent bounded outputs. FirstMark is a raw
// offset (-1 when absent). Wrapped is nonempty only on a complete
// doubled-separator alternative. Status applies to the ordinary rows.
// Overflow of the shared input bound is reported by Feed itself.
type MarkedWords struct {
	Rows                                [4]MarkedRow
	Text                                [512]byte
	Wrapped                             [64]byte
	Count, Size, WrappedSize, FirstMark int
	Status                              GrammarStatus
}

const (
	mwLeft byte = iota
	mwLeftMark
	mwRight
	mwRightMark
	mwTail
	mwTailMark
	mwTailLetter
	mwDead
)

const (
	mwIdle byte = iota
	mwQuotedByte
	mwAfterSpace
	mwAfterDouble
)

// MarkedReader owns only value state. A row, the pending byte after a
// marker, paired separators and both anchored words can cross chunks.
type MarkedReader struct {
	plan                         *MarkedWordsPlan
	v                            MarkedWords
	pos, begin, rawBegin, marks  int
	quote, escape, pending, skip byte
	state, alternate             uint16
	alt                          byte
	head, done                   bool
}

func (r *MarkedReader) Reset(p *MarkedWordsPlan) error {
	if p == nil || p.spec.Words == nil || len(p.spec.Words.next) < 2 {
		return errGrammarLifecycle
	}
	*r = MarkedReader{plan: p, state: 1, alternate: 1}
	r.v.FirstMark = -1
	return nil
}

// Record the independent, raw doubled-separator projection. It does
// not follow transformations inside a quoted or escaped row.
func (r *MarkedReader) wrapper(c byte) {
	s := &r.plan.spec
	switch r.alt {
	case mwLeft, mwRight:
		if c != s.Mark {
			r.alternate = s.Words.next[r.alternate][c]
			if r.alternate == 0 {
				r.alt = mwDead
			}
			return
		}
		want := s.Head
		if r.alt == mwRight {
			want = s.Selector
		}
		if s.Words.output[r.alternate]&want == 0 {
			r.alt = mwDead
			return
		}
		r.alt++
		return
	case mwLeftMark, mwRightMark, mwTailMark:
		if c != s.Mark {
			r.alt = mwDead
			return
		}
		r.alt++
		r.alternate = 1
		return
	case mwTail:
		if c == s.Mark {
			r.alt = mwTailMark
			return
		}
	case mwTailLetter:
		if !s.Escapable[c] {
			r.alt = mwDead
			return
		}
		r.alt = mwTail
	}
	if r.v.WrappedSize == len(r.v.Wrapped) {
		r.alt = mwDead
		return
	}
	r.v.Wrapped[r.v.WrappedSize] = c
	r.v.WrappedSize++
}

func (r *MarkedReader) finishWord(end int) {
	row := &r.v.Rows[r.v.Count]
	if r.v.Size != r.begin {
		if row.Count == len(row.Words) {
			r.v.Status |= Overflow
			return
		}
		row.Words[row.Count] = MarkedWord{uint16(r.begin), uint16(r.v.Size), uint16(r.rawBegin), uint16(end), uint16(r.marks)}
		s := &r.plan.spec
		if row.Count == 0 {
			r.head = s.Words.output[r.state]&s.Head != 0
		}
		if row.Count == 1 {
			row.Nested = r.head && s.Words.output[r.state]&s.Selector != 0
		}
		row.Count++
	}
	r.begin, r.rawBegin, r.marks, r.state = r.v.Size, end+1, 0, 1
}

func (r *MarkedReader) put(c byte, k byte) {
	s := &r.plan.spec
	row := &r.v.Rows[r.v.Count]
	if r.skip != 0 {
		pair := r.skip
		r.skip = 0
		if c == pair {
			r.rawBegin++
			return
		}
	}
	switch r.pending {
	case mwAfterSpace:
		r.pending = mwIdle
		if !s.Escapable[c] && (c != s.HeadLead || row.Count != 0 || s.Words.output[r.state]&s.Head == 0) {
			r.v.Status = Invalid
			return
		}
		if row.Count == 0 {
			r.marks++
		}
		r.finishWord(r.pos - 1)
		if r.v.Status != 0 {
			return
		}
	case mwQuotedByte:
		switch {
		case c == s.Mark && r.escape == s.Mark && r.quote == 0 && row.Nested:
			r.pending = mwAfterDouble
			return
		case c == s.MarkedSpace && r.escape == s.Mark && r.quote == 0 && r.begin < r.v.Size:
			r.pending = mwAfterSpace
			return
		case !s.Escapable[c] || r.escape == s.Alternate && row.Count != 0 && r.begin == r.v.Size:
			r.v.Status = Invalid
			return
		}
		r.pending = mwIdle
		r.marks++
	case mwAfterDouble:
		if !s.Escapable[c] {
			r.v.Status = Invalid
			return
		}
		r.pending = mwIdle
		// A doubled spelling is attributed to the nested head,
		// including marks inside later operands.
		if row.Count == 2 {
			r.marks++
		} else {
			row.Words[2].Marks++
		}
	}
	switch {
	case k == mwInvalid:
		r.v.Status = Invalid
		return
	case k == mwMark:
		if r.escape != 0 && r.escape != c || r.quote == s.NoEscape {
			r.v.Status = Invalid
			return
		}
		r.escape, r.pending = c, mwQuotedByte
		return
	case k == mwQuote:
		if r.quote != 0 && r.quote != c {
			r.v.Status = Invalid
			return
		}
		r.quote ^= c
		return
	case r.quote != 0:
	case k == mwSpace:
		r.finishWord(r.pos)
		return
	case k == mwBreak || k == mwPair:
		r.finishWord(r.pos)
		if r.v.Status != 0 {
			return
		}
		if row.Count == 0 {
			r.v.Status = Invalid
			return
		}
		if r.v.Count+1 == len(r.v.Rows) {
			r.v.Status = Overflow
			return
		}
		row.Mark = r.escape
		r.v.Count++
		r.head = false
		if k == mwPair {
			r.skip = c
		}
		return
	}
	r.v.Text[r.v.Size] = c
	r.v.Size++
	if row.Count < 2 {
		r.state = s.Words.next[r.state][c]
	}
}

// Feed advances the two alternatives in lockstep. The first raw mark
// remains observable after an invalid ordinary row. A nil result means
// more input is needed. The returned pointer is borrowed until Reset.
func (r *MarkedReader) Feed(chunk []byte, final bool) (*MarkedWords, error) {
	if r.plan == nil || r.done {
		return nil, errGrammarLifecycle
	}
	if len(chunk) > len(r.v.Text)-r.pos {
		r.done = true
		return nil, errGrammarOffset
	}
	for _, c := range chunk {
		if c == r.plan.spec.Mark && r.v.FirstMark < 0 {
			r.v.FirstMark = r.pos
		}
		// Before either spelling diverges, the anchored head is the
		// very same DFA transition in both alternatives.
		if r.alt == mwLeft && r.v.Status == 0 && r.pos == r.v.Size && r.plan.class[c] == mwPlain {
			r.put(c, mwPlain)
			r.alternate = r.state
			if r.alternate == 0 {
				r.alt = mwDead
			}
			r.pos++
			continue
		}
		if r.alt != mwDead {
			r.wrapper(c)
		}
		if r.v.Status == 0 {
			r.put(c, r.plan.class[c])
		}
		r.pos++
	}
	if !final {
		return nil, nil
	}
	r.done = true
	if r.alt != mwTail {
		r.v.WrappedSize = 0
	}
	if r.v.Status == 0 {
		switch {
		case r.pending != mwIdle || r.quote != 0:
			r.v.Status = Invalid
		default:
			r.finishWord(r.pos)
			if r.v.Status == 0 {
				row := &r.v.Rows[r.v.Count]
				if row.Count == 0 {
					r.v.Status = Invalid
				} else {
					row.Mark = r.escape
					r.v.Count++
				}
			}
		}
	}
	return &r.v, nil
}

// MarkedTrackResult holds the bounded tokenized output of MarkedWordsPlan on a
// track or byte slice, plus an optional bounded pipe-split pair around FirstMark.
type MarkedTrackResult struct {
	Words      MarkedWords
	PipeLeft   [64]byte
	PipeRight  [64]byte
	PipeLeftN  uint8
	PipeRightN uint8
	HasPipe    bool
}

// ParseBytes tokenizes a bounded input buffer using MarkedWordsPlan.
func (p *MarkedWordsPlan) ParseBytes(b []byte, maxBytes int) (MarkedTrackResult, bool) {
	var out MarkedTrackResult
	if p == nil {
		return out, false
	}
	if maxBytes <= 0 || maxBytes > 512 {
		maxBytes = 512
	}
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	if len(b) < 4 || len(b) > maxBytes {
		return out, false
	}
	var rx MarkedReader
	if rx.Reset(p) != nil {
		return out, false
	}
	v, err := rx.Feed(b, true)
	if err != nil {
		return out, false
	}
	out.Words = *v
	if i := v.FirstMark; i >= 2 && i+3 < len(b) && b[i+1] == '|' {
		left := sqlTrimScalar(b[:i])
		right := sqlTrimScalar(b[i+2:])
		if len(left) > 0 && len(left) <= len(out.PipeLeft) && len(right) > 0 && len(right) <= len(out.PipeRight) {
			out.PipeLeftN = uint8(copy(out.PipeLeft[:], left))
			out.PipeRightN = uint8(copy(out.PipeRight[:], right))
			out.HasPipe = true
		}
	}
	return out, true
}

// ParseTrack tokenizes ctx's active track (or single-layer percent decode on TrackDecoded)
// without exposing raw track bytes to the caller.
func (p *MarkedWordsPlan) ParseTrack(ctx *ActionCtx, uriPlan, formPlan *PercentPlan, maxBytes int) (MarkedTrackResult, bool) {
	var out MarkedTrackResult
	if p == nil || ctx == nil {
		return out, false
	}
	if maxBytes <= 0 || maxBytes > 512 {
		maxBytes = 512
	}
	b := ctx.trackBuf
	st := ctx.Stats()
	mask := st.RawByteMask
	var buf [3 * 512]byte
	if ctx.Track() == TrackDecoded {
		if st.URLEncBytes == 0 {
			if st.HexUniEsc == 0 || st.NestedLayers > 1 {
				return out, false
			}
			mask = st.NormByteMask
		} else {
			if len(ctx.raw) == 0 || len(ctx.raw) > len(buf) || st.NestedLayers > 1 {
				return out, false
			}
			plan := uriPlan
			if st.QueryPlusDecoded && formPlan != nil {
				plan = formPlan
			}
			if plan == nil {
				return out, false
			}
			view := plan.Project(buf[:0], ctx.raw, ctx.sc)
			decoded, seen, ok, _ := view.Read(plan)
			mask = seen
			if !ok || len(decoded) > maxBytes {
				return out, false
			}
			b = decoded
		}
	}
	if p.spec.Words == nil || len(p.spec.Words.next) < 2 {
		return out, false
	}
	hasMark := false
	if p.spec.Mark != 0 && mask[p.spec.Mark>>6]&(1<<(p.spec.Mark&63)) != 0 {
		hasMark = true
	}
	if p.spec.Alternate != 0 && mask[p.spec.Alternate>>6]&(1<<(p.spec.Alternate&63)) != 0 {
		hasMark = true
	}
	if (p.spec.Mark != 0 || p.spec.Alternate != 0) && !hasMark {
		return out, false
	}
	return p.ParseBytes(b, maxBytes)
}
