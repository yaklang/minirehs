package ragel

// HTTPBodyFacts are computed before handing bytes to the selected entity
// reader. A missing declaration is distinct from a conflicting or damaged
// one. In particular an unknown fact cannot exclude a fallback projection.
type HTTPBodyFacts struct{ Known, Facts uint64 }

func (b HTTPBodyFacts) Get(id FactID) (value, known bool) {
	bit := idBit(uint64(id))
	return b.Facts&bit != 0, b.Known&bit != 0
}

type HTTPFraming uint8

const (
	HTTPUndecided HTTPFraming = iota
	HTTPNoBody
	HTTPFixed
	HTTPChunked
	HTTPCloseDelimited
	HTTPAmbiguous
)

// HTTPHead is the message-level state shared by borrowed and incremental
// readers. Offsets are absolute. Declared is the last occurrence, -1 on
// an absent or malformed length. The counters and per-field projections
// remain available when a framing or media reference is ambiguous.
type HTTPHead struct {
	columns                                          *HeaderColumns
	batch                                            *HTTPHeadBatch
	plan                                             *HTTPPlan
	maxLength                                        int
	Start, Next                                      int
	Lengths, Transfers, Declared                     int
	Code                                             int
	Framing                                          HTTPFraming
	Media                                            MediaReference
	Body                                             HTTPBodyFacts
	Status                                           GrammarStatus
	CRLF, BareLF, ContainsChunked, Chunked, Identity bool
	invalidFraming                                   bool
}

func (h *HTTPHead) begin(p *HTTPPlan, start *StartLine, limit int) {
	*h = HTTPHead{plan: p, maxLength: limit, Start: start.Start, Next: start.Next, Declared: -1, Code: start.Code, Status: start.Status}
	if start.Terminated {
		h.ending(start.End)
	}
}

func (h *HTTPHead) ending(end int) {
	if h.plan.window > 0 && h.Next-h.Start > h.plan.window {
		return
	}
	if h.Next-end >= 2 {
		h.CRLF = true
	} else {
		h.BareLF = true
	}
	if h.CRLF && h.BareLF {
		h.Status |= Invalid | Recovered
	}
}

// SplitStart initializes one borrowed message. The wire length bounds
// decimal accumulation without losing the first prefix above that bound.
func (h *HTTPHead) SplitStart(p *HTTPPlan, data []byte, out *StartLine) (line, rest []byte) {
	line, rest = p.SplitStart(data, out)
	h.begin(p, out, len(data))
	return
}

// SplitHeader commits one physical line and the corresponding control.
// Pass the unconsumed suffix of the original message. A caller-owned
// folding grammar may consume additional continuation lines in between.
// It must not skip fields with independent control identities.
func (h *HTTPHead) SplitHeader(data, scratch []byte, hash bool, out *HeaderLine, c *HTTPControl) (line, rest, lower []byte) {
	return h.OpenHeader(data, scratch, hash, out, c, nil)
}

func (h *HTTPHead) commitHeader(data, line, rest []byte, out *HeaderLine, c *HTTPControl) {
	base := h.maxLength - len(data)
	h.Next = h.maxLength - len(rest)
	if len(line) == 0 {
		h.end(rest != nil)
		return
	}
	if rest != nil {
		h.ending(base + len(line))
	} else {
		h.Status |= Partial
	}
	h.observe(c, base, out.Valid && !out.HasNUL)
}

func (h *HTTPHead) commitFramed(base, lineLen, nextOff int, terminated, valid, hasNUL bool, c *HTTPControl) {
	h.Next = base + nextOff
	if lineLen == 0 {
		h.end(terminated)
		return
	}
	if terminated {
		h.ending(base + lineLen)
	} else {
		h.Status |= Partial
	}
	h.observe(c, base, valid && !hasNUL)
}

// HTTPHeadBatch frames a borrowed HTTP header block (and optionally drains
// inline Cookie pairs) in caller-owned reusable storage with zero heap
// allocations on reuse. Attach to an HTTPHead via UseBatch before calling
// OpenHeader / SplitHeader, and call Release after the header loop ends so
// pooled scratch does not retain request slices.
type HTTPHeadBatch struct {
	data         []byte
	hash         bool
	cookieLimit  int
	dirtyControl bool
	native       httpHeadBatchNative
}

// UseBatch attaches a reusable batch framer to h for the header block
// beginning at data. cookieLimit < 0 enables unlimited inline Cookie
// draining up to the internal batch capacity; 0 disables inline Cookie
// draining; > 0 caps total inline cookies across the block and disables
// inline draining after any Cookie fallback.
func (h *HTTPHead) UseBatch(b *HTTPHeadBatch, data []byte, cookieLimit int) {
	if b == nil {
		h.batch = nil
		return
	}
	b.data = data
	b.cookieLimit = cookieLimit
	b.dirtyControl = true
	b.resetNative()
	h.batch = b
}

// Release detaches borrowed input slices while keeping reusable native
// scratch buffers allocated for future messages.
func (b *HTTPHeadBatch) Release() {
	if b == nil {
		return
	}
	b.data = nil
	b.resetNative()
}

func (h *HTTPHead) observe(c *HTTPControl, base int, valid bool) {
	if !valid {
		h.Status |= Invalid | Recovered
	}
	h.Status |= c.Status
	switch c.Kind {
	case HTTPLength:
		h.Lengths++
		h.Declared = c.Length
		if c.InvalidLength {
			h.Declared = -1
		}
		h.invalidFraming = h.invalidFraming || !valid || c.Status != 0 || h.Lengths > 1 || h.Transfers > 0
	case HTTPTransfer:
		h.Transfers++
		h.ContainsChunked = h.ContainsChunked || c.ContainsChunked
		h.Chunked, h.Identity = c.Chunked, c.Identity
		h.invalidFraming = h.invalidFraming || !valid || !c.Chunked || h.Transfers > 1 || h.Lengths > 0
	case HTTPMedia:
		h.Media.commit(&c.Media, base)
		if !valid {
			h.Media.Status |= Invalid | Recovered
			h.Media.Classes = 0
		}
		h.Status |= h.Media.Status
	}
}

func (h *HTTPHead) end(terminated bool) {
	if !terminated {
		h.Status |= Partial
		return
	}
	p := h.plan
	switch {
	case p.response && ((h.Code >= 100 && h.Code < 200) || h.Code == 204 || h.Code == 304):
		h.Framing = HTTPNoBody
	case h.invalidFraming:
		h.Framing = HTTPAmbiguous
		h.Status |= Invalid | Recovered
	case h.Chunked:
		h.Framing = HTTPChunked
	case h.Declared >= 0:
		h.Framing = HTTPFixed
	case p.response:
		h.Framing = HTTPCloseDelimited
	default:
		h.Framing = HTTPNoBody
	}
	h.Body = p.selectBody(h.Media)
}

// ProjectBody selects the grammar for an independently provided media
// view, e.g. a decoded capture with no HTTP head. It does not modify any
// wire reference or resolve conflicts in the original message.
func (p *HTTPPlan) ProjectBody(classes Class) HTTPBodyFacts {
	return p.selectBody(MediaReference{Classes: classes, Present: true})
}

func (p *HTTPPlan) selectBody(media MediaReference) HTTPBodyFacts {
	if p.body == nil {
		return HTTPBodyFacts{}
	}
	if media.Status == 0 && media.Classes == 0 {
		return p.plainBody
	}
	return p.evaluateBody(media)
}

func (p *HTTPPlan) evaluateBody(m MediaReference) HTTPBodyFacts {
	v := grammarEval{plan: p.body, media: m}
	v.field.Role = p.role
	v.commit()
	return HTTPBodyFacts{v.field.Known, v.field.Facts}
}

func (h *HTTPHead) observeEvent(e *HeaderEvent, c *HTTPControl) {
	h.Next = e.Next
	h.Status |= e.Status
	if e.Empty() {
		h.end(e.Terminated)
		return
	}
	if e.Terminated {
		h.ending(e.End)
	}
	h.observe(c, 0, e.Valid && !e.HasNUL)
}

// MixedContinuation checks a different interpretation of an overlong
// blank line. Under strict CRLF framing those extra CRs belong to one
// more field. Only the still-uncommitted suffix can contribute evidence.
// The original entity boundary is unchanged.
func (h *HTTPHead) MixedContinuation(rest []byte) bool {
	if h.plan == nil {
		return false
	}
	pos := h.Next - h.Start
	if h.plan.window != 0 {
		if pos > h.plan.window {
			return h.BareLF && h.CRLF
		}
		rest = rest[:min(len(rest), h.plan.window-pos)]
	}
	if h.BareLF {
		return true
	}
	for len(rest) != 0 {
		line, tail, _ := h.plan.headers.lines.Marked(rest)
		if tail == nil {
			break
		}
		width := len(rest) - len(tail)
		if len(line) == 0 && width <= 2 {
			break
		}
		if width == len(line)+1 {
			return true
		}
		rest = tail
	}
	return false
}
