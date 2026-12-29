package ragel

import (
	"errors"
	"math/bits"
	"unicode"
	"unicode/utf8"
)

// FlowWindowSpec selects at most one independent, bounded local view. A
// registered prefix end takes priority if its suffix belongs to TailASCII
// or the enabled Unicode classes. Otherwise use the supplied anchor. The
// containing field keeps its own decode state, chain scores and positions.
type FlowWindowSpec struct {
	MinOutput, MaxOutput                     int
	DefaultBefore, DefaultAfter              int
	LookBack, LookAhead                      int
	MaxSpan, RepeatedSpan, Keep, BoundaryRun int
	Stops, PairTail, RightFollowers          string
	// GroupGap optionally indexes an exact pair for scoped evidence.
	GroupGap                     string
	PairLead, RightQuote, Escape byte
	UTF8                         bool
	Prefix                       *WindowPrefix
	SkipSubMachines              uint64
	MaxDecodeBytes               int
}

type WindowPrefix struct {
	End                RegID
	MaxInput           int
	Initial, TailASCII string
	Letters, Numbers   bool
}

type WindowRequest struct {
	Independent    bool
	Start, End     int
	Anchor, Prefix bool
}

// LocalWindow's offsets are half open in its parent. Selected is false if
// the declaration chose the parent. An exhausted view never aliases it.
type LocalWindow struct {
	Start, End int
	Selected   bool
	Status     GrammarStatus
	Actions    FlowActions
}

// WindowWork counts separately delimited views, not parent scan steps.
type WindowWork struct{ Indexed, Selected, Views int }

const (
	edgeStop uint8 = 1 << iota
	edgeLeft
	edgeAfter
	edgeInitial
	edgeTail
)

type windowEdges struct {
	FlowWindowSpec
	kind   [256]uint8
	repeat int
}
type windowPlan struct {
	*windowEdges
	variant [4]*FlowActionPlan
}

func compileWindowEdges(s FlowWindowSpec) (*windowEdges, error) {
	if len(s.GroupGap) != 0 && len(s.GroupGap) != 2 {
		return nil, errors.New("ragel: group separator requires a pair")
	}
	if s.MaxOutput < 1 || s.MaxOutput > 4096 || s.MinOutput < 1 || s.MinOutput > s.MaxOutput || s.Keep < 1 || s.MaxSpan < s.Keep || s.MaxSpan > s.MaxOutput || s.RepeatedSpan < 0 || s.RepeatedSpan > s.MaxSpan || s.BoundaryRun < 2 || s.LookBack < 0 || s.LookBack > s.MaxOutput || s.LookAhead < 0 || s.LookAhead > s.MaxOutput || s.DefaultBefore < 0 || s.DefaultBefore > s.LookBack || s.DefaultAfter < 0 || s.DefaultAfter > s.LookAhead || s.MaxDecodeBytes < 0 {
		return nil, errors.New("ragel: invalid bounded window")
	}
	e := &windowEdges{FlowWindowSpec: s}
	add := func(k uint8, class string) {
		for i := 0; i < len(class); i++ {
			e.kind[class[i]] |= k
		}
	}
	add(edgeStop, s.Stops)
	add(edgeLeft, s.PairTail)
	add(edgeAfter, s.RightFollowers)
	if s.Prefix != nil {
		v := *s.Prefix
		if v.MaxInput < 1 || len(v.Initial) == 0 {
			return nil, errors.New("ragel: invalid prefix requirement")
		}
		e.Prefix = &v
		add(edgeTail, v.TailASCII)
		add(edgeInitial, v.Initial)
	}
	return e, nil
}

func compileFlowWindow(p *Program, s FlowActionSpec) (*windowPlan, error) {
	e, err := compileWindowEdges(*s.Window)
	if err != nil {
		return nil, err
	}
	if s.Runs == nil || s.Runs.threshold < 2 || e.Prefix != nil && int(e.Prefix.End) >= p.numRegs {
		return nil, errors.New("ragel: unresolved local view dependency")
	}
	e.repeat = s.Runs.threshold
	w := &windowPlan{windowEdges: e}
	s.Window = nil
	s.Partitions = nil
	s.Intervals = nil
	s.Runs = nil
	s.MaxBytes = e.MaxOutput
	s.Options.SkipSubMachines |= e.SkipSubMachines
	if e.MaxDecodeBytes > 0 {
		s.Options.MaxDecodeBytes = e.MaxDecodeBytes
	}
	for i := range w.variant {
		s.Options.EnableInlineDecode = i&1 != 0
		s.Options.EnableBase64Peek = i&2 != 0
		if w.variant[i], err = CompileFlowActions(p, s); err != nil {
			return nil, err
		}
	}
	return w, nil
}

const (
	edgePrev = iota
	edgeNext
	edgeRepeat
	edgeRune
	edgeGroup
)

type boundaryWord [5]uint64

type flowWindowIndex struct {
	p                       *windowEdges
	words                   []boundaryWord
	n, lastOuter            int
	prev                    byte
	maybeQuote, watchesTail bool
	incomplete              [utf8.UTFMax]byte
	held                    int
	request                 WindowRequest
	current                 LocalWindow
	work                    WindowWork
	done                    bool
	child                   *flowActionReader
}

func (r *flowWindowIndex) reset(p *windowEdges) {
	if r.child != nil && r.child.plan != nil {
		r.child.reset(nil)
	}
	*r = flowWindowIndex{p: p, words: r.words[:0], child: r.child}
}

// All endpoints, including a possible right delimiter completed by the
// following symbol, enter the same index. No source is consulted by bounds.
func (r *flowWindowIndex) put(b byte, run int, repeated bool) {
	p, i := r.p, r.n
	kind := p.kind[b]
	if i&63 == 0 {
		r.words = append(r.words, boundaryWord{})
	}
	word, bit := &r.words[i>>6], uint64(1)<<(i&63)
	if i > 0 && p.GroupGap != "" && p.GroupGap[0] == r.prev && p.GroupGap[1] == b {
		word[edgeGroup] |= bit
	}
	if kind&edgeStop != 0 || kind&edgeLeft != 0 && i > 0 && r.prev == p.PairLead || run >= p.BoundaryRun {
		word[edgePrev] |= bit
	}
	if kind&edgeStop != 0 {
		word[edgeNext] |= bit
	}
	if r.maybeQuote && kind&edgeAfter != 0 {
		r.words[(i-1)>>6][edgeNext] |= 1 << ((i - 1) & 63)
	}
	if repeated {
		word[edgeRepeat] |= bit
	}
	if p.UTF8 && b&0xc0 != 0x80 {
		word[edgeRune] |= bit
	}
	r.maybeQuote = b == p.RightQuote && (i == 0 || r.prev != p.Escape)
	if i == 0 {
		r.watchesTail = kind&edgeInitial != 0
	}
	if r.watchesTail {
		if i >= p.Prefix.MaxInput {
			r.watchesTail = false
		} else if b < utf8.RuneSelf {
			if r.held > 0 {
				r.lastOuter = i
				r.held = 0
			}
			if kind&edgeTail == 0 {
				r.lastOuter = i + 1
			}
		} else {
			r.incomplete[r.held] = b
			r.held++
			if utf8.FullRune(r.incomplete[:r.held]) {
				c, n := utf8.DecodeRune(r.incomplete[:r.held])
				if n != r.held || !(p.Prefix.Letters && unicode.IsLetter(c) || p.Prefix.Numbers && unicode.IsNumber(c)) {
					r.lastOuter = i + 1
				}
				r.held = 0
			}
		}
	}
	r.prev = b
	r.n++
}

// Find the nearest recorded point in [lo,hi). The lookup is bounded by
// the compiled halo, including for long repetitive prefixes.
func (r *flowWindowIndex) nearest(k, lo, hi int, last bool) int {
	if lo >= hi {
		return -1
	}
	a, z, step := lo>>6, (hi-1)>>6, 1
	if last {
		a, z, step = z, a, -1
	}
	for j := a; ; j += step {
		w := r.words[j][k]
		if j == lo>>6 {
			w &= ^uint64(0) << (lo & 63)
		}
		if j == (hi-1)>>6 {
			w &= ^uint64(0) >> (63 - ((hi - 1) & 63))
		}
		if w != 0 {
			if last {
				return (j << 6) + 63 - bits.LeadingZeros64(w)
			}
			return (j << 6) + bits.TrailingZeros64(w)
		}
		if j == z {
			break
		}
	}
	return -1
}

func (r *flowWindowIndex) bounds(from, to int) (int, int) {
	p := r.p
	start := from
	wide := to-from > p.MaxSpan || to-from > p.RepeatedSpan && r.hasRun(from, to)
	if wide {
		start = to
		from = max(from, to-p.Keep)
	}
	lo := max(0, from-p.DefaultBefore)
	if j := r.nearest(edgePrev, max(0, from-p.LookBack), start, true); j >= 0 {
		lo = j + 1
	}
	if lo >= to {
		lo = max(0, to-1)
	}
	hi := min(r.n, to+p.DefaultAfter)
	if j := r.nearest(edgeNext, to, min(r.n, to+p.LookAhead), false); j >= 0 {
		hi = j
	}
	if p.UTF8 {
		if lo > 0 {
			lo = max(0, r.nearest(edgeRune, 0, lo+1, true))
		}
		if hi < r.n {
			hi = r.nearest(edgeRune, hi, r.n, false)
			if hi < 0 {
				hi = r.n
			}
		}
	}
	return lo, hi
}

func (r *flowWindowIndex) hasRun(from, to int) bool {
	if r.p.repeat < 2 {
		return false
	}
	return r.nearest(edgeRepeat, from+r.p.repeat-1, to, false) >= 0
}

func (a FlowActions) WindowWork() WindowWork {
	if a.state == nil || a.state.plan == nil || a.state.plan.window == nil || a.state.index == nil {
		return WindowWork{}
	}
	w := a.state.index.work
	w.Indexed = a.state.index.n
	return w
}

// SelectWindow requests the declared view once, using already committed
// anchor evidence. The only new action state belongs to a shorter spelling
// with different start/end guards, not a second scan of the parent lane.
func (a FlowActions) SelectWindow(q WindowRequest) (LocalWindow, bool) {
	if a.Status() != 0 || a.state.plan.window == nil || a.state.index == nil {
		return LocalWindow{}, false
	}
	x := a.state
	r, p := x.index, x.plan.window
	if r.done {
		if q != r.request {
			return LocalWindow{}, false
		}
		return r.current, true
	}
	n := r.n
	if n != x.cursor || q.Anchor && (q.Start < 0 || q.End <= q.Start || q.End > n) {
		return LocalWindow{}, false
	}
	r.done = true
	r.request = q
	result := &r.current
	result.End = n
	var lo, hi int
	if q.Prefix && p.Prefix != nil && r.watchesTail && r.held == 0 {
		acts := a.Results()
		if e := int(acts.Register(TrackRaw, p.Prefix.End)); e > 0 && e < n && e >= r.lastOuter {
			hi = e
		}
	}
	if hi == 0 && q.Anchor {
		lo, hi = r.bounds(q.Start, q.End)
		if hi-lo < p.MinOutput {
			return *result, true
		}
	}
	if hi == 0 || hi-lo == n {
		return *result, true
	}
	result.Start, result.End = lo, hi
	if hi-lo > p.MaxOutput {
		result.Status = Overflow
		return *result, true
	}
	i := 0
	if x.lane.Stats.HasDecoded {
		i |= 1
	}
	if x.lane.Stats.B64Len > 0 {
		i |= 2
	}
	if q.Independent {
		i = 3
	}
	if r.child == nil {
		r.child = new(flowActionReader)
	}
	child := r.child
	child.reset(p.variant[i])
	// The local language has its own EOF, left boundary, contextual decoders
	// and frequency distribution. Only this bounded event slice is submitted.
	for _, symbol := range x.raw[lo:hi] {
		child.put(symbol)
	}
	child.close(false, hi-lo)
	if x.local != nil {
		x.local.locals++
		x.local.localBytes += child.cursor
	}
	r.work.Views++
	r.work.Selected = hi - lo
	result.Status = child.status
	if result.Status == 0 {
		result.Selected = true
		result.Actions = FlowActions{child}
	}
	return *result, true
}
