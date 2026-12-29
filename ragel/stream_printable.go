package ragel

import "errors"

// ObservePrintableTokens requests the bounded transfer hypothesis on
// whole spellings. Raw is required because every transport shares that
// recognizer until its first divergent symbol. A decoder, if needed, must
// already be present in the field plan. No independent decoder is started.
func (b *Builder) ObservePrintableTokens(views ...GrammarView) error {
	if len(views) == 0 {
		return errors.New("ragel: missing printable spelling")
	}
	mask := b.viewTerms.printable | 1<<RawView
	for _, v := range views {
		switch v {
		case RawView:
		case FormView:
			p := b.viewTerms.percent
			if p == nil || !p.options.PlusAsSpace || p.options.EscapedPlusAsSpace || b.viewTerms.pctLimit < 3*MaxPrintableToken {
				return errors.New("ragel: missing printable form stream")
			}
		case JSONView:
			if b.viewTerms.jsonLimit < 6*MaxPrintableToken {
				return errors.New("ragel: missing printable escape stream")
			}
		default:
			return errors.New("ragel: unsupported printable spelling")
		}
		mask |= 1 << v
	}
	b.viewTerms.printable = mask
	return nil
}

type printableViews struct {
	raw, form, escaped PrintableToken
}

// Each buffer has its own committed length. Payload bytes beyond the
// active prefix are never copied, read, or exposed to a consumer.
func (t *PrintableToken) start() {
	t.invalid, t.pad, t.fromHex = false, false, false
	t.n = 0
	t.plain.n, t.rotated.n, t.hex.n = 0, 0, 0
	t.plain.invalid, t.rotated.invalid, t.hex.invalid, t.hex.pending = false, false, false, false
}
func (t *PrintableToken) fork(s *PrintableToken) {
	if s.invalid {
		t.start()
		t.invalid = true
		return
	}
	t.q, t.pad, t.invalid, t.fromHex, t.n, t.high = s.q, s.pad, s.invalid, s.fromHex, s.n, s.high
	t.plain.n, t.plain.invalid = s.plain.n, s.plain.invalid
	t.rotated.n, t.rotated.invalid = s.rotated.n, s.rotated.invalid
	t.hex.n, t.hex.invalid, t.hex.pending, t.hex.high = s.hex.n, s.hex.invalid, s.hex.pending, s.hex.high
	copy(t.plain.data[:], s.plain.data[:s.plain.n])
	copy(t.rotated.data[:], s.rotated.data[:s.rotated.n])
	copy(t.hex.data[:], s.hex.data[:s.hex.n])
}

func (s *Scratch) beginPrintable(mask uint8, n int) {
	s.printable = nil
	if n < 8 || n > 6*MaxPrintableToken {
		return
	}
	possible := n <= MaxPrintableToken && n&3 == 0 || mask&(1<<FormView) != 0 && n <= 3*MaxPrintableToken || mask&(1<<JSONView) != 0 && n <= 6*MaxPrintableToken
	if possible {
		s.printable = s.printableStore
		s.printable.raw.start()
	}
}

// PrintableFacts exposes neither the submitted bytes nor the candidate's
// spelling. A negative result for an available view is final.
type PrintableFacts struct {
	Bytes     int
	Mask      [4]uint64
	Candidate bool
}

func printableAt(f RegionFacts, v GrammarView) (*PrintableToken, int, bool) {
	s := f.lane
	if s == nil || f.delivery == nil || f.delivery.activeLane != s || s.rawTrack.prog == nil || s.Stats.FastScalarCertified || s.Stats.ZeroSignalCertified ||
		s.Stats.BytesTotal != f.width || f.width <= 0 || s.rawTrack.prog.viewTerms.printable&(1<<v) == 0 {
		return nil, 0, false
	}
	n := f.width
	var run *PrintableToken
	if s.printable != nil {
		run = &s.printable.raw
	}
	var lane *viewTermLane
	switch v {
	case RawView:
	case FormView:
		z := &s.percentTerms
		if n > 3*MaxPrintableToken {
			return nil, 0, false
		}
		if z.active {
			if !z.sealed || z.invalid || z.next != 0 || z.utf8 != 0 {
				return nil, 0, false
			}
			lane = &z.viewTermLane
		} else if !s.Stats.ValidUTF8 {
			return nil, 0, false
		}
	case JSONView:
		z := &s.escaped
		if n > 6*MaxPrintableToken {
			return nil, 0, false
		}
		if z.active {
			if !z.sealed || z.esc.bad || z.esc.tags != 0 || z.utf8 != 0 {
				return nil, 0, false
			}
			lane = &z.viewTermLane
		} else if !s.Stats.ValidUTF8 {
			return nil, 0, false
		}
	default:
		return nil, 0, false
	}
	if lane != nil {
		n = lane.prefix + lane.emitted
		run = lane.printable
	}
	if n < 8 || n > MaxPrintableToken || n&3 != 0 {
		return nil, n, true
	}
	return run, n, run != nil
}

// ReadPrintable returns only the facts necessary to admit an independent
// derived spelling. The boolean is false on a missing or broken stream.
func ReadPrintable(f RegionFacts, v GrammarView) (PrintableFacts, bool) {
	t, n, ok := printableAt(f, v)
	if !ok {
		return PrintableFacts{}, false
	}
	var candidate bool
	if t != nil {
		_, k := t.Spelling()
		candidate = k != 0
	}
	mask := f.lane.Stats.RawByteMask
	if v == FormView && f.lane.percentTerms.active {
		mask = f.lane.percentTerms.mask
	}
	if v == JSONView && f.lane.escaped.active {
		mask = f.lane.escaped.mask
	}
	return PrintableFacts{Bytes: n, Mask: mask, Candidate: candidate}, true
}

// Capture detaches the already reduced alternative for another bounded
// reducer. It never asks the field to supply source or transformed bytes.
func (t *PrintableToken) Capture(f RegionFacts, v GrammarView) bool {
	s, _, ok := printableAt(f, v)
	if s == nil {
		t.start()
		t.Reject()
	} else {
		t.fork(s)
	}
	return ok
}
