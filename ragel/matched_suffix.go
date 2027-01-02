package ragel

import "errors"

// SuffixSpec activates a grammar just after the first committed trigger.
// In plain mode the classifier emits at end of field. Bits in Prefix also
// persist when accepted strictly before EOF. In group mode a complete head
// must be followed by one balanced group, then just Trailing bytes.
type SuffixSpec struct {
	Head    *ASCIIClassifier
	Tracks  TrackMask
	AtStart bool
	Prefix  uint64
	Group   *SuffixGroup
}

type SuffixGroup struct {
	Open, Close, Escape byte
	Quotes, Trailing    string
}

// MatchedSuffix is immutable. The classifier and a single counter implement
// the nested mode without retaining the prefix, content, or a token stack.
type MatchedSuffix struct {
	head                *ASCIIClassifier
	tracks              TrackMask
	start, group        bool
	prefix              uint64
	open, close, escape byte
	quotes, trailing    [4]uint64
}

func CompileMatchedSuffix(s SuffixSpec) (*MatchedSuffix, error) {
	if s.Head == nil || len(s.Head.next) < 2 || s.Tracks == 0 || s.Tracks&^TrackMaskAll != 0 {
		return nil, errors.New("ragel: invalid suffix classifier or track mask")
	}
	p := &MatchedSuffix{head: s.Head, tracks: s.Tracks, start: s.AtStart, prefix: s.Prefix}
	if g := s.Group; g != nil {
		if g.Open == g.Close || s.Prefix != 0 {
			return nil, errors.New("ragel: ambiguous group suffix")
		}
		p.group, p.open, p.close, p.escape = true, g.Open, g.Close, g.Escape
		p.quotes = BuildByteSetMask(g.Quotes)
		p.trailing = BuildByteSetMask(g.Trailing)
		if probeMember(&p.quotes, p.open) || probeMember(&p.quotes, p.close) || g.Escape != 0 && probeMember(&p.quotes, p.escape) {
			return nil, errors.New("ragel: overlapping group punctuation")
		}
	}
	return p, nil
}

// SuffixObservation names passive outputs without holding a scan handle.
type SuffixObservation struct {
	end         RegID
	lo, hi      RegID
	wide, valid bool
}

func (o SuffixObservation) Result(a ActionFacts, t TrackKind) (end int, classes uint64) {
	if !o.valid {
		return 0, 0
	}
	end = int(a.Register(t, o.end))
	if end == 0 {
		return 0, 0
	}
	classes = uint64(uint32(a.Register(t, o.lo)))
	if o.wide {
		classes |= uint64(uint32(a.Register(t, o.hi))) << 32
	}
	return
}

// Continuations need a trigger that commits on its last byte. Reject
// deferred regular-expression matches that might report a past position.
func immediateTrigger(e Expr) bool {
	switch x := e.(type) {
	case *litAtomExpr:
		if x == nil || len(x.lits) == 0 {
			return false
		}
		for _, s := range x.lits {
			if s == "" {
				return false
			}
		}
		return true
	case *altCombExpr:
		if x == nil || len(x.branches) == 0 {
			return false
		}
		for _, v := range x.branches {
			if !immediateTrigger(v) {
				return false
			}
		}
		return true
	}
	return false
}

// ObserveFirstSuffix joins a consuming literal in the shared matcher to
// its continuation. Later occurrences never overwrite the first source.
func (b *Builder) ObserveFirstSuffix(name string, trigger Expr, p *MatchedSuffix) (SuffixObservation, error) {
	if p == nil || p.head == nil || !immediateTrigger(trigger) || name == "" {
		return SuffixObservation{}, errors.New("ragel: missing suffix binding")
	}
	var all uint64
	for _, m := range p.head.output {
		all |= m
	}
	width := 2
	if all>>32 != 0 {
		width++
	}
	if b.numRegs+width > MaxRegs || len(b.trackStateSpecs) >= MaxSubMachines {
		return SuffixObservation{}, errors.New("ragel: suffix binding capacity exceeded")
	}
	o := SuffixObservation{end: b.ObservationReg(name + "_at"), lo: b.ObservationReg(name + "_classes"), valid: true}
	if width == 3 {
		o.hi = b.ObservationReg(name + "_upper")
		o.wide = true
	}
	id := b.RegisterTrackState(name, false, func() TrackState { return &suffixMachine{p: p, out: o} })
	guarded := trigger
	if p.tracks != TrackMaskAll {
		guarded = b.GuardTrack(p.tracks, guarded)
	}
	if p.start {
		guarded = b.GuardOffsetBelow(1, guarded)
	}
	b.OnMatch(guarded, func(c *ActionCtx) {
		if p.tracks&(1<<c.trackKind) == 0 || p.start && c.mFrom != 0 || c.mTo <= c.mFrom || c.mTo > 0x7fffffff || c.Reg(o.end) != 0 {
			return
		}
		c.SetReg(o.end, int32(c.mTo))
		c.EnterSubMachine(id)
	})
	return o, nil
}

type suffixMachine struct {
	p               *MatchedSuffix
	out             SuffixObservation
	state           uint16
	accept          uint64
	depth           int
	quote           byte
	escaped, closed bool
}

func (s *suffixMachine) Reset() {
	*s = suffixMachine{p: s.p, out: s.out, state: 1, accept: s.p.head.output[1] & s.p.prefix}
}

func (s *suffixMachine) Step(_ *ActionCtx, b byte) bool {
	p := s.p
	if s.closed {
		if !probeMember(&p.trailing, b) {
			s.accept = 0
			return false
		}
		return true
	}
	if s.depth > 0 {
		switch {
		case s.escaped:
			s.escaped = false
		case s.quote != 0:
			if b == s.quote {
				s.quote = 0
			} else if b == p.escape && b != 0 {
				s.escaped = true
			}
		case probeMember(&p.quotes, b):
			s.quote = b
		case b == p.open:
			s.depth++
		case b == p.close:
			s.depth--
			if s.depth == 0 {
				s.closed = true
			}
		}
		return true
	}
	if p.group && b == p.open {
		s.accept = p.head.output[s.state]
		s.depth = 1
		return s.accept != 0
	}
	s.state = p.head.next[s.state][b]
	s.accept |= p.head.output[s.state] & p.prefix
	return s.state != 0
}

func (s *suffixMachine) OnEOF(c *ActionCtx) {
	bits := s.accept
	if s.p.group {
		if !s.closed {
			return
		}
	} else {
		bits |= s.p.head.output[s.state]
	}
	if bits != 0 {
		c.SetReg(s.out.lo, int32(bits))
		if s.out.wide {
			c.SetReg(s.out.hi, int32(bits>>32))
		}
	}
}
