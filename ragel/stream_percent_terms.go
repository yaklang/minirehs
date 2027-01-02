package ragel

import "errors"

// ObservePercentContinuation adds one tolerant percent transform to an
// existing strict spelling and its physical / unquoted counterparts. The
// transform only contributes matches when it actually shortens the view.
// All branches use the same compiled automaton and immutable output map.
func (b *Builder) ObservePercentContinuation(p *PercentPlan, limit int, masks ...*LiteralMask) error {
	v := b.viewTerms
	if v.percent == nil || p == nil || limit <= 0 || limit > v.pctLimit || (v.jsonLimit != 0 && limit > v.jsonLimit) {
		return errors.New("ragel: missing or insufficient base view")
	}
	options := v.percent.options
	options.RequireUTF8 = false
	options.AllowMalformed = true
	options.PreserveEscapedNUL = true
	if options != p.options || v.continuePlan != nil && v.continueLimit != limit {
		return errors.New("ragel: incompatible percent continuation")
	}
	if err := b.observeViewTerms(v.percent, v.pctLimit, masks); err != nil {
		return err
	}
	b.viewTerms.continuePlan, b.viewTerms.continueLimit = p, limit
	return nil
}

type termPoint struct {
	ac    int
	found uint64
}

func (t *termPoint) accept(a *acDFA, b byte) {
	at := t.ac*a.stride + int(a.alphaMap[b])
	if a.use32 {
		t.ac = int(a.trans32[at] & 0x7fffffff)
	} else {
		t.ac = int(a.trans16[at] & 0x7fff)
	}
	t.found |= a.viewBits[t.ac]
}

// percentTail is dormant until the first divergent event. A child
// inherits its parent's exact search state, including suffix outputs.
// A partial escape buffers at most the introducer and one hex digit.
type percentTail struct {
	list  *KVListReader
	level uint8
	tap   *variantNode
	termPoint
	next, first     byte
	active, shorter bool
}

type percentFollowers struct {
	plan              *PercentPlan
	escaped, strict   percentTail
	alternate, second percentTail
}

func (t *percentTail) emit(a *acDFA, p *PercentPlan, b byte, child *percentTail) {
	t.event(a, p, b, child, false, 1)
}
func (t *percentTail) event(a *acDFA, p *PercentPlan, b byte, child *percentTail, plus bool, width int) {
	if t.list != nil {
		t.list.unit(t.level, b, plus, width)
		if a == nil {
			return
		}
	}
	tap := t.tap
	if tap != nil && tap.enabled {
		tap.enter(b, plus, width)
	}
	if child != nil {
		child.push(a, p, t.termPoint, b, nil)
	}
	t.accept(a, b)
	if tap != nil && tap.enabled {
		tap.leave(t.ac, b, width)
	}
}
func (t *percentTail) pending(a *acDFA, p *PercentPlan, child *percentTail) {
	if t.next != 0 {
		t.emit(a, p, '%', child)
		if t.next == 2 {
			t.emit(a, p, t.first, child)
		}
		t.next = 0
	}
}
func (t *percentTail) push(a *acDFA, p *PercentPlan, base termPoint, b byte, child *percentTail) {
	if !t.active {
		if p.literal[b] == uint16(b) {
			return
		}
		t.active = true
		if t.list != nil {
			t.list.shared[t.level] = true
		}
		t.termPoint = base
	}
	if t.next != 0 {
		x := syntaxBytes[b].hex
		if x < 16 {
			if t.next == 1 {
				t.first = b
				t.next = 2
				return
			}
			code := syntaxBytes[t.first].hex<<4 | x
			if code == 0 {
				t.pending(a, p, child)
				t.emit(a, p, b, child)
			} else {
				t.next = 0
				t.shorter = true
				if t.list != nil && t.level == 0 {
					t.list.digits = [2]byte{t.first, b}
				}
				t.event(a, p, byte(p.escaped[code]), child, false, 3)
			}
			return
		}
		t.pending(a, p, child)
	}
	if b == '%' {
		t.next = 1
		return
	}
	t.event(a, p, byte(p.literal[b]), child, b == '+' && p.options.PlusAsSpace, 1)
}

// The strict and tolerant decoders agree through the first incomplete,
// malformed or preserved unit. Fork before committing that unit. Once a
// fork exists later escapes never restart the common prefix.
func (z *percentFollowers) copyPrimary(s *percentMaskState) percentTail {
	if z.alternate.active {
		return z.alternate
	}
	return percentTail{termPoint: s.termPoint, active: s.active, shorter: s.shorter, next: s.next, first: s.first}
}
func (z *percentFollowers) fork(s *percentMaskState) {
	z.alternate = z.copyPrimary(s)
	z.second = z.strict
	z.alternate.tap, s.tap = s.tap, nil
	z.alternate.list, s.list = s.list, nil
	z.strict.list = nil
	z.strict.tap = nil
}
func (z *percentFollowers) advance(a *acDFA, s *percentMaskState, b byte) {
	if !z.alternate.active && s.next != 0 {
		x := syntaxBytes[b].hex
		if x >= 16 || s.next == 2 && s.hi|x == 0 {
			z.fork(s)
		}
	}
	if z.alternate.active {
		z.alternate.push(a, z.plan, termPoint{}, b, &z.second)
	}
}
func (z *percentFollowers) finish(a *acDFA, s *percentMaskState) {
	if s.next != 0 && !z.alternate.active {
		z.fork(s)
	}
	z.strict.pending(a, z.plan, nil)
	z.escaped.pending(a, z.plan, nil)
	z.alternate.pending(a, z.plan, &z.second)
	z.second.pending(a, z.plan, nil)
}

// ContinuationTerms reads the union of matches on the requested spelling
// and its shorter child. It never requests input, allocates a decoder, or
// extends the lifetime of a field. False means not available.
func (p *PercentPlan) ContinuationTerms(o RegionOutput, v ViewSpec, m *LiteralMask) (uint64, bool) {
	sc := o.lane
	if sc == nil || o.delivery == nil || o.delivery.activeLane != sc || m == nil || sc.Stats.ZeroSignalCertified || sc.rawTrack.prog == nil || o.width != sc.Stats.BytesTotal || o.width <= 0 || v.MaxBytes > 0 && o.width > v.MaxBytes {
		return 0, false
	}
	plan := &sc.rawTrack.prog.viewTerms
	z := sc.followers
	if p == nil || z == nil || z.plan == nil || z.plan.options != p.options || o.width > plan.continueLimit {
		return 0, false
	}
	var binding viewTermBinding
	for _, k := range plan.bindings {
		if k.mask == m {
			binding = k
			break
		}
	}
	if binding.width == 0 {
		return 0, false
	}
	extract := func(bits uint64) uint64 { return bits >> binding.shift & (uint64(1)<<binding.width - 1) }
	s := &sc.percentTerms
	var child *percentTail
	var base uint64
	if v.Kind == ViewPercent && v.Percent != nil && v.Percent.options == p.options && z.alternate.active {
		base = extract(z.alternate.found)
		child = &z.second
	} else {
		switch v.Kind {
		case ViewJSON:
			if sc.escaped.active {
				child = &z.escaped
			} else {
				v.Kind = ViewRaw
				if v.JSONStrict && !sc.Stats.ValidUTF8 {
					return 0, false
				}
			}
		case ViewPercent:
			if v.Percent == nil {
				return 0, false
			}
			if v.Percent.options == p.options {
				if !s.active {
					v.Kind = ViewRaw
				} else {
					base = extract(s.found)
					child = &z.strict
					if child.shorter {
						base |= extract(child.found)
					}
					return base, true
				}
			} else {
				child = &z.strict
			}
		case ViewRaw:
		default:
			return 0, false
		}
		masks, ok := v.Terms(o, m)
		if !ok {
			return 0, false
		}
		base = masks[0]
		if v.Kind == ViewRaw {
			if z.alternate.active {
				child = &z.alternate
			} else if s.shorter {
				base |= extract(s.found)
			}
		}
	}
	if child != nil && child.shorter {
		base |= extract(child.found)
	}
	return base, true
}
