package ragel

import "errors"

// PairShapeSpec selects the structural subset of a form grammar needed
// by a field subscriber. The optional reference applies only inside a
// value containing a second separator. Its prefix and authority consume
// the original events before that condition is known.
type PairShapeSpec struct {
	Fields                  *FormPlan
	KeyLimit, DistinctLimit int
	RejectTags              uint16
	RejectClasses           Class
	Quote                   byte
	Reference               *ReferencePlan
	Prefix                  *ASCIIClassifier
	Schemes                 uint64
	Separators              uint8
}

type PairShapePlan struct{ spec PairShapeSpec }
type PairShapeFacts struct {
	Plain, Simple, Distinct, QuotedPlain bool
}

func CompilePairShape(s PairShapeSpec) (*PairShapePlan, error) {
	if s.Fields == nil || s.Fields.padded || s.Fields.assignment == nil || s.Fields.assignment.keyMap == nil ||
		s.KeyLimit < 1 || s.KeyLimit > 64 || s.DistinctLimit < 1 || s.DistinctLimit > 48 ||
		s.Quote == '=' || s.Quote == '&' {
		return nil, errors.New("ragel: invalid pair shape specification")
	}
	if (s.Reference == nil) != (s.Prefix == nil) || s.Prefix != nil && (len(s.Prefix.next) < 2 || s.Prefix.output[1] != 0 || s.Schemes == 0) {
		return nil, errors.New("ragel: invalid pair reference")
	}
	return &PairShapePlan{spec: s}, nil
}
func (b *Builder) ObservePairShape(p *PairShapePlan, roles uint64) error {
	if p == nil || roles == 0 {
		return errors.New("ragel: invalid pair shape subscription")
	}
	var q scopeProgram
	if old := b.viewTerms.scopes; old != nil {
		if old.pairs != nil && old.pairs != p {
			return errors.New("ragel: conflicting pair shape plans")
		}
		q = *old
	}
	q.pairs = p
	q.pairRoles |= roles
	q.wake['&'], q.wake['='] = true, true
	if p.spec.Quote != 0 {
		q.wake[p.spec.Quote] = true
	}
	b.viewTerms.scopes = &q
	return nil
}
func (p *PairShapePlan) Capture(f RegionFacts, track TrackKind) (PairShapeFacts, bool) {
	v := ViewSpec{}
	if track == TrackDecoded {
		v.Kind = ViewDecoded
	} else if track != TrackRaw {
		return PairShapeFacts{}, false
	}
	x := f.scope(v)
	if p == nil || x == nil || x.plan.pairs != p || x.pair == nil || x.width == 0 {
		return PairShapeFacts{}, false
	}
	return x.pair.out, true
}

// plain requires a nonempty key and a separator in each pair. Distinct
// additionally requires valid key classes and a bounded, collision-free
// set of mapped fingerprints. Collision only withdraws this proof.
type pairColumn struct {
	out                      PairShapeFacts
	start, equal             int
	invalid, extra, declined bool
	opens, badInner          bool
	quoteEnd                 int
	inner                    bool
	count                    int
	hashes                   [48]uint32
	hash                     uint32
	candidates               uint64
	ref                      ReferenceReader
	prefix                   uint16
	matched, more            bool
}

func (c *pairColumn) reset(p *PairShapePlan) {
	c.invalid, c.extra, c.declined = false, false, false
	c.opens, c.inner, c.badInner = false, false, false
	c.quoteEnd, c.count = 0, 0
	c.startKey(p, 0)
}
func (c *pairColumn) startKey(p *PairShapePlan, i int) {
	c.start, c.equal = i, -1
	c.hash = 2166136261
	c.candidates = p.spec.Fields.assignment.keys.ids
	c.prefix, c.matched, c.more = 0, false, false
}
func (c *pairColumn) closePair(p *PairShapePlan) {
	if c.equal <= c.start {
		c.invalid, c.declined = true, true
	}
	if c.declined {
		return
	}
	if c.more {
		if !c.matched {
			c.declined = true
			return
		}
		c.ref.Feed(nil, true)
		f := &c.ref.f
		if f.Status != 0 || f.Dirty || f.Scheme&p.spec.Schemes == 0 || f.Count != p.spec.Separators || f.At >= 0 {
			c.declined = true
			return
		}
	}
	if c.count >= p.spec.DistinctLimit {
		c.declined = true
		return
	}
	for _, hash := range c.hashes[:c.count] {
		if hash == c.hash {
			c.declined = true
			return
		}
	}
	c.hashes[c.count] = c.hash
	c.count++
}

func (c *pairColumn) push(p *PairShapePlan, b byte, i int) bool {
	d := &p.spec
	if b == d.Quote && d.Quote != 0 {
		if i == 0 {
			c.opens = true
		} else if c.opens {
			// Snapshot just before a possible closing quote. If another
			// quote follows, the first one was interior and cannot unwrap.
			c.inner = !c.badInner && c.quoteEnd == 0 && i > 1 && !c.invalid && (c.start == i || c.equal > max(c.start, 1))
			c.quoteEnd = i + 1
		}
	}
	if b == '&' {
		c.closePair(p)
		c.startKey(p, i+1)
		return !c.declined
	}
	if c.equal < 0 {
		a := d.Fields.assignment
		n := i - c.start
		if b == '=' {
			c.equal = i
			if i == 1 && c.opens {
				c.badInner = true
			}
			if n == 0 {
				c.declined = true
			}
			if c.declined {
				return false
			}
			k := assignmentState{keyCandidates: c.candidates}
			k.finishKey(a, n, false)
			if k.facts.KeyClass&d.RejectClasses != 0 {
				c.declined = true
				return false
			}
			if d.Prefix != nil {
				c.prefix = 1
				return true
			}
			return false
		}
		if c.declined {
			return false
		}
		if n >= d.KeyLimit || a.tags[b]&d.RejectTags != 0 {
			c.declined = true
			return false
		}
		c.hash = (c.hash ^ uint32(a.keyMap[b])) * 16777619
		if c.candidates != 0 {
			op := d.Fields.value[b]
			c.candidates &= a.keys.accept[int(op>>formKeyRowShift)+n]
		}
		return true
	}
	if b == '=' {
		c.extra, c.more = true, true
	}
	if c.declined || c.prefix == 0 {
		return false
	}
	if !c.matched {
		c.prefix = d.Prefix.next[c.prefix][b]
		if c.prefix == 0 {
			return false
		}
		if i == c.equal+1 {
			c.ref = d.Reference.Start()
		}
		c.matched = d.Prefix.output[c.prefix] != 0
	}
	c.ref.advance(b)
	return true
}
func (c *pairColumn) finish(p *PairShapePlan, n int) {
	if n > c.start {
		c.closePair(p)
	}
	plain := n > 0 && !c.invalid
	c.out = PairShapeFacts{Plain: plain, Simple: plain && !c.extra, Distinct: !c.declined && c.count != 0, QuotedPlain: plain}
	if c.opens && c.quoteEnd == n {
		c.out.QuotedPlain = c.inner
	}
}
