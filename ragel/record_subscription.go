package ragel

import "errors"

// RecordSubscription declares a bounded record grammar on the raw and
// normalized tracks. Span terms share the field automaton. Only matches
// contained in a complete quoted value may contribute to the summary.
type RecordSubscription struct {
	plan *RecordPlan
	rule RecordSpanRule
}

const (
	recordTerm = binaryTermBase + 4 + iota
	recordSuffix
)

func CompileRecordSubscription(p *RecordPlan, r RecordSpanRule) (*RecordSubscription, error) {
	if p == nil || r.RejectTerminals != nil && r.RejectTerminals.maxLen > 255 || r.RejectMask != nil && r.RejectMask.maxLen > 255 {
		return nil, errors.New("ragel: invalid record projection")
	}
	return &RecordSubscription{plan: p, rule: r}, nil
}
func (b *Builder) ObserveRecords(p *RecordSubscription) error {
	if p == nil || p.plan == nil {
		return errors.New("ragel: nil record subscription")
	}
	var q scopeProgram
	if old := b.viewTerms.scopes; old != nil {
		if old.record != nil && old.record != p {
			return errors.New("ragel: conflicting record plans")
		}
		q = *old
	}
	q.record = p
	b.viewTerms.scopes = &q
	return nil
}
func (p *RecordSubscription) augment(a []acItem) []acItem {
	for i, m := range [...]*LiteralMask{p.rule.RejectMask, p.rule.RejectTerminals} {
		if m != nil {
			for _, t := range m.terms {
				a = scopeTerm(a, recordTerm+i, t.Text)
			}
		}
	}
	return a
}

type recordColumn struct {
	r                                     recordReducer
	bank                                  []byte
	checked, active, term, suffix, reject bool
	count                                 int
}

func (c *recordColumn) begin(p *RecordPlan, b byte) {
	c.checked = b == '{' || b == '['
	c.active = c.checked && c.r.begin(p, b)
	c.term, c.suffix, c.reject, c.count = false, false, false, 0
}
func (c *recordColumn) step(p *RecordSubscription, b byte, i int, m *scopeSymbols) {
	r := &c.r
	quoted := r.mode == recordQuoted
	if i >= p.plan.maxBytes || !r.step(p.plan, c.bank, b, i, 0, nil) {
		c.active = false
		return
	}
	c.active = r.mode != recordOff
	if !quoted {
		return
	}
	if b != '"' {
		c.suffix = false
		if m != nil {
			n := i + 1 - r.field.Start
			if w := int(m.width[recordTerm]); w != 0 && w <= n {
				c.term = true
			}
			// A terminal must leave a non-empty stem inside the value.
			if w := int(m.width[recordSuffix]); w != 0 && w < n && n >= 3 {
				c.suffix = true
			}
		}
		return
	}
	c.count++
	if c.term || c.suffix {
		for k, mask := range p.rule.TriggerMask {
			c.reject = c.reject || r.field.Mask[k]&mask != 0
		}
	}
	c.term, c.suffix = false, false
}

// Capture only reads committed values. Structural acceptance is reported
// independently of the span predicate so a second consumer can reuse it.
func (p *RecordSubscription) Capture(f RegionFacts, v ViewSpec) (RecordViewFacts, bool) {
	if p == nil || v.Kind != ViewRaw && v.Kind != ViewDecoded {
		return RecordViewFacts{}, false
	}
	x := f.scope(v)
	if x == nil || x.plan.record != p || x.width < 2 || x.record == nil {
		return RecordViewFacts{}, false
	}
	c := x.record
	if !c.checked {
		return RecordViewFacts{}, true
	}
	a := RecordViewFacts{Checked: true, HasRootScalar: c.r.rootScalar, SubspanCount: c.count, SuspiciousSpan: c.reject}
	if c.r.closed == x.width && x.width <= p.plan.maxBytes {
		a.AcceptedProfiles = c.r.live
		a.RootArray = c.r.stack[0].array
	}
	return a, true
}
