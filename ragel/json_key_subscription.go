package ragel

import "errors"

// ObserveKeyFacts reduces container keys on the raw and normalized
// tracks during the existing walk. Role bits refer to FieldRole values.
// A mask of zero is not an implicit request for every field.
func (b *Builder) ObserveKeyFacts(p *JSONKeyPlan, roles uint64) error {
	if p == nil || p.spec.MaxBytes == 0 || roles == 0 {
		return errors.New("ragel: invalid key projection")
	}
	c := new(scopeProgram)
	if b.viewTerms.scopes != nil {
		*c = *b.viewTerms.scopes
		if c.keys != nil && c.keys != p {
			return errors.New("ragel: conflicting key projections")
		}
	}
	c.keys = p
	c.keyRoles |= roles
	b.viewTerms.scopes = c
	return nil
}

// ReadKeys is a snapshot of committed state. There is no fallback
// through activeRaw or the standalone parser when a track is missing.
func (p *JSONKeyPlan) ReadKeys(f RegionFacts, track TrackKind, quoted bool) (JSONKeyFacts, bool) {
	var v ViewSpec
	switch track {
	case TrackRaw:
		v.Kind = ViewRaw
	case TrackDecoded:
		v.Kind = ViewDecoded
	default:
		return JSONKeyFacts{}, false
	}
	x := f.scope(v)
	if p == nil || x == nil || x.plan.keys != p || x.keys == nil || !x.keys.enabled {
		return JSONKeyFacts{}, false
	}
	if quoted != x.keys.reader.layout && x.keys.chosen {
		return x.keys.other, true
	}
	return x.keys.result, true
}

// The two layouts share all states until the first quote or backslash.
// At that byte exactly one rejects. Retain its facts, change the layout
// of the surviving reader in place, and never copy a live key table.
type keyProjection struct {
	reader                         JSONKeyReader
	result, other                  JSONKeyFacts
	enabled, chosen, started, done bool
}

func (k *keyProjection) reset(enabled bool) {
	if k.reader.plan != nil {
		k.reader.Finish()
	}
	k.enabled, k.chosen, k.started, k.done = enabled, false, false, !enabled
}
func (k *keyProjection) accept(p *JSONKeyPlan, b byte, i int) {
	if !k.started {
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			return
		}
		if i >= p.spec.MaxBytes || b != '{' && b != '[' {
			k.done = true
			return
		}
		k.reader = p.Begin(false)
		k.reader.bytes = i
		k.started = true
	}
	r := &k.reader
	if !k.chosen && (b == '"' || b == '\\') {
		k.chosen = true
		k.other = r.facts
		k.other.Status |= Invalid
		r.layout = b == '\\'
	}
	r.push(b)
	k.done = r.done()
}
func (k *keyProjection) finish(p *JSONKeyPlan, n int) {
	if k.started {
		k.result = k.reader.Finish()
	}
	if !k.enabled {
		return
	}
	switch {
	case n > p.spec.MaxBytes:
		k.result = JSONKeyFacts{Status: Overflow}
		k.chosen = false
	case n < 2 || !k.started:
		k.result = JSONKeyFacts{Status: Invalid}
		k.chosen = false
	}
}
