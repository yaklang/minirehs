package ragel

import (
	"errors"
	"sync"
)

// JSONKeySpec is an optional projection over the original string spelling
// in a JSON-like container. Classes are anchored, case handling belongs
// to the declared expressions. It never decides if a document is safe or
// well formed. Use JSONContainerPlan for syntax and recovery.
type JSONKeySpec struct {
	Strings                                  *ASCIIClassifier
	Initial                                  [256]uint64
	Depth, MaxKeys, MaxPunctuation, MaxBytes int
}

type JSONKeyPlan struct{ spec JSONKeySpec }

func CompileJSONKeys(spec JSONKeySpec) (*JSONKeyPlan, error) {
	if spec.Depth < 1 || spec.Depth > 16 || spec.MaxKeys < 1 || spec.MaxKeys > 1536 ||
		spec.MaxPunctuation < 1 || spec.MaxPunctuation >= 1<<20 || spec.MaxBytes < 2 ||
		spec.Strings != nil && len(spec.Strings.next) < 2 {
		return nil, errors.New("ragel: invalid JSON key projection")
	}
	return &JSONKeyPlan{spec: spec}, nil
}

// JSONKeyFacts describes a bounded structural projection. Repeated is a
// per-object collision hint, never proof of key equality. A nonzero Status
// or Repeated requires the full consumer if exact structure is needed.
type JSONKeyFacts struct {
	Strings, Keys, Initial uint64
	Depth                  uint8
	Status                 GrammarStatus
	Repeated               bool
}

// JSONKeyReader is confined to one field. Feed can end at any physical
// byte, including the backslash of a quoted outer layout. Finish returns
// any borrowed table. Readers must not be copied while active.
type JSONKeyReader struct {
	plan                             *JSONKeyPlan
	facts                            JSONKeyFacts
	small                            [64]uint64
	large                            *[2048]uint64
	scopes                           [16]uint32
	hash                             uint64
	serial                           uint32
	bytes, punctuation, count, depth int
	class                            uint16
	first, last                      byte
	layout, key, quote, slash, empty bool
}

var jsonScopeTables = sync.Pool{New: func() any { return new([2048]uint64) }}

func (p *JSONKeyPlan) Begin(quotedLayout bool) JSONKeyReader {
	return JSONKeyReader{plan: p, layout: quotedLayout}
}

func (r *JSONKeyReader) Status() GrammarStatus {
	if r.facts.Status != 0 || r.plan == nil {
		return r.facts.Status
	}
	if r.slash || r.quote {
		return Pending | Partial
	}
	return Partial
}

func (r *JSONKeyReader) Feed(data []byte) {
	for _, c := range data {
		if r.done() {
			return
		}
		r.push(c)
	}
}

func (r *JSONKeyReader) done() bool {
	return r.plan == nil || r.facts.Status != 0 || r.facts.Repeated
}

func (r *JSONKeyReader) Finish() JSONKeyFacts {
	if r.plan != nil {
		if !r.done() && (r.depth != 0 || r.quote || r.slash ||
			!(r.first == '{' && r.last == '}' || r.first == '[' && r.last == ']')) {
			r.facts.Status |= Invalid
		}
		r.plan = nil
		if r.large != nil {
			jsonScopeTables.Put(r.large)
			r.large = nil
		}
	}
	return r.facts
}

// Project is the standalone form for a field without lexical activation.
func (p *JSONKeyPlan) Project(view []byte, quotedLayout bool) JSONKeyFacts {
	if p == nil || len(view) < 2 {
		return JSONKeyFacts{Status: Invalid}
	}
	if len(view) > p.spec.MaxBytes {
		return JSONKeyFacts{Status: Overflow}
	}
	r := p.Begin(quotedLayout)
	r.Feed(view)
	return r.Finish()
}

func (r *JSONKeyReader) push(c byte) {
	if r.done() {
		return
	}
	r.bytes++
	if r.bytes > r.plan.spec.MaxBytes {
		r.facts.Status |= Overflow
		return
	}
	if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
		if r.first == 0 {
			if c != '{' && c != '[' {
				r.facts.Status |= Invalid
				return
			}
			r.first = c
		}
		r.last = c
	}
	if r.slash {
		r.slash = false
		if r.layout && c == '"' {
			r.toggle()
			return
		}
		if !r.quote {
			if c != 'n' && c != 'r' && c != 't' {
				r.facts.Status |= Invalid
			}
			return
		}
		// Escaped key spellings need the consumer with a full decoder.
		r.class = 0
		if r.key {
			r.facts.Status |= Invalid
			return
		}
		switch c {
		case '/', 'n', 'r', 't', '\\':
			return
		case '"', 'b', 'f':
			if !r.layout {
				return
			}
		}
		r.facts.Status |= Invalid
		return
	}
	if c == '\\' && (r.quote || r.layout) {
		r.slash = true
		return
	}
	if c == '"' {
		if r.layout {
			r.facts.Status |= Invalid
			return
		}
		r.toggle()
		return
	}
	if r.quote {
		if r.class != 0 {
			r.class = r.plan.spec.Strings.next[r.class][c]
		}
		if r.key {
			if c >= 128 {
				r.facts.Status |= Invalid
				return
			}
			if r.empty {
				r.empty = false
				r.facts.Initial |= r.plan.spec.Initial[c]
			}
			r.hash = (r.hash ^ uint64(c)) * jsonFNVPrime
		}
		return
	}
	switch c {
	case ' ', '\t', '\n', '\r':
		return
	case '{', '[':
		if r.depth == r.plan.spec.Depth {
			r.facts.Status |= Overflow
			return
		}
		r.key = c == '{'
		scope := uint32(0)
		if r.key {
			r.serial++
			scope = r.serial
		}
		r.scopes[r.depth] = scope
		r.depth++
		r.facts.Depth = max(r.facts.Depth, uint8(r.depth))
	case '}', ']':
		if r.depth == 0 {
			r.facts.Status |= Invalid
			return
		}
		r.depth--
		r.key = false
		return
	case ',':
		if r.depth > 0 && r.scopes[r.depth-1] != 0 {
			r.key = true
		}
	case ':':
		r.key = false
		return
	default:
		if !r.key {
			switch c {
			case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '-', '+', '.', 'e', 'E', 't', 'r', 'u', 'f', 'a', 'l', 's', 'n':
				return
			}
		}
		r.facts.Status |= Invalid
		return
	}
	r.punctuation++
	if r.punctuation > r.plan.spec.MaxPunctuation {
		r.facts.Status |= Overflow
	}
}

func (r *JSONKeyReader) toggle() {
	r.quote = !r.quote
	if r.quote {
		r.empty = true
		r.hash = lexemeOffset64
		if r.plan.spec.Strings != nil {
			r.class = 1
		}
		return
	}
	var matched uint64
	if r.class != 0 {
		matched = r.plan.spec.Strings.output[r.class]
		r.facts.Strings |= matched
	}
	if !r.key || r.depth == 0 || r.scopes[r.depth-1] == 0 {
		return
	}
	r.facts.Keys |= matched
	r.key = false
	if r.count == r.plan.spec.MaxKeys {
		r.facts.Status |= Overflow
		return
	}
	tag := uint64(r.scopes[r.depth-1])<<44 | r.hash&((1<<44)-1)
	if !r.insert(tag) {
		r.facts.Repeated = true
		return
	}
	r.count++
}

func (r *JSONKeyReader) insert(tag uint64) bool {
	if r.large == nil {
		for i := 0; i < r.count; i++ {
			if r.small[i] == tag {
				return false
			}
		}
		if r.count < len(r.small) {
			r.small[r.count] = tag
			return true
		}
		r.large = jsonScopeTables.Get().(*[2048]uint64)
		clear(r.large[:])
		for _, v := range r.small {
			r.insertLarge(v)
		}
	}
	return r.insertLarge(tag)
}

func (r *JSONKeyReader) insertLarge(tag uint64) bool {
	const mask = 2047
	slot := (tag ^ (tag >> 33)) & mask
	for {
		x := r.large[slot]
		if x == 0 {
			r.large[slot] = tag
			return true
		}
		if x == tag {
			return false
		}
		slot = (slot + 1) & mask
	}
}

// A request and its result are tied to exactly one lexical view. The
// reader and its potentially larger table never live on the projection.
type fieldJSONKeys struct {
	plan          *JSONKeyPlan
	facts         JSONKeyFacts
	layout, ready bool
}

// RequestJSONKeys binds an optional consumer to the next activation.
// Leading bytes outside the container alphabet can reject immediately.
func (f *LexemeField) RequestJSONKeys(plan *JSONKeyPlan, layout bool) {
	if !f.live() || plan == nil || f.next != f.base {
		return
	}
	f.keys = fieldJSONKeys{plan: plan, layout: layout}
	if len(f.src) < 2 || len(f.src) > plan.spec.MaxBytes {
		f.keys.facts = plan.Project(f.src, layout)
		f.keys.ready = true
		return
	}
	switch f.src[0] {
	case ' ', '\t', '\n', '\r', '[', '{':
	default:
		f.keys.facts.Status = Invalid
		f.keys.ready = true
	}
}

// JSONKeys returns the already committed facts only for the exact plan,
// view, dialect and field epoch, including a conclusive projection failure.
func (f *LexemeField) JSONKeys(plan *JSONKeyPlan, view []byte, layout bool) (JSONKeyFacts, bool) {
	if !f.live() || !f.keys.ready || plan != f.keys.plan || layout != f.keys.layout ||
		len(view) == 0 || len(view) != len(f.src) || &view[0] != &f.src[0] {
		return JSONKeyFacts{}, false
	}
	return f.keys.facts, true
}

// OutputJSONKeys returns committed JSON key facts from f when aligned with o's
// active view, otherwise projects directly on o without exposing bytes.
func (f *LexemeField) OutputJSONKeys(plan *JSONKeyPlan, o RegionOutput, useNormalized, layout bool) (JSONKeyFacts, bool) {
	if plan == nil {
		return JSONKeyFacts{}, false
	}
	view := o.activeRaw()
	if useNormalized {
		view = o.activeNorm()
	}
	if view == nil {
		return JSONKeyFacts{}, false
	}
	if f != nil {
		if facts, ok := f.JSONKeys(plan, view, layout); ok {
			return facts, true
		}
	}
	return plan.Project(view, layout), true
}

// EvalOn projects JSON key facts from an active RegionOutput without exposing bytes (cold <1% gated evaluator).
func (p *JSONKeyPlan) EvalOn(o RegionOutput, useNormalized, layout bool) (JSONKeyFacts, bool) {
	return (*LexemeField)(nil).OutputJSONKeys(p, o, useNormalized, layout)
}

func (f *LexemeField) activateKeys(p *ActivationPlan, decoder *SymbolPlan, hits *[]ActivationHit) (uint32, bool) {
	reader := f.keys.plan.Begin(f.keys.layout)
	mask, ok := f.activate(p, decoder, hits, &reader)
	f.keys.facts = reader.Finish()
	f.keys.ready = ok
	return mask, ok
}
