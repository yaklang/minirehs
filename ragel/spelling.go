package ragel

import "errors"

// SpellingFacts belongs to a complete, untranslated spelling. Hash is
// FNV-1a(prefix || bytes) for feature sketches only. Neither it nor a
// matching class is a proof of byte equality.
type SpellingFacts struct {
	Hash    uint64
	Classes Class
	Forms   uint64
	Present bool
}

// SpellingPlan compiles the bounded exact/prefix/suffix/contains and
// whole-field subscriptions used at a delimiter. Prefix seeds only the
// case-sensitive sketch. The declared text language sees no prefix.
type SpellingPlan struct {
	aux   *ASCIIClassifier
	seed  uint64
	words *[2]fieldPositions
	text  *TextPlan
}

// CompileSpelling permits an empty vocabulary. A nonempty one must fit
// two 64-bit position sets without word-boundary lookahead. Reject invalid
// declarations at compile time and never submit a finished field again.
func CompileSpelling(prefix string, text *TextPlan) (*SpellingPlan, error) {
	p := &SpellingPlan{seed: spellingSeed(prefix), text: text}
	if text != nil && text.lex.ids != 0 {
		p.words = text.fields
		if p.words == nil {
			p.words = buildFieldPositions(text.declarations)
		}
		if p.words == nil {
			return nil, errors.New("ragel: spelling vocabulary exceeds compact word budget")
		}
	}
	return p, nil
}
func spellingSeed(prefix string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(prefix); i++ {
		h = spellingNext(h, prefix[i])
	}
	return h
}
func spellingNext(h uint64, c byte) uint64 { return (h ^ uint64(c)) * 1099511628211 }

type spellingState struct {
	hash, x, y, xs, ys uint64
	form, auxiliary    uint16
	first              bool
}

func (p *SpellingPlan) start() spellingState {
	s := spellingState{hash: p.seed, first: true}
	if p.aux != nil {
		s.auxiliary = 1
	}
	if p.text != nil && p.text.forms != nil {
		s.form = 1
	}
	return s
}
func (s *spellingState) push(p *SpellingPlan, b byte) {
	s.hash = spellingNext(s.hash, b)
	if s.auxiliary != 0 {
		s.auxiliary = p.aux.next[s.auxiliary][b]
	}
	if s.form != 0 {
		s.form = p.text.forms.next[s.form][b]
	}
	if p.words != nil {
		a, d := &p.words[0], &p.words[1]
		x, y := a.advance(s.x, b), d.advance(s.y, b)
		if s.first {
			x |= a.anchored & a.accept[b]
			y |= d.anchored & d.accept[b]
			s.first = false
		}
		s.x, s.y = x, y
		s.xs |= x
		s.ys |= y
	}
}
func (s *spellingState) finish(p *SpellingPlan) SpellingFacts {
	v := SpellingFacts{Hash: s.hash, Present: true}
	if s.form != 0 {
		v.Forms = p.text.forms.output[s.form]
	}
	if s.auxiliary != 0 {
		v.Forms |= p.aux.output[s.auxiliary]
	}
	if p.words != nil {
		a, d := &p.words[0], &p.words[1]
		ids := a.wordBits(s.xs&^a.terminal|s.x) | d.wordBits(s.ys&^d.terminal|s.y)
		v.Classes = p.text.lex.classify(ids)
	}
	return v
}

// ReadString is the independent entry for a spelling with no enclosing
// stream. Attached plans publish the same facts at the component boundary.
func (p *SpellingPlan) ReadString(text string) SpellingFacts {
	s := p.start()
	for i := 0; i < len(text); i++ {
		s.push(p, text[i])
	}
	return s.finish(p)
}

// WithKeySpelling binds a raw spelling to each name, including bare and
// empty components. Translation and padding never change its boundaries.
func (p *FormPlan) WithKeySpelling(k *SpellingPlan) *FormPlan {
	n := *p
	n.spelling = k
	return &n
}

// WithNameSketch advances the sketch on the same edges as the name
// program. Only an assignment commits its name. Fragments have no name.
func (g *ListProgram) WithNameSketch(prefix string) *ListProgram {
	n := *g
	seed := spellingSeed(prefix)
	n.sketch = &seed
	return &n
}

// tokenSpelling is owned by the framing cursor and never points back
// into the caller's input or a shared scratch.
type tokenSpelling struct {
	column *TokenColumn
	plan   *SpellingPlan
	state  spellingState
	ready  bool
}

func (t *tokenSpelling) start(p *SpellingPlan) {
	t.plan, t.ready = p, false
	if p != nil {
		t.state = p.start()
	}
}

func (t *tokenSpelling) step(b byte) {
	t.state.push(t.plan, b)
	if c := t.column; c != nil {
		c.put(b)
	}
}

// WithAdditionalForms subscribes to an independent, bounded automaton
// on the same spelling. The two outputs are combined at the same end
// boundary. This keeps unrelated cyclic suffix languages out of the
// main terminal product. Dead states retire independently.
func (p *SpellingPlan) WithAdditionalForms(a *ASCIIClassifier) (*SpellingPlan, error) {
	if p == nil || p.aux != nil || a == nil || len(a.next) < 2 {
		return nil, errors.New("ragel: invalid spelling form subscription")
	}
	n := *p
	n.aux = a
	return &n, nil
}

// WithAdditionalNameForms applies the same contract to an existing
// list-name subscriber. Unassigned fragments have no name boundary.
func (g *ListProgram) WithAdditionalNameForms(a *ASCIIClassifier) (*ListProgram, error) {
	if g == nil || g.compact == nil || !g.compact.names || g.nameAux != nil || a == nil || len(a.next) < 2 {
		return nil, errors.New("ragel: invalid list name form subscription")
	}
	n := *g
	n.nameAux = a
	return &n, nil
}
