package ragel

import "errors"

// PropertyTokenMode is selected at compilation, once per property ID.
// A row handed off to a list parser cannot also own a token column.
type PropertyTokenMode uint8

const (
	OmitToken PropertyTokenMode = iota
	WholeToken
	SuffixToken
)

// PropertyTokenSpec describes an optional token projection on the
// non-padding part of a value. SuffixToken removes the first matched
// folded prefix and immediately following padding. The already committed
// property always describes the entire value.
type PropertyTokenSpec struct {
	Column         *TokenColumnPlan
	Select         func(PropertyIdentity) PropertyTokenMode
	FoldedPrefixes []string
	MaxPending     int
}
type PropertyTokenPlan struct {
	program  *PropertyProgram
	plan     *TokenColumnPlan
	modes    []PropertyTokenMode
	prefixes *ExactWords
	limit    int
}

func (p *PropertyProgram) CompileTokens(spec PropertyTokenSpec) (*PropertyTokenPlan, error) {
	if p == nil || p.plan == nil || spec.Column == nil || spec.Column.grammar == nil || spec.Select == nil || spec.MaxPending < 0 {
		return nil, errGrammarLifecycle
	}
	v := &PropertyTokenPlan{program: p, plan: spec.Column, modes: make([]PropertyTokenMode, len(p.actions)), limit: spec.MaxPending}
	if v.limit == 0 {
		v.limit = 65536
	}
	var strip bool
	for i, d := range p.plan.fields {
		mode := spec.Select(d.PropertyIdentity)
		if mode > SuffixToken || mode != OmitToken && p.actions[i].List {
			return nil, errors.New("ragel: invalid property token owner")
		}
		v.modes[i] = mode
		strip = strip || mode == SuffixToken
	}
	if strip {
		if len(spec.FoldedPrefixes) == 0 {
			return nil, errors.New("ragel: missing property prefix language")
		}
		words := make([]string, len(spec.FoldedPrefixes))
		for i, s := range spec.FoldedPrefixes {
			if len(s) == 0 || len(s) > 64 {
				return nil, errors.New("ragel: unsupported property prefix")
			}
			b := []byte(s)
			for j, x := range b {
				b[j] = asciiLowerLUT[x]
			}
			words[i] = string(b)
		}
		keys, err := CompileExactWords(words)
		if err != nil {
			return nil, err
		}
		v.prefixes = keys
	}
	return v, nil
}

// PropertyTokens owns at most one pending action column and a bounded
// suffix of undecided padding. It never retains a property line.
type PropertyTokens struct {
	TokenColumn
	program              *PropertyTokenPlan
	mode                 PropertyTokenMode
	node                 uint16
	pending              []byte
	active, excess, lost bool
	start, end           int
}

func (c *PropertyColumns) SubscribeTokens(plan *PropertyTokenPlan, t *PropertyTokens, fold ActionFold) error {
	if c == nil || t == nil || plan == nil || c.plan == nil || plan.program == nil || plan.program != c.plan.owner || c.tokens != nil || c.action != nil || c.ready {
		return errGrammarLifecycle
	}
	t.program = plan
	t.reset(plan.plan, fold)
	t.clearMember()
	c.tokens = t
	return nil
}

func (t *PropertyTokens) clearMember() {
	t.mode, t.active, t.excess, t.lost, t.node = OmitToken, false, false, false, 0
	t.pending = t.pending[:0]
	t.ready = false
}
func (t *PropertyTokens) startMember(id uint16) {
	t.mode = t.program.modes[id]
	if t.mode == SuffixToken {
		t.node = 1
	}
}

func (t *PropertyTokens) advance(b byte, trim bool, at int) {
	if trim {
		if !t.active {
			return
		}
		if len(t.pending) >= t.program.limit {
			t.excess = true
			return
		}
		t.pending = append(t.pending, b)
		return
	}
	if t.excess {
		t.lost = true
		return
	}
	for i, x := range t.pending {
		t.symbol(x, true, at-len(t.pending)+i)
	}
	t.pending = t.pending[:0]
	t.symbol(b, false, at)
}
func (t *PropertyTokens) symbol(b byte, trim bool, at int) {
	if !t.active {
		if trim {
			return
		}
		t.start, t.active = at, true
		t.begin(at, 0, t.node != 0)
	}
	if t.node != 0 {
		p := t.program.prefixes
		t.node = p.next[int(t.node)*p.width+int(p.class[asciiLowerLUT[b]])]
		if p.out[t.node] != 0 {
			// A bounded candidate still in preview is discarded, never
			// committed as a second source.
			t.active, t.node, t.n = false, 0, 0
			return
		}
		if t.node == 0 {
			t.activate()
		}
	}
	t.put(b)
}
func (t *PropertyTokens) finishMember(end int) {
	t.end = end
	if !t.active {
		t.start = end
		t.begin(end, 0, false)
	}
	t.close(!t.lost)
}

// Selected reports the physical half-open span and whether this record
// owns the subscription. An exhausted subscription is still selected.
// Its missing Output must not be retried on the original bytes.
func (t *PropertyTokens) Selected() (start, end int, status GrammarStatus, selected bool) {
	if t == nil || t.mode == OmitToken {
		return 0, 0, 0, false
	}
	if t.lost {
		return t.start, t.end, Overflow, true
	}
	if !t.ready {
		return 0, 0, Pending, true
	}
	return t.start, t.end, 0, true
}
