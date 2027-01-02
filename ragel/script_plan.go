package ragel

import "errors"

// ScriptToken describes a compact expression token in one spelling.
// Start and End use byte offsets. Punctuation uses its own byte as Kind.
// Delimiters carry the index of their mate in the same token slice.
type ScriptToken struct {
	Start, End uint16
	Kind, Mate byte
}

const (
	ScriptIdentifierToken byte = iota + 1
	ScriptNumberToken
	ScriptQuotedToken
	ScriptAppendToken
	ScriptArrowToken
	ScriptComparisonToken
)

// ScriptSpec selects a local JavaScript token projection. It does not
// evaluate code or infer the context in which the expression executes.
// Surface classifies punctuation outside comments and quotes (including
// the opening quote). Words classifies complete ASCII identifiers in the
// raw spelling, including opaque spans. A raw hit never creates a token.
type ScriptSpec struct {
	Words     *ASCIIClassifier
	Surface   [256]Class
	Depth     int
	Component bool // allow a slash in a closing or self-closing tag
}

// The raw name observer and the token grammar agree on these runs.
// A digit continues a name but does not start one.
var scriptRuns = func() (runs [256]byte) {
	for i := range runs {
		c := byte(i)
		switch {
		case (c|32)-'a' < 26 || c == '_' || c == '$':
			runs[i] = scriptIdentRun
		case c-'0' < 10:
			runs[i] = scriptDigits
		}
	}
	return
}()

type ScriptPlan struct {
	first     [256]uint16
	words     *ASCIIClassifier
	surface   [256]Class
	depth     int
	component bool
}

func CompileScriptPlan(s ScriptSpec) (*ScriptPlan, error) {
	if s.Depth < 1 || s.Depth > 32 || s.Words != nil && len(s.Words.next) < 2 {
		return nil, errors.New("ragel: invalid script plan")
	}
	p := &ScriptPlan{words: s.Words, surface: s.Surface, depth: s.Depth, component: s.Component}
	if p.words != nil {
		for c, run := range scriptRuns {
			if run == scriptIdentRun {
				state := p.words.next[1][c]
				if state == 0 {
					state = deadScriptName
				}
				p.first[c] = state
			}
		}
	}
	return p, nil
}

// ScriptFacts separates unsupported lexical input from unmatched
// delimiters or a full output buffer. A complete token projection
// requires Status == 0. Partial input never implies a closed group.
type ScriptFacts struct {
	Status                     GrammarStatus
	Count                      int
	Surface                    Class
	Words                      uint64
	Call, Assignment           bool
	BrokenLiteral, Unsupported bool
}

type ScriptReader struct {
	// StopUnsupported ends this local role on a byte outside the grammar.
	// Clear it when a separate raw-word observer still needs the suffix.
	StopUnsupported            bool
	plan                       *ScriptPlan
	out                        []ScriptToken
	facts                      ScriptFacts
	group                      [32]byte
	depth, at, start           int
	word                       uint16
	state, lead, prev          byte
	escaped, star, tag, closed bool
}

const (
	scriptPlain byte = iota
	scriptIdentRun
	scriptDigits
	scriptQuoteRun
	scriptSlash
	scriptLine
	scriptBlock
	scriptOperator
	scriptComparePair
)

// Start borrows at most 256 token slots for one field. No input slice is
// retained. A field larger than 65535 bytes cannot use this projection.
func (p *ScriptPlan) Start(out []ScriptToken) ScriptReader {
	return ScriptReader{plan: p, out: out[:min(256, len(out))]}
}

// Consumed reports the committed input cursor, including any byte that
// terminated this local grammar. The enclosing field owns the suffix.
func (r *ScriptReader) Consumed() int { return r.at }

const deadScriptName = ^uint16(0)

func (r *ScriptReader) endWord() {
	if r.word != 0 && r.word != deadScriptName {
		r.facts.Words |= r.plan.words.output[r.word]
	}
	r.word = 0
}

func (r *ScriptReader) emit(kind byte, end int) {
	f := &r.facts
	if f.Status != 0 {
		return
	}
	n := f.Count
	if n >= len(r.out) {
		f.Status |= Overflow
		return
	}
	var mate byte
	switch kind {
	case '(', '[', '{':
		if r.depth >= r.plan.depth {
			f.Status |= Overflow
			return
		}
		r.group[r.depth] = byte(n)
		r.depth++
		f.Call = f.Call || kind == '('
	case ')', ']', '}':
		if r.depth == 0 {
			f.Status |= Invalid
			return
		}
		r.depth--
		mate = r.group[r.depth]
		start := r.out[mate].Kind
		if !(kind == ')' && start == '(' || kind == ']' && start == '[' || kind == '}' && start == '{') {
			f.Status |= Invalid
			return
		}
		r.out[mate].Mate = byte(n)
	case '=', ScriptAppendToken:
		f.Assignment = true
	}
	r.out[n] = ScriptToken{Start: uint16(r.start), End: uint16(end), Kind: kind, Mate: mate}
	f.Count = n + 1
}

func (r *ScriptReader) unsupported() {
	r.facts.Unsupported = true
	r.facts.Status |= Invalid
}

func (r *ScriptReader) broken() {
	r.facts.BrokenLiteral = true
	r.facts.Status |= Invalid
}

// step sees a pending identifier or number only at its boundary.
func (r *ScriptReader) step(c, run byte) {
	i := r.at
	switch r.state {
	case scriptIdentRun:
		r.emit(ScriptIdentifierToken, i)
	case scriptDigits:
		r.emit(ScriptNumberToken, i)
	case scriptQuoteRun:
		if r.escaped {
			r.escaped = false
		} else if c == '\\' {
			r.escaped = true
		} else if c == r.lead {
			r.emit(ScriptQuotedToken, i+1)
			r.state = scriptPlain
		} else if c == '\n' || c == '\r' {
			if r.lead != 0x60 {
				r.broken()
			}
		}
		return
	case scriptSlash:
		switch c {
		case '/':
			r.state = scriptLine
			return
		case '*':
			r.state = scriptBlock
			r.star = false
			return
		}
		if r.plan.component && (r.tag || c == '>') {
			r.facts.Surface |= r.plan.surface['/']
			r.emit('/', i)
		} else {
			r.unsupported()
		}
	case scriptLine:
		if c == '\n' {
			r.state = scriptPlain
		}
		return
	case scriptBlock:
		if r.star && c == '/' {
			r.state = scriptPlain
		}
		r.star = c == '*'
		return
	case scriptOperator:
		if c == '=' || c == '>' && r.lead == '=' {
			r.facts.Surface |= r.plan.surface[c]
			if c == '=' && r.lead != '+' {
				r.state = scriptComparePair
				return
			}
			if c == '=' {
				r.emit(ScriptAppendToken, i+1)
			} else {
				r.emit(ScriptArrowToken, i+1)
			}
			r.state = scriptPlain
			return
		}
		r.emit(r.lead, i)
	case scriptComparePair:
		if c == '=' {
			r.emit(ScriptComparisonToken, i+1)
			r.state = scriptPlain
			return
		}
		r.emit(ScriptComparisonToken, i)
	}
	r.state = scriptPlain
	r.start = i
	switch {
	case c == ' ' || c-'\t' <= 4:
	case run != 0:
		r.state = run
	case c == '/':
		r.state = scriptSlash
		r.tag = r.prev == '<'
	case c < 33 || c > 126 || c == '\\':
		r.unsupported()
	default:
		r.facts.Surface |= r.plan.surface[c]
		switch c {
		case '\'', '"', 0x60:
			r.state = scriptQuoteRun
			r.lead = c
		case '+', '!', '=':
			r.state = scriptOperator
			r.lead = c
		default:
			r.emit(c, i+1)
		}
	}
}

// Feed continues at the first byte of this chunk, without replay. The
// spelling and surface collectors may continue after token overflow.
// A broken quote/comment cannot establish later structural evidence.
func (r *ScriptReader) Feed(chunk []byte, final bool) ScriptFacts {
	if r == nil || r.plan == nil || r.closed {
		return ScriptFacts{Status: Invalid}
	}
	for _, c := range chunk {
		if r.at == 65535 {
			r.facts.Status |= Overflow
			break
		}
		if r.facts.BrokenLiteral || r.StopUnsupported && r.facts.Unsupported {
			break
		}
		run := scriptRuns[c]
		if run != 0 {
			// Raw names also occur inside quotes and comments. Once the
			// DFA rejects a prefix, wait for the next physical boundary.
			if r.word == 0 {
				r.word = r.plan.first[c]
			} else if r.word != deadScriptName {
				r.word = r.plan.words.next[r.word][c]
				if r.word == 0 {
					r.word = deadScriptName
				}
			}
			if r.state == scriptIdentRun || r.state == scriptDigits && run == scriptDigits {
				r.prev = c
				r.at++
				continue
			}
		} else if r.word != 0 {
			r.endWord()
		}
		r.step(c, run)
		r.prev = c
		r.at++
	}
	if !final {
		f := r.facts
		f.Status |= Partial
		if r.state != scriptPlain || r.depth != 0 {
			f.Status |= Pending
		}
		return f
	}
	r.closed = true
	r.endWord()
	switch r.state {
	case scriptIdentRun:
		r.emit(ScriptIdentifierToken, r.at)
	case scriptDigits:
		r.emit(ScriptNumberToken, r.at)
	case scriptOperator:
		r.emit(r.lead, r.at)
	case scriptComparePair:
		r.emit(ScriptComparisonToken, r.at)
	case scriptSlash:
		if r.plan.component && r.tag {
			r.facts.Surface |= r.plan.surface['/']
			r.emit('/', r.at)
		} else {
			r.unsupported()
		}
	case scriptBlock, scriptQuoteRun:
		r.broken()
	}
	if r.depth != 0 && r.facts.Status == 0 {
		r.facts.Status |= Invalid
	}
	return r.facts
}
