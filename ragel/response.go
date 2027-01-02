package ragel

import "errors"

// ResponseSpec declares a bounded observation of one text entity. Prefix
// words are anchored after HTTP whitespace. Line counts use physical LF,
// including an empty final line after a trailing LF. A line contributes to
// CommaLines only within CommaWindow and without a CommaExclude byte.
// Colons are counted independently on every line. A zero threshold
// disables its counter.
//
// Strings supplies the JSON string grammar. The key projection activates
// when the declared or prefix classes include KeysIf and exclude KeysUnless.
// A nil Strings disables it. KeyPrefix seeds the folded raw spelling hash.
type ResponseSpec struct {
	Prefixes    []Word
	SampleBytes int

	CommaWindow, MinCommas, MinColons int
	CommaExclude                      string

	Strings            *JSONStringPlan
	KeysIf, KeysUnless Class
	MaxKeyBytes        int
	KeyPrefix          string
}

// ResponsePlan is immutable and may be shared between independent bodies.
type ResponsePlan struct {
	prefix                         grammarLexicon
	width                          int
	sample, window, commas, colons int
	line                           [256]byte
	strings                        *JSONStringPlan
	keysIf, keysUnless             Class
	keyBytes                       int
	seed                           uint64
}

const (
	responseLF byte = 1 << iota
	responseComma
	responseColon
	responseExclude
)

// CompileResponsePlan validates the sampling budget, compiles anchored
// words and prepares byte tags shared by the raw program and line cursor.
func CompileResponsePlan(s ResponseSpec) (*ResponsePlan, error) {
	if s.SampleBytes < 1 || s.SampleBytes > 1<<31-1 || s.SampleBytes >= startUnset || s.CommaWindow < 0 ||
		s.MinCommas < 0 || (s.CommaWindow == 0) != (s.MinCommas == 0) || s.MinColons < 0 {
		return nil, errors.New("ragel: invalid response observation limits")
	}
	if s.KeysIf&s.KeysUnless != 0 || len(s.KeyPrefix) > 64 || s.MaxKeyBytes < 0 ||
		s.Strings != nil && (s.MaxKeyBytes == 0 || s.KeysIf == 0) ||
		s.Strings == nil && (s.MaxKeyBytes != 0 || s.KeysIf|s.KeysUnless != 0 || s.KeyPrefix != "") {
		return nil, errors.New("ragel: invalid response key declaration")
	}
	p := &ResponsePlan{sample: s.SampleBytes, window: s.CommaWindow, commas: s.MinCommas, colons: s.MinColons,
		strings: s.Strings, keysIf: s.KeysIf, keysUnless: s.KeysUnless, keyBytes: s.MaxKeyBytes, seed: jsonFNVOffset}
	p.line['\n'] = responseLF
	if p.commas != 0 {
		p.line[','] = responseComma
	}
	if p.colons != 0 {
		p.line[':'] = responseColon
	}
	for i := 0; i < len(s.CommaExclude); i++ {
		b := s.CommaExclude[i]
		if b == '\n' || p.commas == 0 {
			return nil, errors.New("ragel: invalid response line exclusion")
		}
		p.line[b] |= responseExclude
	}
	if err := p.prefix.compile(s.Prefixes); err != nil {
		return nil, err
	}
	for _, w := range s.Prefixes {
		if w.Match != WordPrefix {
			return nil, errors.New("ragel: expected an anchored response prefix")
		}
		p.width = max(p.width, len(w.Text))
	}
	for i := 0; i < len(s.KeyPrefix); i++ {
		p.seed = (p.seed ^ uint64(s.KeyPrefix[i])) * jsonFNVPrime
	}
	return p, nil
}

// ResponseKey identifies the original byte interval inside the quotes.
// Hash is FNV-1a over KeyPrefix followed by the lower-case raw spelling.
// JSON escapes remain spelled as on the wire. Repeated and empty names
// retain their own events. Invalid strings do not certify JSON validity.
type ResponseKey struct {
	JSONSpan
	Hash   uint64
	Status GrammarStatus
}

// ResponseFacts covers the sampled prefix [Start,End) in absolute source
// coordinates. TrimStart:TrimEnd excludes SP, HTAB, CR and LF. Classes
// reports prefix observations only, independent of declared media.
// Keys counts initialized entries in the caller's table. Overflow marks
// a truncated sample, an oversized name or a further candidate after
// the event budget. The status is lexical, not a document validation.
type ResponseFacts struct {
	Start, End, TrimStart, TrimEnd int
	Words                          uint64
	Classes                        Class
	Lines, CommaLines, ColonLines  int
	Keys                           int
	Status                         GrammarStatus
}

// ResponseReader owns a single forward cursor. It borrows the caller's
// bounded key table until the next Reset, never a source chunk. A zero
// length table disables string observations.
type ResponseReader struct {
	p              *ResponsePlan
	f              ResponseFacts
	keys           []ResponseKey
	prefix         wordState
	declared       Class
	commas, colons int
	excluded, done bool
	keyActive      bool
	key            responseKeyReader
}

func (r *ResponseReader) Reset(p *ResponsePlan, start int, declared Class, keys []ResponseKey) error {
	if p == nil || p.sample == 0 {
		return errGrammarLifecycle
	}
	if start < 0 || start > startUnset-p.sample {
		return errGrammarOffset
	}
	*r = ResponseReader{p: p, keys: keys, declared: declared,
		f: ResponseFacts{Start: start, End: start, TrimStart: start, TrimEnd: start}}
	r.keyActive = p.selectKeys(declared)
	return nil
}

func (r *ResponseReader) Status() GrammarStatus {
	st := r.f.Status
	if !r.done && r.p != nil {
		st |= Partial
		if r.key.pending() {
			st |= Pending | r.key.text.facts.Status
		}
	}
	return st
}

func (r *ResponseReader) Facts() ResponseFacts {
	f := r.f
	f.Status = r.Status()
	return f
}

func (r *ResponseReader) commitLine() {
	p, f := r.p, &r.f
	if f.Lines < p.window && !r.excluded && r.commas >= p.commas {
		f.CommaLines++
	}
	if p.colons != 0 && r.colons >= p.colons {
		f.ColonLines++
	}
	f.Lines++
	r.excluded, r.commas, r.colons = false, 0, 0
}

func (r *ResponseReader) push(c byte, keys []ResponseKey) {
	p, f := r.p, &r.f
	pos := f.End
	f.End++
	if tags := p.line[c]; tags != 0 {
		if tags&responseLF != 0 {
			r.commitLine()
		}
		if tags&responseExclude != 0 {
			r.excluded = true
		}
		if tags&responseComma != 0 && f.Lines < p.window && r.commas < p.commas {
			r.commas++
		}
		if tags&responseColon != 0 && r.colons < p.colons {
			r.colons++
		}
	}
	if !jsonSpace(c) {
		f.TrimEnd = f.End
	} else if pos == f.TrimStart {
		f.TrimStart, f.TrimEnd = f.End, f.End
		return
	}
	if i := pos - f.TrimStart; i < p.width {
		if hits := r.prefix.step(&p.prefix, c, i, false, f.Words); hits != 0 {
			f.Words |= hits
			f.Classes |= p.prefix.classify(hits)
			r.keyActive = p.selectKeys(r.declared | f.Classes)
			if !r.keyActive {
				r.key.quoted, r.key.waiting = false, false
			}
		}
	}
	if r.keyActive && len(keys) != 0 {
		r.observeKey(pos, c, keys)
	}
}

func (p *ResponsePlan) selectKeys(active Class) bool {
	return p.strings != nil && active&p.keysIf != 0 && active&p.keysUnless == 0
}

func (r *ResponseReader) finish() {
	if r.f.End > r.f.Start {
		r.commitLine()
	}
	if r.key.quoted {
		r.key.text.consume(nil, true)
		r.f.Status |= r.key.text.facts.Status | Partial
	}
	r.done = true
}

// Feed observes each byte of the selected prefix once. Excess bytes set
// Overflow without entering any machine. A key budget never stops line
// observations. Supply final=true once, including for an empty last chunk.
func (r *ResponseReader) Feed(b []byte, final bool) error {
	if r.p == nil || r.done {
		return errGrammarLifecycle
	}
	if remain := r.p.sample - (r.f.End - r.f.Start); len(b) > remain {
		r.f.Status |= Overflow
		b = b[:remain]
	}
	for _, c := range b {
		r.push(c, r.keys)
	}
	if final {
		r.finish()
	}
	return nil
}
