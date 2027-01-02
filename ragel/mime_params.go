package ragel

import "errors"

// MIMEKey binds an ASCII parameter name to a role. Names fold ASCII,
// values never do. Unique flags repeat occurrences without hiding them.
// CommaList recovers the first unquoted value in a joined field.
// ValueName selects an optional NamePlan over the original value bytes.
type MIMEKey struct {
	Name      string
	Role      Role
	Class     Class
	ValueName *NamePlan
	// ValueSpelling consumes the same value interval as Name. When set,
	// FoldedPrefix optionally subscribes to a second, lower-case sketch.
	ValueSpelling     *SpellingPlan
	FoldedPrefix      string
	Unique, CommaList bool
}

type MIMESpec struct {
	Syntax QualifiedSyntax
	// Optional exact ASCII-insensitive spellings of the trimmed essence.
	Essences                    []string
	Keys                        []MIMEKey
	ValueTags                   [256]uint16
	MaxParams                   int
	SingleQuotes, DoubledQuotes bool
}

type MIMEPlan struct {
	syntax          qualifiedTable
	keys, essences  *FieldKeyPlan
	entries         []MIMEKey
	seeds           []uint64
	tags            [256]uint16
	maxParams       int
	single, doubled bool
}

// CompileMIMEPlan snapshots up to 64 names. The default event budget
// is 128 assignments per field, including unknown names.
func CompileMIMEPlan(s MIMESpec) (*MIMEPlan, error) {
	if len(s.Keys) > 64 || s.MaxParams < 0 {
		return nil, errors.New("ragel: invalid MIME parameter budget")
	}
	if s.MaxParams == 0 {
		s.MaxParams = 128
	}
	var table qualifiedTable
	if err := table.compile(s.Syntax); err != nil {
		return nil, err
	}
	names := make([]string, len(s.Keys))
	for i, k := range s.Keys {
		for j := 0; j < len(k.Name); j++ {
			if !table.name[k.Name[j]] {
				return nil, errors.New("ragel: invalid MIME parameter name")
			}
		}
		names[i] = k.Name
	}
	keys, err := CompileFieldKeyPlan(s.Syntax.Assign, names)
	if err != nil {
		return nil, err
	}
	p := &MIMEPlan{syntax: table, keys: keys, entries: make([]MIMEKey, len(s.Keys)+1), tags: s.ValueTags, maxParams: s.MaxParams, single: s.SingleQuotes, doubled: s.DoubledQuotes}
	if len(s.Essences) > 0 {
		p.essences, err = CompileFieldKeyPlan(s.Syntax.Separator, s.Essences)
		if err != nil {
			return nil, err
		}
	}
	copy(p.entries[1:], s.Keys)
	for i := range p.entries {
		entry := &p.entries[i]
		if entry.FoldedPrefix == "" {
			continue
		}
		if entry.ValueSpelling == nil {
			return nil, errors.New("ragel: folded sketch requires spelling")
		}
		if p.seeds == nil {
			p.seeds = make([]uint64, len(p.entries))
		}
		p.seeds[i] = spellingSeed(entry.FoldedPrefix)
	}
	return p, nil
}

// MIMEParameter preserves the full spelling [Start,End), excluding
// surrounding semicolons. Name and Value are trimmed absolute half-open
// intervals. Quotes are excluded, quoted-pairs are NOT unescaped.
// Terminated distinguishes a real semicolon from field EOF.
// ID is one-based in the declaration, zero for an unregistered spelling.
type MIMEParameter struct {
	Start, End, NameStart, NameEnd, Equal, ValueStart, ValueEnd int
	ID                                                          uint16
	Role                                                        Role
	Class                                                       Class
	Quote                                                       byte
	Escaped, Duplicate, Terminated                              bool
	ValueTags                                                   uint16
	Name                                                        NameFacts
	Spelling                                                    SpellingFacts
	FoldedHash                                                  uint64
	Status                                                      GrammarStatus
}

// MIMEFacts describes the trimmed prefix preceding the first semicolon.
// EssenceID is its one-based spelling ID, or zero when there is no match.
// Assignments includes dropped events. Status is local to this field.
type MIMEFacts struct {
	Start, End, EssenceStart, EssenceEnd int
	EssenceID                            uint16
	Assignments                          int
	Status                               GrammarStatus
}

type mimeState uint8

const (
	mimeEssence mimeState = iota
	mimeKey
	mimeBeforeValue
	mimeBare
	mimeQuoted
	mimeEscape
	mimeAfterQuote
	mimeDouble
	mimeSkip
)

// MIMEReader consumes a single header value. It retains only a bounded
// key, match states and offsets. Reset at every field boundary.
type MIMEReader struct {
	plan                            *MIMEPlan
	facts                           MIMEFacts
	param                           MIMEParameter
	spelling                        mimeSpelling
	key                             [32]byte
	seen                            uint64
	nameState, starts               uint64
	name                            NameFacts
	tags                            uint16
	trim                            int
	trimTags                        uint16
	trimName                        NameFacts
	state                           mimeState
	doubleCut, maybeStart, maybeEnd int
	doubleText, commaSeen           bool
	prevQuote, done                 bool
}

func (r *MIMEReader) Reset(p *MIMEPlan, start int) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	*r = MIMEReader{plan: p, facts: MIMEFacts{Start: start, End: start, EssenceStart: start, EssenceEnd: start}}
	return nil
}

func (r *MIMEReader) Status() GrammarStatus {
	s := r.facts.Status
	if r.plan != nil && !r.done {
		s |= Partial | r.param.Status
		if r.state != mimeEssence && (r.state != mimeKey || r.param.Start != r.facts.End) {
			s |= Pending
		}
	}
	return s
}

func (r *MIMEReader) Done() bool { return r.done }

func (r *MIMEReader) Facts() MIMEFacts {
	f := r.facts
	f.Status = r.Status()
	return f
}

// Next emits at most one assignment. Re-submit any suffix with the same
// final flag. A final empty input commits an unfinished value and makes
// its invalid/partial state visible. Missing assignments do not emit a
// parameter. Empty assigned values have a real, zero-width interval.
func (r *MIMEReader) Next(src []byte, final bool, out *MIMEParameter) (used int, ok bool, err error) {
	if r.plan == nil || out == nil || r.done {
		return 0, false, errGrammarLifecycle
	}
	if len(src) > int(^uint(0)>>1)-r.facts.End {
		return 0, false, errGrammarOffset
	}
	for _, c := range src {
		used++
		if r.step(c, out) {
			if final && used == len(src) {
				r.done = true
			}
			return used, true, nil
		}
	}
	if final {
		ok = r.finish(out)
	}
	return used, ok, nil
}

func (r *MIMEReader) begin(pos int) {
	r.param = MIMEParameter{Start: pos, NameStart: pos, NameEnd: pos, Equal: -1}
	r.state = mimeKey
	r.prevQuote, r.doubleText, r.commaSeen = false, false, false
	r.doubleCut = 0
}

func (r *MIMEReader) assign(pos int) {
	e := &r.param
	e.Equal = pos
	if n := e.NameEnd - e.NameStart; n > 0 && n < len(r.key) {
		r.key[n] = r.plan.syntax.Assign
		e.ID, _ = r.plan.keys.Prefix(r.key[:n+1])
	}
	k := &r.plan.entries[e.ID]
	e.Role, e.Class = k.Role, k.Class
	if e.ID != 0 {
		bit := uint64(1) << (e.ID - 1)
		e.Duplicate = r.seen&bit != 0
		if e.Duplicate && k.Unique {
			e.Status |= Invalid | Recovered
		}
		r.seen |= bit
	}
	r.tags = 0
	if p := k.ValueSpelling; p != nil {
		r.spelling.reset(p, r.plan, e.ID)
	}
	if p := k.ValueName; p != nil {
		r.nameState, r.starts, r.name = 0, p.starts|p.anchored, NameFacts{}
	}
	e.ValueStart, e.ValueEnd = pos+1, pos+1
	r.state = mimeBeforeValue
}

// Match in the value lane, keeping a checkpoint at the last non-padding
// byte. This avoids a trim pass and does not let padding complete a name.
func (r *MIMEReader) value(c byte, pos int, save bool) {
	e := &r.param
	r.tags |= r.plan.tags[c]
	if p := r.plan.entries[e.ID].ValueSpelling; p != nil {
		r.spelling.push(p, c, r.plan.syntax.pad[c])
	}
	if p := r.plan.entries[e.ID].ValueName; p != nil {
		s := &p.key[c]
		r.name.Shape += s.shape
		r.nameState = (r.nameState<<1&^p.anchored | r.starts) & s.positions
		r.starts = p.starts
		if hits := r.nameState & p.hit; hits != 0 && r.name.first == 0 {
			r.name.first, r.name.FirstShape, r.name.Contains = hits, r.name.Shape, true
		}
		if save {
			r.saveName(p)
		}
	}
	if save {
		e.ValueEnd, e.ValueTags = pos+1, r.tags
	}
}

func (r *MIMEReader) saveName(p *NamePlan) {
	e := &r.param
	e.Name = r.name
	e.Name.Exact = r.nameState&p.exact != 0
	if !e.Name.Contains {
		e.Name.FirstShape = e.Name.Shape
	}
}

func (r *MIMEReader) step(c byte, out *MIMEParameter) bool {
	pos := r.facts.End
	r.facts.End++
	e := &r.param
	if c == r.plan.syntax.Separator && r.state != mimeQuoted && r.state != mimeEscape && !(r.state == mimeDouble && r.doubleText) {
		ok := r.commit(pos, out)
		r.begin(pos + 1)
		return ok
	}
	switch r.state {
	case mimeEssence:
		if i := pos - r.facts.EssenceStart; r.plan.essences != nil && i < len(r.key)-1 {
			r.key[i] = c
		}
		if !r.plan.syntax.trim[c] {
			r.facts.EssenceEnd = pos + 1
		} else if pos == r.facts.EssenceStart {
			r.facts.EssenceStart, r.facts.EssenceEnd = pos+1, pos+1
		}
	case mimeKey:
		if c == r.plan.syntax.Assign {
			if e.NameStart == pos {
				// Skip a stray '=' and look for the next complete assignment.
				r.facts.Status |= Invalid | Recovered
				r.begin(pos + 1)
			} else {
				r.assign(pos)
			}
		} else if r.plan.syntax.pad[c] && pos == e.NameStart {
			e.NameStart, e.NameEnd = pos+1, pos+1
		} else {
			if i := pos - e.NameStart; i < len(r.key)-1 {
				r.key[i] = c
			}
			if !r.plan.syntax.pad[c] {
				e.NameEnd = pos + 1
			}
		}
	case mimeBeforeValue:
		if r.plan.syntax.pad[c] {
			e.ValueStart, e.ValueEnd = pos+1, pos+1
			break
		}
		if c == r.plan.syntax.Quote || c == r.plan.syntax.OtherQuote && r.plan.single {
			e.Quote = c
			e.ValueStart, e.ValueEnd = pos+1, pos+1
			r.state = mimeQuoted
			break
		}
		r.trim, r.trimName, r.trimTags = pos, NameFacts{}, 0
		r.state = mimeBare
		fallthrough
	case mimeBare:
		if c == r.plan.syntax.Joined && !r.commaSeen && r.plan.entries[e.ID].CommaList {
			r.commaSeen = true
			if pos > e.ValueStart {
				e.ValueEnd, e.Name, e.ValueTags = r.trim, r.trimName, r.trimTags
				e.Status |= Invalid | Recovered
				r.state = mimeSkip
				break
			}
		}
		r.value(c, pos, !r.plan.syntax.pad[c])
		if r.plan.entries[e.ID].CommaList && !r.plan.syntax.pad[c] && c != r.plan.syntax.Quote && c != r.plan.syntax.OtherQuote {
			r.trim, r.trimName, r.trimTags = pos+1, e.Name, e.ValueTags
			if r.plan.entries[e.ID].ValueSpelling != nil {
				r.spelling.comma = r.spelling.live
			}
		}
	case mimeQuoted:
		if c == e.Quote {
			r.state = mimeAfterQuote
			break
		}
		if c == r.plan.syntax.Escape {
			r.state = mimeEscape
			e.Escaped = true
		}
		r.value(c, pos, true)
	case mimeEscape:
		r.value(c, pos, true)
		r.state = mimeQuoted
	case mimeAfterQuote:
		if r.plan.doubled && e.ValueStart == e.ValueEnd && pos == e.ValueStart+1 && c != e.Quote {
			// Imported records can double both delimiters. Delay the
			// empty value while there is an unresolved quote pair.
			r.state = mimeDouble
			r.doubleText = !r.plan.syntax.pad[c]
			r.value(e.Quote, pos-1, false)
			r.value(c, pos, false)
		}
		if !r.plan.syntax.pad[c] {
			e.Status |= Invalid | Recovered
		}
	case mimeDouble:
		// Keep semicolons inside the pair. A new assignment before
		// closure is a recovery point. Track only its bounded key and
		// offsets, so an unfinished quote never requires a rewind.
		if c == r.plan.syntax.Separator {
			r.doubleCut, r.maybeStart, r.maybeEnd = pos, pos+1, pos+1
		} else if r.doubleCut != 0 {
			if c == r.plan.syntax.Assign && r.maybeEnd > r.maybeStart {
				cut, start, end := r.doubleCut, r.maybeStart, r.maybeEnd
				ok := r.commit(cut, out)
				r.begin(cut + 1)
				r.param.NameStart, r.param.NameEnd = start, end
				r.assign(pos)
				return ok
			}
			if r.plan.syntax.pad[c] && pos == r.maybeStart {
				r.maybeStart, r.maybeEnd = pos+1, pos+1
			} else {
				if i := pos - r.maybeStart; i < len(r.key)-1 {
					r.key[i] = c
				}
				if !r.plan.syntax.pad[c] {
					r.maybeEnd = pos + 1
				}
			}
		}
		if c == e.Quote && r.prevQuote {
			e.Status |= Invalid | Recovered
			r.state = mimeSkip
			e.ValueEnd = pos
			e.ValueTags = r.tags
			if p := r.plan.entries[e.ID].ValueName; p != nil {
				r.saveName(p)
			}
			break
		}
		if !r.plan.syntax.pad[c] {
			e.Status |= Invalid | Recovered
			r.doubleText = true
		}
		r.prevQuote = c == e.Quote
		r.value(c, pos, false)
	case mimeSkip:
		// Consume the rest of a recovered assignment.
	}
	return false
}

func (r *MIMEReader) finish(out *MIMEParameter) bool {
	r.done = true
	return r.commit(r.facts.End, out)
}

func (r *MIMEReader) commit(end int, out *MIMEParameter) bool {
	e := &r.param
	switch r.state {
	case mimeEssence:
		n := r.facts.EssenceEnd - r.facts.EssenceStart
		if r.plan.essences != nil && n > 0 && n < len(r.key) {
			r.key[n] = r.plan.syntax.Separator
			r.facts.EssenceID, _ = r.plan.essences.Prefix(r.key[:n+1])
		}
		return false
	case mimeKey:
		if end > e.Start || !r.done {
			r.facts.Status |= Invalid | Recovered
		}
		return false
	case mimeQuoted, mimeEscape:
		e.Status |= Partial | Invalid
	}
	e.End, e.Terminated = end, !r.done
	if p := r.plan.entries[e.ID].ValueSpelling; p != nil {
		r.spelling.publish(p, r.plan, e)
	}
	r.facts.Status |= e.Status
	r.facts.Assignments++
	if r.facts.Assignments > r.plan.maxParams {
		r.facts.Status |= Overflow
		return false
	}
	*out = *e
	return true
}
