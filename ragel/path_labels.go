package ragel

import "errors"

// LabelSchema adds a delimited leaf to a PathPlan. Alphabet describes
// valid bytes inside a nonempty label. Repetition assigns an equivalence
// class to each byte; zero never extends a run. The label separator is
// independent of the path separator. Classes is an anchored dictionary.
type LabelSchema struct {
	Separator  byte
	Alphabet   [256]bool
	Repetition [256]byte
	Classes    *ASCIIClassifier
}

// LabelPlan is immutable. It uses the same directory productions, byte
// tags, exports and prior facts as its parent path grammar.
type LabelPlan struct {
	path   *PathPlan
	labels LabelSchema
}

func (p *PathPlan) CompileLabels(s LabelSchema) (*LabelPlan, error) {
	if p == nil || s.Separator == '/' || s.Alphabet[s.Separator] ||
		s.Alphabet['/'] || s.Classes == nil || len(s.Classes.next) < 2 {
		return nil, errors.New("ragel: invalid path label grammar")
	}
	return &LabelPlan{p, s}, nil
}

// LabelFacts includes empty labels. End is exclusive. Leaf and Last
// are absolute start offsets. The last classification, path exports,
// and run lengths remain complete even if Parts overflowed. Status
// describes the current leaf. Completed directories never consume
// the leaf budget.
type LabelFacts struct {
	Path                             PathFacts
	Leaf, Last, End                  int
	SingleDirectories, LongestRepeat int
	Count                            int
	Parts                            [16]uint64
	Terminal                         uint64
	Status                           GrammarStatus
}

// LabelReader does not retain caller input. A slash commits a directory
// to the path grammar and retires its tentative label state.
type LabelReader struct {
	plan   *LabelPlan
	path   PathReader
	facts  LabelFacts
	state  uint16
	repeat int
	prev   byte
}

func (r *LabelReader) Reset(p *LabelPlan, offset int) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if offset < 0 {
		return errGrammarOffset
	}
	*r = LabelReader{plan: p, state: 1}
	r.facts.Leaf, r.facts.Last = offset, offset
	return r.path.Reset(p.path, offset)
}

func (r *LabelReader) commit(pos int) {
	v := &r.facts
	if v.Last == pos {
		v.Status |= Invalid
	}
	v.Terminal = r.plan.labels.Classes.output[r.state]
	if v.Count < len(v.Parts) {
		v.Parts[v.Count] = v.Terminal
	} else {
		v.Status |= Overflow
	}
	v.Count++
	r.state = 1
}

// Feed consumes chunk once. It publishes a complete result only on the
// final call. Pending label state is private until the field ends.
func (r *LabelReader) Feed(chunk []byte, final bool, out *LabelFacts) error {
	if r.plan == nil || r.path.done || out == nil {
		return errGrammarLifecycle
	}
	if len(chunk) > startUnset-r.path.start-r.path.facts.Bytes {
		return errGrammarOffset
	}
	v := &r.facts
	s := &r.plan.labels
	var dir PathSegment
	for _, c := range chunk {
		pos := r.path.start + r.path.facts.Bytes
		r.path.put(c, &dir)
		if c == '/' {
			if pos-v.Leaf == 1 {
				v.SingleDirectories++
			}
			clear(v.Parts[:min(v.Count, len(v.Parts))])
			v.Leaf, v.Last = pos+1, pos+1
			v.Count, v.LongestRepeat, v.Status = 0, 0, 0
			r.repeat, r.prev, r.state = 0, 0, 1
			continue
		}
		if key := s.Repetition[c]; key == 0 {
			r.repeat, r.prev = 0, 0
		} else {
			if key == r.prev {
				r.repeat++
			} else {
				r.repeat, r.prev = 1, key
			}
			v.LongestRepeat = max(v.LongestRepeat, r.repeat)
		}
		if c == s.Separator {
			r.commit(pos)
			v.Last = pos + 1
			continue
		}
		if !s.Alphabet[c] {
			v.Status |= Invalid
		}
		r.state = s.Classes.next[r.state][c]
	}
	if !final {
		*out = LabelFacts{Status: Partial}
		if r.path.facts.Bytes > 0 {
			out.Status |= Pending
		}
		return nil
	}
	r.path.done = true
	if r.path.have {
		r.path.commit(&dir, false)
	}
	v.End = r.path.start + r.path.facts.Bytes
	v.Path = r.path.facts
	r.commit(v.End)
	*out = *v
	return nil
}

func (p *LabelPlan) Read(b []byte) (v LabelFacts) {
	var r LabelReader
	if r.Reset(p, 0) != nil || r.Feed(b, true, &v) != nil {
		v.Status = Invalid
	}
	return
}
