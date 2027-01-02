package ragel

import "errors"

// RecordTextSpec selects optional reductions for an existing record grammar.
// Terminal reports only matches ending at the closing quote. TerminalFrom
// starts the dictionary on the first occurrence of that byte (zero starts
// immediately). Path reuses the separator and repetition table of a label
// plan for the final component following a slash. FollowedBy selects
// the classes of a trailing run of labels. MemberPreviewMax enables
// URL-word preview for object members through the specified byte length.
type RecordTextSpec struct {
	Terminal         *LiteralMask
	TerminalFrom     byte
	Path             *LabelPlan
	FollowedBy       uint64
	MemberPreviewMax int
}

type recordTextPlan struct {
	RecordTextSpec
	preview *WordReduction
}

// WithText returns an independent, immutable subscription. Existing plans
// and the ordinary Next method never execute the additional reductions.
func (p *RecordPlan) WithText(s RecordTextSpec) (*RecordPlan, error) {
	if p == nil || p.textPlan != nil ||
		s.Terminal == nil && s.TerminalFrom != 0 || s.Terminal != nil && len(s.Terminal.trans) == 0 ||
		s.Path != nil && s.Path.path == nil || s.FollowedBy != 0 && s.Path == nil ||
		s.MemberPreviewMax < 0 || s.MemberPreviewMax > wordPreviewLimit {
		return nil, errors.New("ragel: invalid record text subscription")
	}
	q := *p
	t := &recordTextPlan{RecordTextSpec: s}
	if s.MemberPreviewMax > 0 {
		var err error
		t.preview, err = CompileWordReduction(WordReductionSpec{URLPreview: true})
		if err != nil {
			return nil, err
		}
	}
	if s.TerminalFrom != 0 {
		q.flags[s.TerminalFrom] |= recProject
	}
	if s.Path != nil {
		q.flags['/'] |= recProject
	}
	q.textPlan = t
	return &q, nil
}

// RecordTextFacts contains no bytes or source references. Counters fit
// the record grammar's 65535 byte budget. Leaf counters require at least
// one slash. A final slash leaves an empty leaf with zero counters.
// InnerClasses is the union of noninitial, nonfinal label classes
// followed exclusively by labels matching FollowedBy. Invalid or
// overflowing leaves export no classes, using the LabelFacts budget.
type RecordTextFacts struct {
	InnerClasses                             uint64
	Terminal                                 [2]uint64
	LabelStatus                              GrammarStatus
	FirstTags, LastTags                      byte
	Preview                                  bool
	Separators, SingleDirectories            uint16
	LeafWidth, LeafSeparators, LongestRepeat uint16
	LeafStartsSeparator                      bool
}

// NextText publishes the side outputs only for a complete quoted string.
// As with Next, roles remain provisional until AcceptedProfiles commits.
// An unsubscribed plan still provides the first and last tags.
func (r *RecordReader) NextText(out *RecordString, facts *RecordTextFacts) bool {
	var x recordTextState
	if !r.next(out, &x) {
		*facts = RecordTextFacts{}
		return false
	}
	*facts = x.facts
	return true
}

type recordTextState struct {
	plan                    *recordTextPlan
	facts                   RecordTextFacts
	preview                 wordPreview
	previewing, terminal    bool
	state, leaf, run, label uint16
	emptyLabel              bool
	repeat                  byte
}

func (x *recordTextState) begin(p *recordTextPlan, array bool, remaining int) {
	x.plan = p
	if p != nil {
		x.previewing = !array && p.preview != nil && remaining >= wordPreviewMin
		x.terminal = p.Terminal != nil && p.TerminalFrom == 0
	}
}

func (x *recordTextState) step(c, tag byte, pos int) uint16 {
	f, p := &x.facts, x.plan
	if pos == 0 {
		f.FirstTags = tag
	}
	if p == nil {
		return 0
	}
	if x.previewing {
		if pos >= p.MemberPreviewMax {
			x.previewing = false
		} else {
			x.preview.step(p.preview.first[c], pos)
			x.previewing = !x.preview.invalid
		}
	}
	if x.terminal || p.TerminalFrom != 0 && c == p.TerminalFrom {
		x.terminal = true
		x.state = p.Terminal.next(int(x.state), c)
	}
	if p.Path != nil && (c == '/' || f.Separators != 0) {
		x.pathByte(c, uint16(pos))
	}
	if x.previewing || x.terminal || f.Separators != 0 {
		return recProject
	}
	return 0
}

// A slash retires all tentative leaf state. No classifier is active
// before a label boundary and the stem itself is never classified.
func (x *recordTextState) pathByte(c byte, pos uint16) {
	f, p := &x.facts, x.plan
	if c == '/' {
		if pos-x.leaf == 1 {
			f.SingleDirectories++
		}
		x.leaf = pos + 1
		f.Separators++
		f.LeafSeparators, f.LongestRepeat, x.repeat, x.run = 0, 0, 0, 0
		f.LeafStartsSeparator = false
		f.InnerClasses, f.LabelStatus, x.label, x.emptyLabel = 0, 0, 0, true
		return
	}
	s := &p.Path.labels
	if c == s.Separator {
		f.LeafSeparators++
		f.LeafStartsSeparator = f.LeafStartsSeparator || x.leaf == pos
		if p.FollowedBy != 0 {
			if x.emptyLabel {
				f.LabelStatus |= Invalid
			}
			if f.LeafSeparators >= uint16(len(LabelFacts{}.Parts)) {
				f.LabelStatus |= Overflow
			}
			// A non-continuation retires older labels; it may itself
			// begin the next chain. The stem is never a candidate.
			if f.LeafSeparators > 1 && f.LabelStatus == 0 {
				cl := s.Classes.output[x.label]
				if cl&p.FollowedBy == 0 {
					f.InnerClasses = 0
				}
				f.InnerClasses |= cl
			}
			x.emptyLabel, x.label = true, 1
		}
	} else if p.FollowedBy != 0 {
		x.emptyLabel = false
		if !s.Alphabet[c] {
			f.LabelStatus |= Invalid
		}
		if x.label != 0 && f.LabelStatus == 0 {
			x.label = s.Classes.next[x.label][c]
		}
	}
	key := s.Repetition[c]
	if key == 0 {
		x.run = 0
	} else {
		if x.repeat == key {
			x.run++
		} else {
			x.run = 1
		}
		f.LongestRepeat = max(f.LongestRepeat, x.run)
	}
	x.repeat = key
}

func (x *recordTextState) finish(n int, last byte) {
	f := &x.facts
	f.LastTags = last
	if x.previewing {
		f.Preview = x.preview.accept(n)
	}
	if x.terminal {
		m := x.plan.Terminal
		f.Terminal = m.output[x.state>>(m.outputShift&literalShiftMask)]
	}
	if f.Separators != 0 {
		f.LeafWidth = uint16(n) - x.leaf
		if x.plan.FollowedBy != 0 {
			if x.emptyLabel {
				f.LabelStatus |= Invalid
			}
			if f.LabelStatus != 0 || x.plan.Path.labels.Classes.output[x.label]&x.plan.FollowedBy == 0 {
				f.InnerClasses = 0
			}
		}
	}
}
