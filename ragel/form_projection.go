package ragel

import (
	"errors"
	"fmt"
	"math/bits"
)

// AssignmentSpec attaches optional wire facts to a form grammar. Terms
// are folded exact names, with Class distinguishing caller-defined
// roles. Tags and Fragments describe raw component bytes, before plus
// translation. A fragment may not cross '=' from key to value or '&'.
// Followed defers the indicated fragment bits until another byte arrives
// (the structural separator counts, but not the next component's bytes).
type AssignmentSpec struct {
	Keys      []Word
	Tags      [256]uint16
	Fragments []LiteralBit
	Followed  uint64
}

type AssignmentPlan struct {
	keyMap    *[256]byte
	keys      assignmentKeys
	tags      [256]uint16
	fragments *LiteralMask
	triples   *assignmentTriples
	start     [256]bool
	followed  uint64
}

// All assignment keys are anchored. For each folded symbol the row at
// offset n contains just the word IDs that accept that symbol at n.
// A miss is permanent for this key, even if a later suffix is itself a key.
type assignmentKeys struct {
	rows    [256]uint16
	accept  []uint64
	ids     uint64
	size    [64]uint8
	classes [64]Class
}

func (p *assignmentKeys) compile(words []Word) error {
	if len(words) == 0 {
		return nil
	}
	if len(words) > 64 {
		return errors.New("ragel: more than 64 word IDs")
	}
	// Each row has one rejecting column after the longest word. Only
	// still-live candidates read a column, so the offset is at most 64.
	width := 1
	for i, w := range words {
		bit := idBit(uint64(w.ID))
		if bit == 0 || len(w.Text) == 0 || len(w.Text) > 64 {
			return fmt.Errorf("ragel: invalid word at index %d", i)
		}
		if p.ids&bit != 0 {
			return fmt.Errorf("ragel: duplicate word ID %d", w.ID)
		}
		p.ids |= bit
		p.size[w.ID-1] = uint8(len(w.Text))
		p.classes[w.ID-1] = w.Class
		width = max(width, len(w.Text)+1)
	}
	// Row zero rejects symbols outside the declared alphabet. Even the
	// full byte alphabet fits a uint16 offset (at most 256 * 65).
	size := width
	for _, w := range words {
		for j := 0; j < len(w.Text); j++ {
			c := asciiLowerLUT[w.Text[j]]
			if p.rows[c] == 0 {
				p.rows[c] = uint16(size)
				size += width
			}
		}
	}
	p.accept = make([]uint64, size)
	for _, w := range words {
		bit := idBit(uint64(w.ID))
		for j := 0; j < len(w.Text); j++ {
			c := asciiLowerLUT[w.Text[j]]
			p.accept[int(p.rows[c])+j] |= bit
		}
	}
	return nil
}

func CompileAssignments(s AssignmentSpec) (*AssignmentPlan, error) {
	p := &AssignmentPlan{tags: s.Tags, followed: s.Followed}
	for _, w := range s.Keys {
		if !w.FoldASCII || w.Match != WordExact {
			return nil, errors.New("ragel: assignment keys require folded exact words")
		}
	}
	if err := p.keys.compile(s.Keys); err != nil {
		return nil, err
	}
	var known uint64
	if len(s.Fragments) > 0 {
		m, err := CompileLiteralMask(s.Fragments)
		if err != nil {
			return nil, err
		}
		p.fragments = m
		p.triples = p.compileTriples()
		for _, w := range s.Fragments {
			if w.Bit > 63 {
				return nil, errors.New("ragel: assignment fragment exceeds 64 bits")
			}
			known |= 1 << w.Bit
			c := w.Text[0]
			p.start[c] = true
			if isAlphaASCII(c) {
				p.start[c^32] = true
			}
		}
	}
	if p.followed&^known != 0 {
		return nil, errors.New("ragel: undeclared deferred assignment fragment")
	}
	return p, nil
}

// WithKeyMap requests a second FNV-1a fingerprint using caller-declared
// byte classes, in the same transitions as KeyHash. MappedHash is zero
// when not requested. Hash equality is never positive identity evidence.
func (p *AssignmentPlan) WithKeyMap(classes [256]byte) *AssignmentPlan {
	clone := *p
	clone.keyMap = &classes
	return &clone
}

// WithAssignments returns an independent immutable form plan sharing
// its grammar with p. Passing nil removes the optional projection.
func (p *FormPlan) WithAssignments(a *AssignmentPlan) *FormPlan {
	clone := *p
	clone.assignment = a
	clone.padded = false
	// Rebinding retains only the translated tags and framing actions.
	// Key metadata and raw tags always describe the unmodified octet.
	for i := range clone.value {
		clone.value[i] &= 0xffff | formKeyBoundary | formKeyEvents
		if a != nil {
			folded := asciiLowerLUT[i]
			clone.value[i] |= uint64(a.tags[i])<<16 |
				uint64(folded)<<formKeyFoldShift | uint64(a.keys.rows[folded])<<formKeyRowShift
			if a.start[i] {
				clone.value[i] |= formActionWord
			}
		}
	}
	clone.rebuildNative()
	return &clone
}

// Assignment describes one raw field, excluding declared outer padding. KeyHash is ASCII-folded FNV-1a,
// suitable only for a conservative duplicate hint. A hash match cannot
// establish identity. No key, value or decoded text is retained.
type Assignment struct {
	KeyTokens, ValueTokens uint64
	KeyClass               Class
	KeyHash, MappedHash    uint32
	KeyTags, ValueTags     uint16
}

type assignmentState struct {
	facts         Assignment
	keyCandidates uint64
	deferred      uint64
	ac            uint16
}

// Assignment returns the last committed raw projection. It is zero
// when the plan omitted this operation.
func (c *FormCursor) Assignment() Assignment { return c.assignment.facts }

// Assignment is valid immediately after a successful Next.
func (r *FormReader) Assignment() Assignment { return r.assignment.facts }

func (s *assignmentState) fragment(p *AssignmentPlan, c byte) uint64 {
	out := s.deferred
	var hits uint64
	s.ac, hits, _ = p.fragments.Step(s.ac, c)
	s.deferred = hits & p.followed
	return out | hits&^p.followed
}

func (s *assignmentState) finishKey(p *AssignmentPlan, width int, more bool) {
	if more {
		s.facts.KeyTokens |= s.deferred
	}
	s.ac, s.deferred = 0, 0
	if width == 0 {
		return
	}
	for v := s.keyCandidates; v != 0; v &= v - 1 {
		k := bits.TrailingZeros64(v)
		if int(p.keys.size[k]) == width {
			s.facts.KeyClass |= p.keys.classes[k]
		}
	}
}

// An assignment DFA with a single start symbol and a small alphabet
// can consume the marker and two more wire symbols as one transition.
// Keep pending and emitted bits separate, including suffix outputs.
type assignmentTriple struct {
	emitted, pending uint64
	next             uint16
}

type assignmentTriples struct {
	index   [256]byte
	results []assignmentTriple
}

func (p *AssignmentPlan) compileTriples() *assignmentTriples {
	m := p.fragments
	if m.single < 0 || m.maxLen < 3 {
		return nil
	}
	var rep [16]byte
	for b, cl := range m.alpha {
		if cl >= 16 {
			return nil
		}
		rep[cl] = byte(b)
	}
	// Each ordered class pair selects one of at most 256 distinct
	// results. All three symbols are matched, including repeated starts.
	t := new(assignmentTriples)
	ids := make(map[assignmentTriple]byte)
	var initial assignmentState
	trigger := initial.fragment(p, byte(m.single))
	for i, b := range rep {
		second := initial
		two := trigger | second.fragment(p, b)
		for j, c := range rep {
			last := second
			emitted := two | last.fragment(p, c)
			r := assignmentTriple{emitted, last.deferred, last.ac}
			id, ok := ids[r]
			if !ok {
				id = byte(len(t.results))
				ids[r] = id
				t.results = append(t.results, r)
			}
			t.index[i<<4|j] = id
		}
	}
	return t
}

func (s *assignmentState) acceptTriple(p *AssignmentPlan, b, c byte) bool {
	t := p.triples
	m := p.fragments
	step := &t.results[t.index[m.alpha[b]<<4|m.alpha[c]]]
	s.facts.ValueTokens |= step.emitted
	s.ac, s.deferred = step.next, step.pending
	return step.next != 0 || step.pending != 0
}
