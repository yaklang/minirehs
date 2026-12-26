package ragel

import (
	"errors"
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
	head      [256]bool
	keys      grammarLexicon
	tags      [256]uint16
	fragments *LiteralMask
	start     [256]bool
	followed  uint64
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
	for _, w := range s.Keys {
		c := w.Text[0]
		p.head[c] = true
		if isAlphaASCII(c) {
			p.head[c^32] = true
		}
	}
	var known uint64
	if len(s.Fragments) > 0 {
		m, err := CompileLiteralMask(s.Fragments)
		if err != nil {
			return nil, err
		}
		p.fragments = m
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
	clone.padding = nil
	// Bits 0..15 describe the translated value. Bits 16..31 describe
	// the raw octet. Rebinding must keep the framing actions intact.
	for i := range clone.value {
		clone.value[i] &^= 0xffff0000 | formActionWord | formActionPadding
		if a != nil {
			clone.value[i] |= uint64(a.tags[i]) << 16
			if a.start[i] {
				clone.value[i] |= formActionWord
			}
		}
	}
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
	facts     Assignment
	keyWord   uint64
	deferred  uint64
	keyAC, ac uint16
	keyActive bool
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
	for v := s.keyWord; v != 0; v &= v - 1 {
		k := bits.TrailingZeros64(v)
		if int(p.keys.size[k]) == width {
			s.facts.KeyClass |= p.keys.classes[k]
		}
	}
}
