package ragel

import "errors"

// WordSectionSpec recognizes the first matching prefix at word start or
// immediately after a byte in Separators. A separator cannot be part of
// a match. For Guarded outputs, suppress a match when the preceding
// Window bytes in this word contain at least one member of every
// nonempty Context class. The preceding separator is part of that window.
// Unconditional outputs are independent of the lookbehind.
type WordSectionSpec struct {
	Forms      *ASCIIClassifier
	Separators string
	Guarded    uint64
	Window     int
	Context    [3]string
}

// WordSections is immutable. The lookbehind stores occurrences in bit
// planes, not a spelling. It cannot span different words or input views.
type WordSections struct {
	forms    *ASCIIClassifier
	class    [256]uint8
	required uint8
	window   int
	mask     uint32
	guarded  uint64
}

const sectionBreak = 8

func CompileWordSections(spec WordSectionSpec) (*WordSections, error) {
	if spec.Forms == nil || len(spec.Forms.next) < 2 || spec.Forms.output[1] != 0 ||
		spec.Window < 0 || spec.Window > 32 {
		return nil, errors.New("ragel: invalid word section plan")
	}
	p := &WordSections{forms: spec.Forms, window: spec.Window, mask: uint32(1)<<spec.Window - 1, guarded: spec.Guarded}
	for i := 0; i < len(spec.Separators); i++ {
		p.class[spec.Separators[i]] |= sectionBreak
	}
	for k, alphabet := range spec.Context {
		for j := 0; j < len(alphabet); j++ {
			p.class[alphabet[j]] |= 1 << k
			p.required |= 1 << k
		}
	}
	if (p.guarded == 0) != (p.window == 0) || (p.window == 0) != (p.required == 0) {
		return nil, errors.New("ragel: incomplete word section context")
	}
	return p, nil
}

type sectionCursor struct {
	start, hit int
	history    [3]uint32
	state      uint16
	suppress   bool
}

func (s *sectionCursor) advance(p *WordSections, c byte, n int) {
	if n == 0 {
		*s = sectionCursor{state: 1}
	} else if s.hit != 0 {
		return
	}
	tag := p.class[c]
	if s.start == n && p.guarded != 0 && n >= p.window {
		seen := uint8(0)
		for i, b := range s.history {
			if b&p.mask != 0 {
				seen |= 1 << i
			}
		}
		s.suppress = seen == p.required
	}
	if tag&sectionBreak != 0 {
		s.state, s.start = 1, n+1
	} else if s.state != 0 {
		s.state = p.forms.next[s.state][c]
		out := p.forms.output[s.state]
		if s.suppress {
			out &^= p.guarded
		}
		if out != 0 {
			s.hit = s.start + 1
			return
		}
	}
	if p.guarded != 0 {
		s.history[0] = s.history[0]<<1 | uint32(tag&1)
		s.history[1] = s.history[1]<<1 | uint32(tag>>1&1)
		s.history[2] = s.history[2]<<1 | uint32(tag>>2&1)
	}
}
