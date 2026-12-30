package ragel

// The nested grammar compares exactly two assignments at one depth.
// Remember only the left tokens. The right side is compared as it
// arrives, with independent case semantics for names and values.
type kvTwin struct {
	n, equal, right               int
	split, value, different, dead bool
}

func (s *kvTwin) push(c byte, left *[kvNestedLimit]byte) {
	if s.dead {
		return
	}
	if c == '&' {
		if s.split || s.equal < 2 {
			s.dead = true
		}
		s.split = true
		return
	}
	if !s.split {
		if s.n == len(left) {
			s.dead = true
			return
		}
		left[s.n] = c
		s.n++
		if c == '=' && s.equal == 0 {
			s.equal = s.n
		}
		return
	}
	if !s.value {
		if c == '=' {
			if s.right+1 != s.equal {
				s.dead = true
			}
			s.value = true
		} else if s.right+1 >= s.equal || asciiLowerLUT[c] != asciiLowerLUT[left[s.right]] {
			s.dead = true
		}
	} else if s.right >= s.n || c != left[s.right] {
		s.different = true
	}
	s.right++
}
func (s *kvTwin) hit() bool { return !s.dead && s.value && (s.different || s.right != s.n) }

type kvDepth struct {
	state         kvTwin
	open, shorter bool
}

// New depths inherit the finite relation, not an input prefix to decode.
// A plus alone never authorizes an additional layer.
func (r *KVListReader) branch(d int, c byte, width int) {
	s := &r.cur.depths[d]
	if !s.open {
		return
	}
	if width > 1 {
		s.shorter = true
	}
	if d < 2 {
		t := &r.cur.depths[d+1]
		if !t.open && (c == '%' || c == '+' && r.plan.percent.options.PlusAsSpace) {
			t.state = s.state
			copy(r.left[d+1][:s.state.n], r.left[d][:s.state.n])
			t.open = true
		}
		if t.open && !r.shared[d+1] {
			r.next[d+1].push(nil, r.plan.percent, termPoint{}, c, nil)
		}
	}
	s.state.push(c, &r.left[d])
}

func (r *KVListReader) separated() bool {
	for i := range r.cur.depths {
		s := &r.cur.depths[i]
		if !s.open || !s.shorter {
			break
		}
		if s.state.hit() {
			return true
		}
	}
	return false
}

// Recognize a literal encoded delimiter (possibly re-escaped twice).
// Decoding unrelated percent sequences cannot manufacture this gate.
func (r *KVListReader) encodedAmp(c byte, width int) {
	s := &r.cur
	if s.hasCode {
		return
	}
	switch {
	case width > 1:
		s.ampPrefix = 0
		if c == '&' {
			s.hasCode = true
		}
		if c == '%' {
			s.ampPrefix = 1
		}
	case s.ampPrefix == 0:
		return
	case s.ampPrefix&1 != 0 && c == '2':
		s.ampPrefix++
	case s.ampPrefix&1 == 0 && c == '6':
		s.hasCode = true
	case s.ampPrefix == 2 && c == '5':
		s.ampPrefix++
	default:
		s.ampPrefix = 0
	}
}
