package ragel

import (
	"errors"
	"regexp/syntax"
)

// DefineASCIIDFA recognizes one complete ASCII region from activation to
// end of track, committing effects only on acceptance at EOF. With
// autoStart false a prefix action can EnterDFA to recognize just its
// remaining suffix. A failed transition parks the machine.
//
// expr uses Go regexp syntax over ASCII input. Captures are ignored. The
// region is implicitly anchored at both ends. Explicit anchors and word
// boundaries are unsupported. High bytes always reject, even for ".".
// Compilation accepts at most 8,192 source bytes, 2,048 regexp instructions and maxStates
// reachable states (1..1024, excluding the dead state). Errors leave the
// builder unchanged. The scan uses ordinary parallel DFA tables.
func (b *Builder) DefineASCIIDFA(name string, autoStart bool, expr string, maxStates int, effects ...DFAEffect) (DFAID, error) {
	return b.asciiDFA(name, autoStart, expr, maxStates, false, effects)
}

// DefineASCIIPrefixDFA recognizes a prefix starting at activation. The
// first accepting byte runs effects once and parks the machine, even if
// the expression could also match a longer prefix. Later bytes cannot
// undo acceptance. Explicit reactivation starts a new match. Use
// autoStart=false for machines activated from ActionCtx callbacks, so
// they retain individual state instead of joining an auto-start product.
//
// This uses the same expression syntax and limits as DefineASCIIDFA but
// rejects expressions matching the empty string. High bytes before the
// first acceptance reject the prefix.
func (b *Builder) DefineASCIIPrefixDFA(name string, autoStart bool, expr string, maxStates int, effects ...DFAEffect) (DFAID, error) {
	return b.asciiDFA(name, autoStart, expr, maxStates, true, effects)
}

func (b *Builder) asciiDFA(name string, autoStart bool, expr string, maxStates int, prefix bool, effects []DFAEffect) (DFAID, error) {
	if maxStates < 1 || maxStates > 1024 || len(expr) > 8192 {
		return 0, errors.New("ragel: invalid ASCII DFA state budget or expression length")
	}
	if len(b.parallelDFAs) >= MaxParallelDFAs {
		return 0, errors.New("ragel: too many parallel DFAs")
	}
	p, err := parseASCIIExpression(expr)
	if err != nil {
		return 0, err
	}
	states, err := asciiSubsets(p, maxStates, prefix)
	if err != nil {
		return 0, err
	}
	return b.DefineParallelDFA(name, autoStart, func(d *ParallelDFABuilder) {
		for i := 1; i < len(states); i++ {
			d.NewState("")
		}
		for i, s := range states {
			if s.accept {
				if prefix {
					continue
				}
				d.OnEOFState(DFAState(i), effects...)
			}
			for ch, to := range s.next {
				if to == DeadDFAState {
					continue
				}
				if prefix && states[to].accept {
					d.OnByte(DFAState(i), byte(ch), DeadDFAState, effects...)
				} else {
					d.OnByte(DFAState(i), byte(ch), to)
				}
			}
		}
	}), nil
}

// DefineASCIIDFA registers an ASCII recognizer with the parent Builder.
func (mb *MachineBuilder) DefineASCIIDFA(name string, autoStart bool, expr string, maxStates int, effects ...DFAEffect) (DFAID, error) {
	return mb.b.DefineASCIIDFA(name, autoStart, expr, maxStates, effects...)
}

// DefineASCIIPrefixDFA registers a first-accept recognizer with the parent Builder.
func (mb *MachineBuilder) DefineASCIIPrefixDFA(name string, autoStart bool, expr string, maxStates int, effects ...DFAEffect) (DFAID, error) {
	return mb.b.DefineASCIIPrefixDFA(name, autoStart, expr, maxStates, effects...)
}

func parseASCIIExpression(expr string) (*syntax.Prog, error) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, err
	}
	p, err := syntax.Compile(re.Simplify())
	if err != nil {
		return nil, err
	}
	if len(p.Inst) > 2048 {
		return nil, errors.New("ragel: ASCII DFA instruction budget exceeded")
	}
	for i := range p.Inst {
		if p.Inst[i].Op == syntax.InstEmptyWidth {
			return nil, errors.New("ragel: unsupported zero-width assertion in ASCII DFA")
		}
	}
	return p, nil
}

type asciiSubset struct {
	output uint64
	live   []uint32
	next   [128]DFAState
	accept bool
}

// Epsilon closure is bounded by the program, including empty cycles.
// Only consuming instructions and acceptance affect the subset key.
func asciiSubsets(p *syntax.Prog, limit int, prefix bool) ([]*asciiSubset, error) {
	seen := make([]bool, len(p.Inst))
	key := make([]byte, (len(p.Inst)+7)/8)
	pending := make([]uint32, 0, len(p.Inst))
	active := make([]uint32, 0, len(p.Inst))
	var states []*asciiSubset
	index := make(map[string]DFAState)
	acceptAny := false
	intern := func() (DFAState, error) {
		if len(pending) == 0 {
			return DeadDFAState, nil
		}
		clear(seen)
		clear(key)
		active = active[:0]
		var output uint64
		accept := false
		for len(pending) != 0 {
			j := len(pending) - 1
			pc := pending[j]
			pending = pending[:j]
			if seen[pc] {
				continue
			}
			seen[pc] = true
			op := &p.Inst[pc]
			switch op.Op {
			case syntax.InstNop, syntax.InstCapture:
				pending = append(pending, op.Out)
			case syntax.InstAlt, syntax.InstAltMatch:
				pending = append(pending, op.Out, op.Arg)
			case syntax.InstFail:
			case syntax.InstMatch:
				output |= 1 << op.Arg
				accept = true
				key[pc>>3] |= 1 << (pc & 7)
			case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
				active = append(active, pc)
				key[pc>>3] |= 1 << (pc & 7)
			default:
				return 0, errors.New("ragel: unsupported ASCII DFA instruction")
			}
		}
		if !accept && len(active) == 0 {
			return DeadDFAState, nil
		}
		if id, ok := index[string(key)]; ok {
			return id, nil
		}
		if len(states) >= limit {
			return 0, errors.New("ragel: ASCII DFA state budget exceeded")
		}
		id := DFAState(len(states))
		index[string(key)] = id
		states = append(states, &asciiSubset{live: append([]uint32(nil), active...), accept: accept, output: output})
		acceptAny = acceptAny || accept
		return id, nil
	}
	pending = append(pending, uint32(p.Start))
	if _, err := intern(); err != nil {
		return nil, err
	}
	for i := 0; i < len(states); i++ {
		s := states[i]
		if prefix && s.accept {
			if i == 0 {
				return nil, errors.New("ragel: ASCII prefix DFA cannot accept empty input")
			}
			// Acceptance is terminal. Do not spend the state budget
			// exploring suffixes the scanner cannot visit.
			continue
		}
		for ch := range s.next {
			for _, pc := range s.live {
				op := &p.Inst[pc]
				if op.MatchRune(rune(ch)) {
					pending = append(pending, op.Out)
				}
			}
			to, err := intern()
			if err != nil {
				return nil, err
			}
			s.next[ch] = to
		}
	}
	if !acceptAny {
		return nil, errors.New("ragel: pattern accepts no ASCII strings")
	}
	return states, nil
}
