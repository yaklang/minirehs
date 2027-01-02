package ragel

import (
	"errors"
	"math/bits"
)

// SearchFlag subscribes one flag to an unanchored regular language.
// Matches can overlap. A non-ASCII byte terminates the current ASCII
// token and admits a new start at the next position.
type SearchFlag struct {
	Flag    FlagID
	Pattern string
}

// ObserveSearch compiles a union of independent observations to one
// transition table. Acceptance publishes all matching outputs without
// consuming a separate DFA handle for each subscriber.
func (b *Builder) ObserveSearch(name string, terms []SearchFlag, budget int) error {
	if b == nil || len(terms) == 0 || len(terms) > 64 || len(b.parallelDFAs) >= MaxParallelDFAs {
		return errors.New("ragel: invalid search subscription")
	}
	expr := make([]string, len(terms))
	for i, t := range terms {
		if int(t.Flag) >= b.numFlags || t.Pattern == "" {
			return errors.New("ragel: invalid search output")
		}
		expr[i] = "(?s:.*)(?:" + t.Pattern + ")"
	}
	states, err := classifierSubsets(expr, budget)
	if err != nil {
		return err
	}
	if len(states) == 0 || states[0].accept {
		return errors.New("ragel: search pattern accepts empty input")
	}
	effects := make([][]DFAEffect, len(states))
	for i, st := range states {
		for m := st.output; m != 0; m &= m - 1 {
			effects[i] = append(effects[i], EffectSetFlag(terms[bits.TrailingZeros64(m)].Flag))
		}
	}
	b.DefineParallelDFA(name, true, func(d *ParallelDFABuilder) {
		for i := 1; i < len(states); i++ {
			d.NewState("")
		}
		for i, st := range states {
			for x, j := range st.next {
				if j != DeadDFAState {
					d.OnByte(DFAState(i), byte(x), j, effects[j]...)
				}
			}
			d.OnDefault(DFAState(i), d.Start())
		}
	})
	return nil
}
