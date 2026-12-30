package ragel

import "errors"

// WithTerminalSelection narrows the terminal subscription for standalone
// fields. Both spellings are requested together, only for role and only
// when the raw spelling ends in a selected class. It does not change the
// lexical, structural, decoder or budget subscriptions. An independent
// flow subscriber can still demand the complete terminal results.
//
// Terminal output is absent (HasTerminal=false) outside the selection.
// Selection never certifies that a partial field is complete.
func (p *GrammarPlan) WithTerminalSelection(role Role, forms uint64) (*GrammarPlan, error) {
	if p == nil || p.terminal == nil || p.terminal.forms == nil || p.selection != nil || role == 0 || forms == 0 {
		return nil, errors.New("ragel: invalid terminal selection")
	}
	d := p.terminal.forms
	reachable := uint64(0)
	for _, out := range d.output {
		reachable |= out
	}
	if forms&^reachable != 0 {
		return nil, errors.New("ragel: terminal selection refers to an unavailable form")
	}
	child := *p
	child.selection = &terminalSelection{role: role, forms: forms, live: d.livePrefixes(forms)}
	child.selection.inactive = compileSymbolRun(p, &machineRow{}, 0, false, nil)
	return &child, nil
}

type terminalSelection struct {
	inactive *spanProgram
	role     Role
	forms    uint64
	live     []bool
}

// Walk the DFA backwards at compilation. A dead prefix has no accepting
// suffix, including the empty one. Deduplicate equivalent input columns
// per source state before recording the reverse edges.
func (d *ASCIIClassifier) livePrefixes(forms uint64) []bool {
	live := make([]bool, len(d.output))
	pre := make([][]uint16, len(live))
	seen := make([]int, len(live))
	q := make([]uint16, 0, len(live))
	for i, out := range d.output {
		if out&forms != 0 {
			live[i] = true
			q = append(q, uint16(i))
		}
		for _, to := range &d.next[i] {
			if to != 0 && seen[to] != i+1 {
				seen[to] = i + 1
				pre[to] = append(pre[to], uint16(i))
			}
		}
	}
	for j := 0; j < len(q); j++ {
		for _, i := range pre[q[j]] {
			if !live[i] {
				live[i] = true
				q = append(q, i)
			}
		}
	}
	return live
}
