package ragel

// Pure role expressions have at most one outcome per mentioned role
// plus the outcome for every other role. The table is bounded by the
// declaration, not the size of the Role namespace.
type grammarStart struct {
	other Projection
	fast  [32]Projection
	roles map[Role]Projection
}

func (a *grammarStart) forRole(role Role) Projection {
	if int(role) < len(a.fast) && a.roles == nil {
		return a.other
	}
	if int(role) < len(a.fast) {
		return a.fast[role]
	}
	if a.roles != nil {
		if active, ok := a.roles[role]; ok {
			return active
		}
	}
	return a.other
}

// specialize works on a validated, topologically numbered DAG. It never
// speculates on the presence of a derived view, an earlier export, or a
// media reference. Each rewrite reuses a child or replaces one node.
func (p *GrammarPlan) specialize() {
	var remap [maxGrammarNodes]uint8
	var total, byRole [maxGrammarNodes]bool
	intern := make(map[grammarOp]uint8, len(p.nodes))
	nodes := p.nodes[:0]
	for i, op := range p.nodes {
		definite, early := false, false
		switch op.op {
		case condFalse, condTrue, condRole:
			definite, early = true, true
		case condWord, condClass, condBound:
			definite = true
		case condChoice:
			c, y, n := remap[op.cond], remap[op.yes], remap[op.no]
			switch nodes[c].op {
			case condTrue:
				remap[i] = y
				continue
			case condFalse:
				remap[i] = n
				continue
			}
			// On entry to a selected arm the selector is necessarily
			// known. Bypass repeated tests without changing evaluation
			// of the unknown case at the outer choice.
			for nodes[y].op == condChoice && nodes[y].cond == c {
				y = nodes[y].yes
			}
			for nodes[n].op == condChoice && nodes[n].cond == c {
				n = nodes[n].no
			}
			if (nodes[y].op == condTrue || y == c) && (nodes[n].op == condFalse || n == c) {
				remap[i] = c
				continue
			}
			if y == n && total[c] {
				remap[i] = y
				continue
			}
			op.cond, op.yes, op.no = c, y, n
			definite = total[c] && total[y] && total[n]
			early = byRole[c] && byRole[y] && byRole[n]
		}
		id, ok := intern[op]
		if !ok {
			id = uint8(len(nodes))
			intern[op] = id
			nodes = append(nodes, op)
			total[id], byRole[id] = definite, early
		}
		remap[i] = id
	}
	p.nodes = nodes

	// Results and activations are unions. Coalesce equal predicates but
	// preserve the observable bit for each declaration and its export.
	var rules, triggers [maxGrammarNodes]uint64
	for _, r := range p.rules {
		rules[remap[r.node]] |= r.bit
	}
	for _, t := range p.triggers {
		triggers[remap[t.node]] |= uint64(t.enable)
	}
	p.rules, p.triggers = p.rules[:0], p.triggers[:0]
	var static []grammarActivation
	var live [maxGrammarNodes]bool
	live[0] = true // canonical false
	for i := range nodes {
		id := uint8(i)
		if rules[i] != 0 {
			p.rules = append(p.rules, grammarResult{rules[i], id})
			live[i] = true
		}
		if triggers[i] != 0 {
			t := grammarActivation{id, Projection(triggers[i])}
			if byRole[i] {
				static = append(static, t)
			} else {
				p.triggers = append(p.triggers, t)
				live[i] = true
			}
		}
	}
	if len(static) > 0 {
		p.start = p.compileStart(static)
	}

	// Root changes may have made entire subgraphs unreachable. Compact
	// both the instruction stream and the range reset by Begin.
	for i := len(nodes) - 1; i >= 0; i-- {
		if op := nodes[i]; live[i] && op.op == condChoice {
			live[op.cond], live[op.yes], live[op.no] = true, true, true
		}
	}
	out := nodes[:0]
	for i, op := range nodes {
		if live[i] {
			remap[i] = uint8(len(out))
			if op.op == condChoice {
				op.cond, op.yes, op.no = remap[op.cond], remap[op.yes], remap[op.no]
			}
			out = append(out, op)
		}
	}
	p.nodes = out
	for i, r := range p.rules {
		p.rules[i].node = remap[r.node]
	}
	for i, t := range p.triggers {
		p.triggers[i].node = remap[t.node]
	}
}

func (p *GrammarPlan) compileStart(static []grammarActivation) (a grammarStart) {
	activate := func(role Role) (active Projection) {
		e := grammarEval{plan: p, field: MachineField{FieldFacts: FieldFacts{Role: role}}}
		for _, t := range static {
			if e.eval(t.node) == matched {
				active |= t.enable
			}
		}
		return
	}
	// At most maxGrammarNodes distinct roles exist, so an unmentioned
	// uint16 role always exists. This covers negations and role zero.
	var other Role
	roles := make(map[Role]bool)
	for _, n := range p.nodes {
		if n.op == condRole {
			roles[Role(n.arg)] = true
		}
	}
	for roles[other] {
		other++
	}
	a.other = activate(other)
	for i := range a.fast {
		a.fast[i] = a.other
	}
	for role := range roles {
		if v := activate(role); v != a.other {
			if a.roles == nil {
				a.roles = make(map[Role]Projection)
			}
			a.roles[role] = v
			if int(role) < len(a.fast) {
				a.fast[role] = v
			}
		}
	}
	return
}
