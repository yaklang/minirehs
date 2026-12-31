package ragel

import "errors"

// FlowKind is an application-defined entry point. A FlowSource connects a
// compiled framer to consumers. Only the framer ever advances the cursor.
type FlowKind uint8
type FlowSource struct {
	// Trailing is used only for explicitly isolated messages.
	Trailing     *LeadingPlan
	Extent       *ExtentPlan
	Envelope     EnvelopeBinding
	Kind         FlowKind
	Plan         *MachinePlan
	Bindings     []FlowPort
	MaxNameBytes int
}

// A FlowPort binds a framing role to one projection. Next is the role of
// a linked value, if any. An optional list reducer observes the same bytes
// and assignment as the framer, without looking for another delimiter.
// Properties selects an exact value dictionary from a committed key.
type FlowPort struct {
	// Segments selects a separate grammar scope for path elements. The
	// compiler binds its text role from an existing non-recursive route.
	Segments *PathColumns
	// KeyAlias allows an alternate spelling to define the same key role only
	// when both productions map to the same field part.
	KeyAlias bool
	// ScopedBy links a field to the latest key in the enclosing scope.
	// A key names its own role. Children inherit that binding and can
	// shadow it locally. Leaving a scope restores the enclosing identity.
	ScopedBy Role
	// Inherit assigns a child the most recently committed property identity
	// of this source role. It never changes the physical field identity.
	Inherit Role
	Role    Role
	Part    FlowPart
	Next    Role
	List    *ListProgram
	// JoinMatched retains the key production across its delimiter and
	// the linked value when the key dictionary selects a whole member.
	// The production retains its key plan, identity and source start.
	JoinMatched bool
	// Suffix is an optional physical-key acceptance grammar. It applies
	// only on a closed link explicitly deferred by the machine.
	Suffix *ColumnSuffix
	// ReferenceNames exposes a stable one-based identity for each exact
	// nonempty name committed by this list, for the lifetime of the message.
	ReferenceNames bool
	// Resolved subscribes the existing selected spelling to a locator grammar.
	// The subscription does not introduce a new view or resolve names remotely.
	Resolved   *ReferencePlan
	Properties *PropertyProgram
	// Series attaches a compiled value projection to this physical role.
	// Its rules can depend on the preceding property identity.
	Series *SeriesPlan
	// SelectSeries restricts the subscription to committed keys with at
	// least one of the given spelling forms. Zero leaves it unconditional.
	SelectSeries uint64
	// SeriesIf requires all the indicated flags at the field opening.
	SeriesIf uint64
}

type flowSource struct {
	trailing    *LeadingPlan
	hasSegments bool
	extent      *ExtentPlan
	envelope    EnvelopeBinding
	plainTail   bool
	plainKey    bool
	linkedTail  *ListProgram
	plan        *MachinePlan
	ports       []FlowPort
	maxNames    int
}

// A role without a binding would silently discard facts. Reject the
// complete machine at compile time, including its recovery transitions.
func (p *FlowPlan) bindSources(inputs []FlowSource, seen [flowParts]bool) error {
	for _, src := range inputs {
		if src.Plan == nil || src.Plan.start == 0 || src.Trailing != nil && src.Trailing.token == nil || !src.Envelope.valid(src.Plan) || src.MaxNameBytes < 0 || src.MaxNameBytes > maxFlowNames {
			return errors.New("ragel: invalid projection source")
		}
		for len(p.sources) <= int(src.Kind) {
			p.sources = append(p.sources, nil)
		}
		if p.sources[src.Kind] != nil {
			return errors.New("ragel: duplicate projection source")
		}
		plan, err := p.bindGrammar(src.Plan, src.Bindings)
		if err != nil {
			return err
		}
		s := &flowSource{plan: plan, trailing: src.Trailing, extent: src.Extent, envelope: src.Envelope, maxNames: src.MaxNameBytes}
		if s.maxNames == 0 {
			s.maxNames = maxFlowNames
		}
		lists := 0
		for _, port := range src.Bindings {
			if port.Role == 0 || port.Part >= flowParts || !seen[port.Part] ||
				port.ReferenceNames && (port.List == nil || port.JoinMatched) ||
				port.Resolved != nil && (!p.fields[port.Part].effective || p.fields[port.Part].actions == nil || port.Resolved.host == nil) ||
				port.JoinMatched && (port.List == nil || port.Series != nil || port.ScopedBy != 0) ||
				port.List != nil && (port.Next == 0 || port.List.fields == nil || port.Properties != nil) ||
				port.Properties != nil && (port.Next == 0 || port.Properties.plan == nil) {
				return errors.New("ragel: invalid flow port")
			}
			if a := port.Suffix; a != nil {
				if port.Next == 0 || port.List != nil || port.Properties != nil || port.ScopedBy != 0 || !a.valid() {
					return errors.New("ragel: invalid column suffix")
				}
				spec := *a
				spec.Require = append([][4]uint64(nil), a.Require...)
				port.Suffix = &spec
			}
			if d := port.Segments; d != nil {
				if d.Grammar == nil || d.Role == 0 || d.Part >= flowParts || !seen[d.Part] || d.Part == port.Part || port.Series == nil || d.Join && (d.Tail == 0 || d.Tail > 64) {
					return errors.New("ragel: invalid path subscriber")
				}
				sub := &p.fields[d.Part]
				if sub.effective || sub.stride != nil {
					return errors.New("ragel: component needs a physical route of unknown length")
				}
				enabled := false
				for _, rule := range port.Series.rules {
					if rule.Path != nil {
						enabled = true
					}
				}
				if !enabled {
					return errors.New("ragel: missing path production")
				}
				spec := *d
				port.Segments = &spec
				s.hasSegments = true
			}
			if port.List != nil {
				g := port.List
				if g.members == nil {
					s.plainKey = true
					for b := range 128 {
						if grammarIdent(byte(b)) && g.fields.table[b]&(listAssign|listTrim) != 0 {
							s.plainKey = false
							break
						}
					}
				}
				// The source owns at most one list. A simple linked value
				// uses its parent cursor's byte mask, without another
				// name/assignment/member interpreter on each symbol.
				if g.members == nil && g.extra == nil && (g.fields.formLimit == 0 || g.fields.limit > 0 && g.fields.limit <= g.fields.formLimit) {
					s.linkedTail = g
					// The shared span consumes only ASCII identifier symbols.
					// Prove once that none can trim the item's last byte or
					// change the quote boundary at the right edge.
					s.plainTail = true
					for b := range 128 {
						if grammarIdent(byte(b)) && g.fields.table[b]&(listTrim|listQuote) != 0 {
							s.plainTail = false
							break
						}
					}
				}
				lists++
			}
			if lists > 1 {
				return errors.New("ragel: multiple ledgers in one projection source")
			}
			if int(port.Role) >= len(s.ports) {
				s.ports = append(s.ports, make([]FlowPort, int(port.Role)+1-len(s.ports))...)
			}
			if s.ports[port.Role].Role != 0 {
				return errors.New("ragel: duplicate flow port")
			}
			// A standalone child and a framed consumer can request the same
			// projection. Resolve it here so one fold owns each input symbol.
			if g := plan.program(port.Role); g != nil && g.terminal != nil {
				field, t := &p.fields[port.Part], g.terminal
				if field.distribution != nil || field.forms != nil && field.forms != t.forms || field.word != nil && field.word != t.word || field.rollup != nil && field.rollup != t.rollup {
					return errors.New("ragel: conflicting terminal declarations")
				}
				field.forms, field.word, field.rollup = t.forms, t.word, t.rollup
				field.emptyFold = field.phrase == nil && field.forms == nil && field.word == nil && field.exact == nil && field.rollup == nil && field.distribution == nil
				field.plain = field.emptyFold && !field.effective && field.actions == nil && field.grams == nil && field.stride == nil
			}
			s.ports[port.Role] = port
		}
		valid := func(r Role) bool { return r != 0 && int(r) < len(s.ports) && s.ports[r].Role != 0 }
		for _, port := range src.Bindings {
			if key := port.ScopedBy; key != 0 && (!valid(key) || s.ports[key].ScopedBy != key || port.Next != 0 || port.Inherit != 0) {
				return errors.New("ragel: invalid scope key reference")
			}
			if port.SeriesIf != 0 && port.Series == nil {
				return errors.New("ragel: missing conditional series")
			}
			if port.SelectSeries != 0 && (port.Series == nil || port.ScopedBy == 0 || port.Role == port.ScopedBy || port.KeyAlias || s.ports[port.ScopedBy].Series == nil) {
				return errors.New("ragel: missing selected series or scope key")
			}
			if port.KeyAlias && (port.ScopedBy == 0 || port.Role == port.ScopedBy || s.ports[port.ScopedBy].Part != port.Part) {
				return errors.New("ragel: invalid alternate scope key")
			}
			if port.Inherit != 0 && (!valid(port.Inherit) || s.ports[port.Inherit].Properties == nil || port.Inherit == port.Role) {
				return errors.New("ragel: invalid property reference")
			}
			if port.Next != 0 && (!valid(port.Next) || s.ports[port.Next].Next != 0) {
				return errors.New("ragel: invalid linked role")
			}
			if port.Next != 0 && p.fields[s.ports[port.Next].Part].exact != nil && (port.Properties != nil || port.List != nil && port.List.values != nil) {
				return errors.New("ragel: duplicate dictionary on linked role")
			}
		}
		for _, e := range src.Plan.edges {
			if e.take != 0 && !valid(e.take) {
				return errors.New("ragel: unbound source role")
			}
			for _, op := range e.ops {
				switch op.kind {
				case opTake, opEmit, opLink, opPad, opDelimited:
					role := Role(op.arg)
					if !valid(role) || op.kind == opLink && s.ports[role].Next == 0 {
						return errors.New("ragel: invalid projection link")
					}
				}
			}
		}
		p.sources[src.Kind] = s
	}
	// A terminal bound by one source is shared by all ports on that part.
	// Specialize exactly once, after every source has declared its needs.
	for _, s := range p.sources {
		if s == nil {
			continue
		}
		specialized := *s.plan
		specialized.edges = append([]machineEdge(nil), s.plan.edges...)
		specialized.compileProbes(s.ports, &p.fields)
		if g := s.linkedTail; g != nil {
			for _, port := range s.ports {
				if port.List == g {
					specialized.compileTailEdges(port.Next, g)
				}
			}
		}
		s.plan = &specialized
	}
	return nil
}

// FlowSink receives borrowed projections synchronously. The output exposes
// neither the source bytes nor a seek operation.
type FlowSink interface{ CommitField(FlowOutput) }

// Item is present only on the last component of a subscribed group. A bare
// first component closes its own group. The interval is absolute, nested
// offsets are relative to the group.
func (o FlowOutput) Item() (ListEvent, bool) {
	var v ListEvent
	ok := o.CopyItem(&v)
	return v, ok
}

// CopyItem copies the current list event directly into subscriber storage.
// For unrelated fields it returns false and leaves dst untouched.
func (o FlowOutput) CopyItem(dst *ListEvent) bool {
	if dst == nil || o.field == nil || o.field.item == nil {
		return false
	}
	*dst = *o.field.item
	return true
}

// compileTailEdges proves that every edge in a pure take loop has
// exactly the same final list effect once the value-specific readers
// have stopped. The field grammar itself still consumes every symbol.
func (p *MachinePlan) compileTailEdges(role Role, g *ListProgram) {
	for i := range p.edges {
		e := &p.edges[i]
		if e.take != role || int(e.next) >= len(p.rows) {
			continue
		}
		row := &p.rows[e.next]
		allowed := false
		for c, id := range row.table {
			if int(id) != i {
				continue
			}
			if g.fields.table[c]&(listTrim|listQuote) != 0 {
				allowed = false
				break
			}
			allowed = true
		}
		e.touchTail = allowed
	}
}
