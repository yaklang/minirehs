package ragel

const (
	entryPlain FlowKind = iota
	entryList
	entrySections
	entryEscaped
)
const (
	entryListName FlowPart = iota + 1
	entryListValue
	entrySectionsName
	entrySectionsValue
	entryEscapedName
	entryEscapedValue
)

func fixtureFlow(spec FlowSchema) (*FlowPlan, error) {
	roles := map[FlowPart]Role{}
	for _, b := range spec.Bindings {
		roles[b.Part] = b.Role
		if b.Role == 0 {
			roles[b.Part] = 100
		}
	}
	if r := roles[FlowContent]; r != 0 {
		spec.Sources = append(spec.Sources, FlowSource{Kind: entryPlain, Plan: MustCompileMachine(MachineSpec{
			Start: "t", States: States{"t": {Otherwise("", Take(r)), AtEnd(Emit(r))}},
		}), Bindings: []FlowPort{{Role: r, Part: FlowContent}}})
	}
	pair := func(id FlowKind, key, val FlowPart, sep, whitespace string) {
		v := roles[val]
		if v == 0 {
			return
		}
		k := roles[key]
		if k == 0 {
			k = 101
			spec.Bindings = append(spec.Bindings, FlowBinding{Part: key})
		}
		states := States{
			"key":   {On("=", "value", Link(k)), On(sep, "begin", Flush()), Otherwise("", Take(k)), AtEnd(Flush())},
			"value": {On(sep, "begin", Emit(v)), Otherwise("", Take(v)), AtEnd(Emit(v))},
		}
		states["begin"] = []Edge{On("=", "value", Link(k)), On(sep, "begin"), Otherwise("key", Take(k)), AtEnd(Flush())}
		if whitespace != "" {
			states["begin"] = append(states["begin"], On(whitespace, ""))
		}
		spec.Sources = append(spec.Sources, FlowSource{Kind: id, Plan: MustCompileMachine(MachineSpec{
			Start: "begin", States: states,
		}), Bindings: []FlowPort{{Role: k, Part: key, Next: v}, {Role: v, Part: val}}})
	}
	pair(entryList, entryListName, entryListValue, ";", " \t")
	pair(entrySections, entrySectionsName, entrySectionsValue, "&", "")
	pair(entryEscaped, entryEscapedName, entryEscapedValue, "&", "")
	return CompileFlow(spec)
}
