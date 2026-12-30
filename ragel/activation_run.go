package ragel

const activationPrefixSize = 24

// Activate runs one DFA over the projection's own field. A nil decoder
// selects an existing byte track (raw or normalized). The logical path
// changes tokenization only, retaining physical offsets and literal
// identifier facts in the same pass. An incompatible or stale binding is
// reported to the caller, never treated as an empty match.
func (words *LexemeField) Activate(p *ActivationPlan, decoder *SymbolPlan, hitsOut *[]ActivationHit) (uint32, bool) {
	if !words.live() || words.owner != nil || p == nil || p.source != words.p || words.next != words.base ||
		decoder != nil && words.mapping != nil {
		return 0, false
	}
	if words.keys.plan != nil && !words.keys.ready {
		return words.activateKeys(p, decoder, hitsOut)
	}
	return words.activate(p, decoder, hitsOut, nil)
}

// activate supplies standalone bytes to the same incremental token sink
// used by subscribed streams. Diagnostics have a separate bounded sink.
func (words *LexemeField) activate(p *ActivationPlan, decoder *SymbolPlan, hitsOut *[]ActivationHit, keys *JSONKeyReader) (uint32, bool) {
	var trace activationTrace
	var events *activationTrace
	if hitsOut != nil {
		events = &trace
	}
	var spans activationSpans
	var physical *activationSpans
	if words.buf != nil {
		physical = &spans
	}
	var x activationLexer
	x.reset(p, decoder != nil, nil, nil)
	// Keep the optional buffers local to this independent invocation.
	x.trace = events
	x.spans = physical
	if decoder == nil {
		x.aligned = words.mapping != nil
		for i, c := range words.src {
			if x.aligned {
				from, to, ok := words.mapping.TrackRawRange(TrackDecoded, i, i+1)
				x.original = 0
				if ok && to == from+1 && uint(from) < uint(len(words.origin)) {
					x.original = words.origin[from]
				}
			}
			if keys != nil {
				keys.push(c)
			}
			x.push(Symbol{Start: i, End: i + 1, SymbolValue: SymbolValue{Byte: c}})
		}
	} else {
		cur := decoder.Read(words.src)
		for cur.pos < len(words.src) {
			s := cur.Next()
			if keys != nil && !keys.done() {
				if s.Source == SymbolRaw && s.End == s.Start+1 && s.Class == ActivationASCII {
					keys.push(s.Byte)
				} else {
					keys.Feed(words.src[s.Start:s.End])
				}
			}
			x.push(s)
		}
	}
	result := x.seal(len(words.src))
	if physical != nil {
		words.acceptSpans(physical)
	}
	if events != nil {
		events.appendTo(hitsOut)
	}
	return result, true
}

func (f *LexemeField) acceptSpans(s *activationSpans) {
	if f.work != nil {
		f.work.Overflow += s.discarded
		f.work.LogicalOnly += s.logical
	}
	for j := 0; j < s.n; j++ {
		v := s.buf.spans[j]
		if v.kind == spanWord && f.runs.a != nil && f.work != nil {
			f.work.IndexedBytes += countIndexedBytes(f.runs, &f.run, &v)
		}
		v.start += f.base
		v.end += f.base
		f.put(v)
	}
}
