package ragel

// Scan projects a contiguous entity while driving an existing raw Program
// over exactly the same sample. The program may have lookaround and match
// actions, so these retain the original, bounded view for the duration of
// this call. The response cursor and the program advance together. The
// raw program's flags, slots and registers remain in its own Scratch.
//
// Use a standalone Scratch from program.NewScratch. ResponseReader.Feed
// works on independent fragments. ResponseProgramReader also drives a
// prefix-local program if the caller already has a growing source view.
// For both program APIs offset zero is the beginning of this entity.
func (p *ResponsePlan) Scan(src []byte, declared Class, keys []ResponseKey, program *Program, sc *Scratch) (ResponseFacts, error) {
	var x ResponseProgramReader
	// Do not store the borrowed output alongside program references.
	if err := x.init(p, declared, nil, program, sc); err != nil {
		return ResponseFacts{}, err
	}
	x.advance(src, keys, true)
	return x.r.f, nil
}

// ResponseProgramReader consumes only the newly available bytes of a
// growing caller-owned view. The original prefix remains accessible to
// the existing program for exact spellings, offsets and match actions.
// Neither the reader nor the scratch retains a source slice between calls.
type ResponseProgramReader struct {
	r                       ResponseReader
	program                 *Program
	sc                      *Scratch
	loop                    scanLoopVars
	started, simple, native bool
}

func (x *ResponseProgramReader) init(p *ResponsePlan, declared Class, keys []ResponseKey, program *Program, sc *Scratch) error {
	if program == nil || len(program.machines) == 0 || sc == nil || sc.regionLane || sc.rawTrack.lexer.limit != 0 {
		return errGrammarLifecycle
	}
	if err := x.r.Reset(p, 0, declared, keys); err != nil {
		return err
	}
	x.program, x.sc, x.started = program, sc, false
	x.simple = program.rawACMachine(StreamOptions{SkipLegacyMaterialize: true})
	return nil
}

// Reset borrows keys and a standalone scratch for a prefix-local raw
// program. Actions must only inspect bytes through their match end. A
// program with guards, boundary assertions or independent starters needs
// the complete view supplied to ResponsePlan.Scan instead.
func (x *ResponseProgramReader) Reset(p *ResponsePlan, declared Class, keys []ResponseKey, program *Program, sc *Scratch) error {
	if program == nil || !program.rawACMachine(StreamOptions{}) {
		return errGrammarLifecycle
	}
	m := &program.machines[0]
	for _, binds := range m.localPatBinds {
		for i := range binds {
			if len(binds[i].guards) != 0 {
				return errGrammarLifecycle
			}
		}
	}
	for i := range m.glushkovs {
		if m.glushkovs[i].hasZW {
			return errGrammarLifecycle
		}
	}
	return x.init(p, declared, keys, program, sc)
}

// FeedPrefix accepts the unchanged prefix followed by any newly arrived
// bytes. Storage may change between calls. Bytes beyond SampleBytes are
// ignored. Set final once to commit the last line and run EOF actions.
func (x *ResponseProgramReader) FeedPrefix(src []byte, final bool) (ResponseFacts, error) {
	if x.r.p == nil || x.r.done {
		return ResponseFacts{}, errGrammarLifecycle
	}
	if len(src) < x.r.f.End {
		return ResponseFacts{}, errGrammarOffset
	}
	x.advance(src, x.r.keys, final)
	return x.r.Facts(), nil
}

func (x *ResponseProgramReader) advance(src []byte, keys []ResponseKey, final bool) {
	r, program, sc, loop := &x.r, x.program, x.sc, &x.loop
	p := r.p
	if len(src) > p.sample {
		src = src[:p.sample]
		r.f.Status |= Overflow
	}
	src = src[:len(src):len(src)]
	opts := StreamOptions{SkipLegacyMaterialize: true}
	if !x.started {
		program.prepareScanStream(src, 0, &opts, sc, loop, false, regionAuto)
		x.started, x.native = true, x.simple && loop.useC99 && len(src) >= 256
	} else {
		// Raw-only scans have no decoder, window or derived-track lengths.
		loop.n, sc.Stats.BytesTotal = len(src), len(src)
	}
	tr := &sc.rawTrack
	for r.f.End < len(src) {
		i := r.f.End
		if x.native && i-r.f.TrimStart >= p.width && loop.rawTrimAcc.firstNonWS >= 0 &&
			(!r.keyActive || r.f.Keys == len(keys)) {
			// One bounded native batch. On an output or a dense block,
			// continue in the common cursor at the first unconsumed byte.
			x.native = false
			if len(src)-i >= 256 && len(tr.runners) == 0 {
				r.nativeRun(src, keys, program, sc, loop)
				continue
			}
		}
		c := src[i]
		r.observeRaw(c, keys, loop, sc)
		if !x.simple || len(tr.runners) != 0 {
			program.stepTrackByte(sc, tr, TrackRaw, src, src, i)
			continue
		}
		ac := &program.machines[0].ac
		next := ac.trans16[tr.acState*ac.stride+int(ac.alphaMap[c])]
		tr.acState = int(next & 0x7fff)
		if next >= 0x8000 {
			program.responseOutput(src, i, sc)
		}
	}
	if final {
		r.finish()
		// Start at the consumed end. Only EOF effects remain.
		program.finishAndTailScanStream(src, len(src), 0, &opts, sc, loop)
	}
	sc.actx = ActionCtx{}
}

func (r *ResponseReader) observeRaw(c byte, keys []ResponseKey, loop *scanLoopVars, sc *Scratch) {
	loop.rawTrimAcc.step(r.f.End, c)
	if loop.needQB {
		sc.updateQuoteBracket(c)
	}
	r.push(c, keys)
}

func (p *Program) responseOutput(src []byte, i int, sc *Scratch) {
	var zw uint8
	var hasZW bool
	if p.fireACOutputs(sc, &sc.rawTrack, TrackRaw, src, src, &p.machines[0], i, &zw, &hasZW) {
		p.stepTrackByteSlow(sc, &sc.rawTrack, TrackRaw, src, src, i, 1)
	}
}
