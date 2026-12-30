package ragel

import "errors"

// ColumnSubscription delivers the language and action results of a single
// already delimited interval. It neither buffers nor owns the source.
// Results are borrowed until the next call on this subscription or scratch.
// Keep a single owner for the pair. Its zero value is ready for use.
type ColumnSubscription struct {
	sampler GramStrideReader
	reader  flowActionReader
	plan    FlowActionPlan
}

// Scan is the acquisition boundary for an independent complete interval.
// It runs the plan's language subscriptions on the same raw and decoded
// cursors as the program's action machine. The caller owns the context,
// layout and syntax settings for this interval. No partitioning, window
// selection or independent field decoder runs in this mode.
func (c *ColumnSubscription) Scan(p *Program, products *LanguagePlan, src []byte, init ContextFlag, opts StreamOptions, sc *Scratch) (ContextFlag, FlowActions, error) {
	if c == nil || p == nil || p.db != nil || len(p.machines) == 0 || sc == nil || sc.fastPolicy != 0 || products == nil || len(products.nodes) == 0 || !opts.validRoles() {
		return init, FlowActions{}, errors.New("ragel: invalid column subscription")
	}
	c.plan.prog, c.plan.languages = p, products
	a := &c.reader
	a.plan, a.owner, a.lane, a.cursor = &c.plan, p, sc, len(src)
	a.openLanguages()
	defer func() { sc.decodedLanguages = nil }()
	sc.fieldRole, sc.roleSkipSubs = 0, 0
	if opts.RoleSkipSubMachines != nil {
		sc.roleSkipSubs = opts.RoleSkipSubMachines[0]
	}
	next, err := p.scanColumn(src, init, opts, sc, regionAuto, a)
	if err != nil {
		a.plan = nil
		return init, FlowActions{}, err
	}
	a.closeLanguages()
	return next, FlowActions{a}, nil
}

func (a *flowActionReader) openLanguages() {
	a.lane.decodedLanguages = nil
	a.langRawState = langStateFull
	a.langDecState = langStateFull
	if a.plan.languages == nil {
		return
	}
	for i := range a.lang {
		if a.lang[i] == nil {
			a.lang[i] = new(languageCursor)
		}
		a.lang[i].reset(a.plan.languages)
	}
	a.lane.decodedLanguages = a.lang[TrackDecoded]
}

func (a *flowActionReader) openLanguagesDeferred() {
	a.lane.decodedLanguages = nil
	if a.plan.languages == nil {
		a.langRawState = langStateFull
		a.langDecState = langStateFull
		return
	}
	a.langRawState = langStateDeferred
	a.langDecState = langStateDeferred
}

func (a *flowActionReader) closeLanguages() {
	if a.plan.languages != nil {
		if a.langRawState == langStateFull {
			a.lang[0].finish()
		}
		if a.langDecState == langStateFull {
			a.lang[1].finish()
		}
		a.lane.decodedLanguages = nil
	}
}

// ActionColumnPlan combines the immutable declarations for one interval. The
// gram subscriber uses exactly the input spelling of the action program,
// independently of any derived tracks in Languages.
type ActionColumnPlan struct {
	languages *LanguagePlan
	grams     *GramStridePlan
}

func CompileActionColumn(languages *LanguagePlan, grams *GramStridePlan) (*ActionColumnPlan, error) {
	if languages == nil || len(languages.nodes) == 0 || grams != nil && grams.Capacity() < 1 {
		return nil, errors.New("ragel: invalid column products")
	}
	return &ActionColumnPlan{languages: languages, grams: grams}, nil
}

// Scan commits ordered keys into caller-owned storage. The prefix is valid
// only on success. A failed subscription cannot escape into the next call.
func (p *ActionColumnPlan) Scan(c *ColumnSubscription, program *Program, src []byte, init ContextFlag, opts StreamOptions, sc *Scratch, dst []uint16) (ContextFlag, FlowActions, int, error) {
	if p == nil || c == nil || p.languages == nil {
		return init, FlowActions{}, 0, errors.New("ragel: missing column plan")
	}
	if p.grams == nil {
		next, a, e := c.Scan(program, p.languages, src, init, opts, sc)
		return next, a, 0, e
	}
	c.sampler = p.grams.Start(len(src), dst)
	c.reader.stride = &c.sampler
	defer func() { c.reader.stride = nil; c.sampler.keys = nil }()
	next, a, e := c.Scan(program, p.languages, src, init, opts, sc)
	if e != nil {
		return init, FlowActions{}, 0, e
	}
	if c.sampler.status != 0 || c.sampler.consumed != len(src) {
		c.reader.plan = nil
		return init, FlowActions{}, 0, errors.New("ragel: incomplete ordered key column")
	}
	return next, a, c.sampler.written, nil
}
