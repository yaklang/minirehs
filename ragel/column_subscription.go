package ragel

import "errors"

// ColumnSubscription delivers the language and action results of a single
// already delimited interval. It neither buffers nor owns the source.
// Results are borrowed until the next call on this subscription or scratch.
// Keep a single owner for the pair. Its zero value is ready for use.
type ColumnSubscription struct {
	reader flowActionReader
	plan   FlowActionPlan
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

func (a *flowActionReader) closeLanguages() {
	if a.plan.languages != nil {
		a.lang[0].finish()
		a.lang[1].finish()
		a.lane.decodedLanguages = nil
	}
}
