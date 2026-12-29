package ragel

import "errors"

// ClosedActions is a single-owner reader for an independent, complete
// field. It checks the same action declarations as a FlowPlan using the
// closed-input kernel. It is intended for offline differential checks.
// Use FlowOutput.Actions to observe an existing stream without re-reading it.
// Do not copy the reader. Close it when finished.
type ClosedActions struct {
	plan   FlowActionPlan
	reader flowActionReader
}

// NewClosedActions selects the normal compiled kernel, or the portable
// kernel if pureGo is true. Only the action program runs. Independent
// flow observers such as Runs are unsubscribed in this view.
func (p *FlowActionPlan) NewClosedActions(pureGo bool) (*ClosedActions, error) {
	if p == nil || p.prog == nil {
		return nil, errors.New("ragel: missing action plan")
	}
	// Streaming entropy windows are deferred until the last field byte.
	o := p.options
	o.EnableWindowEntropy = p.windows != nil
	return p.prog.NewClosedActions(o, p.max, pureGo)
}

// NewClosedActions binds options for a complete field without a streaming
// partition. It supports measurements such as per-byte content frequencies
// that depend on the final length. Compiled plans referenced by options
// must be immutable. Array-valued lookup tables are copied on construction.
func (p *Program) NewClosedActions(opts StreamOptions, maxBytes int, pureGo bool) (*ClosedActions, error) {
	if p == nil || p.db != nil || len(p.machines) == 0 || maxBytes <= 0 || maxBytes > 1<<31-1 || !opts.validRoles() {
		return nil, errors.New("ragel: invalid closed action options")
	}
	forClosedInput(&opts)
	program := p
	if pureGo {
		program = program.PureGoView()
	}
	lane, err := program.NewScratch()
	if err != nil {
		return nil, err
	}
	c := &ClosedActions{}
	c.plan.prog, c.plan.max, c.plan.options = program, maxBytes, opts
	c.reader.owner, c.reader.lane = program, lane
	return c, nil
}

// HasC99Kernel reports availability for this reader, including the
// requested backend override. Individual transitions may still run in Go.
func (c *ClosedActions) HasC99Kernel() bool {
	return c != nil && c.reader.owner != nil && c.reader.owner.HasC99Kernel()
}

// Scan runs one complete field and lends its results to visit. Empty
// fields are allowed. Over-limit inputs never publish a partial result.
// Do not retain a borrowed handle or access it on another goroutine.
func (c *ClosedActions) Scan(input []byte, visit func(FlowActions)) error {
	_, err := c.ScanFrom(input, 0, visit)
	return err
}

// ScanFrom accepts the context at the left edge and returns the one
// committed by this field. A failed scan does not advance the context.
func (c *ClosedActions) ScanFrom(input []byte, start ContextFlag, visit func(FlowActions)) (ContextFlag, error) {
	if c == nil || c.reader.lane == nil || c.reader.plan != nil || visit == nil {
		return start, errors.New("ragel: invalid closed action delivery")
	}
	if len(input) > c.plan.max {
		return start, errors.New("ragel: closed action field exceeds plan limit")
	}
	end, err := c.reader.owner.ScanStream(input, start, c.plan.options, c.reader.lane)
	if err != nil {
		return start, err
	}
	c.reader.plan = &c.plan
	defer func() { c.reader.plan = nil }()
	visit(FlowActions{state: &c.reader})
	return end, nil
}

// ScanBatch compares up to eight independent fields under the same
// initial context. It uses the batch kernel and delivers results in input
// order. Temporary lanes are released on return, including during panic.
// This diagnostic operation does not carry context between fields.
func (c *ClosedActions) ScanBatch(inputs [][]byte, start ContextFlag, visit func(int, FlowActions)) error {
	if c == nil || c.reader.lane == nil || c.reader.plan != nil || visit == nil || len(inputs) == 0 || len(inputs) > 8 {
		return errors.New("ragel: invalid closed action batch")
	}
	for _, input := range inputs {
		if len(input) > c.plan.max {
			return errors.New("ragel: closed action field exceeds plan limit")
		}
	}
	var lanes [8]*Scratch
	lanes[0] = c.reader.lane
	for i := 1; i < len(inputs); i++ {
		lane, err := c.reader.owner.NewScratch()
		if err != nil {
			return err
		}
		lanes[i] = lane
		defer lane.Close()
	}
	if err := c.reader.owner.ScanStreamBatch(inputs, start, c.plan.options, lanes[:len(inputs)]); err != nil {
		return err
	}
	c.reader.plan = &c.plan
	defer func() { c.reader.plan = nil }()
	for i := range inputs {
		c.deliverLane(i, lanes[i], visit)
	}
	return nil
}

// Distinct readers keep a handle borrowed from an earlier lane invalid
// during every later callback, including when delivery is interrupted.
func (c *ClosedActions) deliverLane(i int, lane *Scratch, visit func(int, FlowActions)) {
	r := flowActionReader{owner: c.reader.owner, plan: &c.plan, lane: lane}
	defer func() { r.plan = nil }()
	visit(i, FlowActions{state: &r})
}

// Close releases scanner resources. Closing during delivery is invalid.
func (c *ClosedActions) Close() error {
	if c == nil || c.reader.lane == nil {
		return nil
	}
	if c.reader.plan != nil {
		return errors.New("ragel: action delivery in progress")
	}
	err := c.reader.lane.Close()
	*c = ClosedActions{}
	return err
}

// DerivedViews contains detached copies of the transformations produced
// for a closed input. An inactive or empty transformation has zero bytes.
// Use Statistics on the accompanying actions to check track availability.
type DerivedViews struct {
	Normalized, Base64 []byte
}

// ScanDerived delivers the same actions as Scan and copies the materialized
// transformations for offline verification. It never requests another pass
// or builds a missing view. Only the actions expire when visit returns.
func (c *ClosedActions) ScanDerived(input []byte, visit func(FlowActions, DerivedViews)) error {
	if visit == nil {
		return errors.New("ragel: missing derived action delivery")
	}
	return c.Scan(input, func(a FlowActions) {
		lane := a.state.lane
		visit(a, DerivedViews{
			Normalized: append([]byte(nil), lane.NormBytes()...),
			Base64:     append([]byte(nil), lane.B64Bytes()...),
		})
	})
}

// Array options frequently come from a caller's reusable builder.
func forClosedInput(opts *StreamOptions) {
	if opts.RoleLUT != nil {
		x := *opts.RoleLUT
		opts.RoleLUT = &x
	}
	if opts.RoleSkipSubMachines != nil {
		x := *opts.RoleSkipSubMachines
		opts.RoleSkipSubMachines = &x
	}
	if opts.FastIdentVetoMasks != nil {
		x := *opts.FastIdentVetoMasks
		opts.FastIdentVetoMasks = &x
	}
	if opts.FastPrefix4Veto != nil {
		x := *opts.FastPrefix4Veto
		opts.FastPrefix4Veto = &x
	}
	if opts.ZeroSignalRejectFlags != nil {
		x := *opts.ZeroSignalRejectFlags
		opts.ZeroSignalRejectFlags = &x
	}
	if opts.NarrowingMask != nil {
		x := *opts.NarrowingMask
		opts.NarrowingMask = &x
	}
}

// FromProgram checks the identity of the immutable machine table before
// applying numeric action IDs. A PureGoView shares the same declaration.
func (a FlowActions) FromProgram(p *Program) bool {
	if a.Status() != 0 || a.state.partitioned || p == nil || len(p.machines) == 0 {
		return false
	}
	owner := a.state.owner
	return owner != nil && len(owner.machines) == len(p.machines) && &owner.machines[0] == &p.machines[0]
}

// ContentStats copies the optional detailed measurements of a delivered field.
func (a FlowActions) ContentStats() (ContentStats, bool) {
	if a.Status() == 0 && !a.state.partitioned {
		if c := a.state.lane.ContentStats(); c != nil {
			return *c, true
		}
	}
	return ContentStats{}, false
}

// ContentHistogram copies a completed track's full-width byte frequencies.
// A missing track or an expired delivery leaves dst unchanged.
func (a FlowActions) ContentHistogram(track TrackKind, dst *[256]uint32) bool {
	if dst == nil || a.Status() != 0 || a.state.partitioned {
		return false
	}
	h := a.state.lane.ContentHistogram(track)
	if h == nil {
		return false
	}
	*dst = *h
	return true
}
