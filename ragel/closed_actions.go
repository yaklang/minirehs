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
	program := p.prog
	if pureGo {
		program = program.PureGoView()
	}
	lane, err := program.NewScratch()
	if err != nil {
		return nil, err
	}
	c := &ClosedActions{}
	// Streaming entropy windows are deferred. The complete-input kernel
	// selects its stride from the final length before scanning.
	c.plan.prog, c.plan.max, c.plan.options = program, p.max, p.options
	c.plan.options.EnableWindowEntropy = p.windows != nil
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
