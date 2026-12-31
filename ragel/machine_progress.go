package ragel

const eventSlots = 16

// MachineProgress isolates framing outcomes from syntax in user text.
// Event slots count declared transition occurrences, not byte classes.
type MachineProgress struct {
	Continuation GrammarStatus
	events       [eventSlots]int
}

// CountEvent increments a bounded, compile-checked counter. It is
// independent of output subscriptions, including discarded fields.
func CountEvent(slot uint8) Op { return action(opCountEvent, uint64(slot)) }

func (m MachineProgress) Count(slot uint8) int {
	if slot >= eventSlots {
		return 0
	}
	return m.events[slot]
}

func (c *MachineCursor) Progress() MachineProgress { return c.progress }
func (c *FlowCursor) Progress() MachineProgress    { return c.machine.Progress() }

// ConfigureOptions sets only declared initial flags. Flags supplied for
// one message are forgotten on Reset. No option can be applied in flight.
func (c *MachineCursor) ConfigureOptions(bits uint64) error {
	if c.plan == nil || c.running || c.done || c.pos != c.base || bits&^c.plan.options != 0 {
		return errGrammarLifecycle
	}
	c.flags = c.flags&^c.plan.options | bits
	return nil
}
func (c *FlowCursor) ConfigureOptions(bits uint64) error { return c.machine.ConfigureOptions(bits) }
