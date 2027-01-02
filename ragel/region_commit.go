package ragel

// RegionCommit receives an ordered ticket for a result that is already
// complete. A ticket carries no lane and has no access to either view.
type RegionCommit func(index int)

// SetCommit installs the ticket destination for this sequence. It is
// independent of ordinary field output and released at Finish or abort.
func (s *RegionScanner) SetCommit(fn RegionCommit) error {
	if !s.active() || s.stats.Seen != 0 || s.outputs != nil && s.outputs.commit != nil {
		return errRegionState
	}
	if fn == nil {
		return errRegionConfig
	}
	if s.outputs == nil {
		s.outputs = new(regionDelivery)
	}
	s.outputs.commit = fn
	return nil
}

// PushCommitted retains the order of results mixed with in-flight scans.
// It counts one logical region, consumes no byte budget, and can never
// enter a raw visitor, resolver, octet projection or output receiver.
// As with Push, a rejected submission receives no notification.
func (s *RegionScanner) PushCommitted(index int) (bool, error) {
	d := s.outputs
	if !s.active() || d == nil || d.commit == nil || d.next.active || s.nextReduction.plan != nil {
		return false, errRegionState
	}
	d.next = outputBinding{active: true, commitOnly: true}
	return s.push(index, nil, regionAuto)
}
