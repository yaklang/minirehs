package ragel

// ActionScalars borrows the committed scalar outputs only. In particular,
// there is no reference to a track runtime, lexer or input buffer.
type ActionScalars struct{ tracks [3]*actionCells }

// Scalars selects flags, registers and slots. Use Freeze to retain them
// beyond the current field, or consume them in place without copying.
func (a ActionFacts) Scalars() (v ActionScalars) {
	for i, t := range a.tracks {
		if t != nil {
			v.tracks[i] = &t.actionCells
		}
	}
	return
}

func (a *ActionScalars) track(t TrackKind) *actionCells {
	if t > TrackBase64 {
		return nil
	}
	return a.tracks[t]
}

// ScalarSnapshot is an owned, pointer-free copy of published cells.
// Unavailable tracks stay absent. Pending and unfenced cells are not
// published through this projection.
type ScalarSnapshot struct {
	lanes   [3]actionCells
	present uint8
}

func (a ActionScalars) Freeze() (o ScalarSnapshot) {
	for i, t := range a.tracks {
		if t != nil {
			o.present |= 1 << i
			o.lanes[i] = actionCells{flags: t.flags, slots: t.slots, regs: t.regs}
		}
	}
	return
}
func (o *ScalarSnapshot) Scalars() (a ActionScalars) {
	if o != nil {
		for i := range a.tracks {
			if o.present&(1<<i) != 0 {
				a.tracks[i] = &o.lanes[i]
			}
		}
	}
	return
}

// Available distinguishes a missing track from a committed zero value.
func (a *ActionScalars) Available(t TrackKind) bool { return a.track(t) != nil }

func (a *ActionScalars) Flag(t TrackKind, f FlagID) bool {
	r := a.track(t)
	return r != nil && f>>6 < FlagWords && r.flags[f>>6]&(uint64(1)<<(f&63)) != 0
}

// VisibleFlag combines a raw flag with its optionally selected normalized
// counterpart. A secondary transfer must opt into AnyFlag explicitly.
func (a *ActionScalars) VisibleFlag(decoded bool, f FlagID) bool {
	return a.Flag(TrackRaw, f) || decoded && a.Flag(TrackDecoded, f)
}

func (a *ActionScalars) AnyFlag(f FlagID) bool {
	if f>>6 >= FlagWords {
		return false
	}
	var bits uint64
	for _, r := range a.tracks {
		if r != nil {
			bits |= r.flags[f>>6]
		}
	}
	return bits&(uint64(1)<<(f&63)) != 0
}

func (a *ActionScalars) Intersects(t TrackKind, m *[FlagWords]uint64) bool {
	r := a.track(t)
	if r == nil || m == nil {
		return false
	}
	for i, v := range m {
		if r.flags[i]&v != 0 {
			return true
		}
	}
	return false
}

func (a *ActionScalars) Register(t TrackKind, k RegID) int32 {
	if r := a.track(t); r != nil && int(k) < MaxRegs {
		return r.regs[k]
	}
	return 0
}

func (a *ActionScalars) Slot(t TrackKind, k SlotID) int32 {
	if r := a.track(t); r != nil && int(k) < MaxSlots {
		return r.slots[k]
	}
	return 0
}
