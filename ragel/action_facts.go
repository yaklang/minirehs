package ragel

// ActionFacts borrows only completed track outputs. It cannot access a
// spelling, mutate the lane, or run a machine. Keep the values of any
// selected actions, never this handle, after the receiver returns or
// before starting another standalone input. Track indices are explicit
// so that callers cannot mistake a missing decoded action for a raw one.
type ActionFacts struct {
	tracks [3]*trackRuntime
}

// Actions grants access only to a fully delivered region.
func (o RegionOutput) Actions() ActionFacts {
	if o.Length(TrackRaw) == 0 || o.width != o.lane.Stats.BytesTotal {
		return ActionFacts{}
	}
	return o.lane.Actions()
}

// Actions is the synchronous counterpart for an already completed stream.
// A certified lane has no published per-track values.
func (sc *Scratch) Actions() (a ActionFacts) {
	if sc == nil || sc.Stats.ZeroSignalCertified {
		return
	}
	a.tracks[TrackRaw] = &sc.rawTrack
	if sc.Stats.HasDecoded {
		a.tracks[TrackDecoded] = sc.decTrack.trackRuntime
	}
	if sc.Stats.B64Len > 0 {
		a.tracks[TrackBase64] = sc.b64Track.trackRuntime
	}
	return
}

func (a *ActionFacts) track(t TrackKind) *trackRuntime {
	if t > TrackBase64 {
		return nil
	}
	return a.tracks[t]
}

// Available distinguishes a missing track from a committed zero value.
func (a *ActionFacts) Available(t TrackKind) bool { return a.track(t) != nil }

func (a *ActionFacts) Flag(t TrackKind, f FlagID) bool {
	r := a.track(t)
	return r != nil && f>>6 < FlagWords && r.flags[f>>6]&(uint64(1)<<(f&63)) != 0
}

// VisibleFlag combines a raw flag with its optionally selected normalized
// counterpart. A secondary transfer must opt into AnyFlag explicitly.
func (a *ActionFacts) VisibleFlag(decoded bool, f FlagID) bool {
	return a.Flag(TrackRaw, f) || decoded && a.Flag(TrackDecoded, f)
}

func (a *ActionFacts) AnyFlag(f FlagID) bool {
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

func (a *ActionFacts) Intersects(t TrackKind, m *[FlagWords]uint64) bool {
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

func (a *ActionFacts) Register(t TrackKind, k RegID) int32 {
	if r := a.track(t); r != nil && int(k) < MaxRegs {
		return r.regs[k]
	}
	return 0
}

func (a *ActionFacts) Slot(t TrackKind, k SlotID) int32 {
	if r := a.track(t); r != nil && int(k) < MaxSlots {
		return r.slots[k]
	}
	return 0
}

// ObservationFlag reserves one passive output for a declarative action.
// This flag can be selected explicitly but cannot alter the decision
// mask, including when the subscriber tests an inverted flag set.
func (b *Builder) ObservationFlag() FlagID {
	base, shift, ok := b.packFacts(1)
	if !ok {
		panic("ragel: no space for a passive action")
	}
	return FlagID(int(base)*64 + int(shift))
}

// ObservationReg reserves one passive register for declarative or EOF
// observations. Its value is readable via ActionFacts.Register without
// changing ZeroDecisionEffects().
func (b *Builder) ObservationReg(name string) RegID {
	id := b.Reg(name)
	b.passiveRegMask[id>>6] |= uint64(1) << (id & 63)
	return id
}

// FenceTransitions returns the ordered fence transition count for a committed track.
func (a *ActionFacts) FenceTransitions(t TrackKind) uint16 {
	if r := a.track(t); r != nil {
		return r.totalFenceToggles
	}
	return 0
}
