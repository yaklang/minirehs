package ragel

// RegionPlan binds immutable scanner options to a program. Compile it once
// per field profile and use it with independently owned RegionScanners.
// Context, input limits, syntax selection and the visitor stay per message.
type RegionPlan struct {
	program *Program
	opts    StreamOptions
	kernel  regionKernel
}

// RegionPlanDiag summarizes compiled execution-mode properties of a RegionPlan
// without exposing mutable scanner internals.
type RegionPlanDiag struct {
	Native             bool
	FuseDecoded        bool
	EagerMorpheme      bool
	AutoSubs           uint64
	LiveSubs           uint64
	StandaloneAutoMask uint64
	RawStartMask       uint64
	DecodedStartMask   uint64
	CPureDFAMask       uint64
}

// DiagSummary returns a read-only snapshot of the compiled plan's execution flags.
func (p *RegionPlan) DiagSummary() RegionPlanDiag {
	if p == nil || p.program == nil {
		return RegionPlanDiag{}
	}
	return RegionPlanDiag{
		Native:             p.kernel.native,
		FuseDecoded:        p.kernel.fuseDecoded,
		EagerMorpheme:      p.kernel.eagerMorph,
		AutoSubs:           p.kernel.autoSubs,
		LiveSubs:           p.kernel.liveSubs,
		StandaloneAutoMask: p.program.standaloneAutoMask,
		RawStartMask:       p.program.trackStarts[TrackRaw],
		DecodedStartMask:   p.program.trackStarts[TrackDecoded],
		CPureDFAMask:       p.program.cPureDFAMask,
	}
}

// A kernel contains only dependencies that do not observe the input or
// any mutable lane. Decoder fork, local grammar, EOF and callback state
// remain dynamic even for a native-only batch.
type regionKernel struct {
	start                                   *nativeRegionStart
	arenaMin                                int
	decodeCap                               int
	autoSubs, liveSubs                      uint64
	native, fuseDecoded, needQB, eagerMorph bool
}

func (p *Program) laneKernel(o *StreamOptions) (k regionKernel) {
	k.decodeCap = o.MaxDecodeBytes
	if k.decodeCap <= 0 {
		k.decodeCap = DefaultMaxDecodeBytes
	}
	k.eagerMorph = o.EnableMorpheme && !o.LazyMorpheme
	if p == nil || len(p.machines) == 0 {
		return
	}
	k.autoSubs = p.subAutoStartMask &^ o.SkipSubMachines
	k.liveSubs = k.autoSubs &^ p.subEOFOnlyMask
	k.needQB = len(p.machines) > 1 || p.numFlags > 0 || p.numSlots > 0 || p.numRegs > 0 || p.numParallelDFAs > 0 || p.numSubMachines > 0
	k.native = p.hasC99Fast()
	return
}

func (p *Program) regionKernel(o *StreamOptions) regionKernel {
	k := p.laneKernel(o)
	k.arenaMin = max(c99ArenaMinBytes, o.MinC99Bytes)
	if c99MinBytes <= 1 {
		k.arenaMin = min(c99ArenaMinBytes, c99MinBytes)
	}
	k.native = k.native && !p.rawACMachine(*o)
	k.fuseDecoded = k.native && o.EnableInlineDecode && !o.CollectDecodedLayout && k.liveSubs == 0 && (p.standaloneAutoMask|p.trackStarts[TrackDecoded])&^p.cPureDFAMask == 0
	return k
}

// CompileRegionPlan snapshots the role table and optional rejection mask.
// A mutated caller table cannot change an in-flight or future scan.
func (p *Program) CompileRegionPlan(o StreamOptions) (*RegionPlan, error) {
	if p == nil || p.db == nil && len(p.machines) == 0 {
		return nil, errRegionConfig
	}
	if !o.validRoles() {
		return nil, errInvalidRoleLUT
	}
	if o.RoleLUT != nil {
		roles := *o.RoleLUT
		o.RoleLUT = &roles
	}
	if o.RoleSkipSubMachines != nil {
		roleSkips := *o.RoleSkipSubMachines
		o.RoleSkipSubMachines = &roleSkips
	}
	if o.FastIdentVetoMasks != nil {
		veto := *o.FastIdentVetoMasks
		o.FastIdentVetoMasks = &veto
	}
	if o.FastPrefix4Veto != nil {
		p4 := *o.FastPrefix4Veto
		o.FastPrefix4Veto = &p4
	}
	if o.EnableZeroSignalFast {
		var reject [FlagWords]uint64
		o.ZeroSignalRejectFlags = p.mergeReject(o.ZeroSignalRejectFlags, &reject)
	} else {
		o.ZeroSignalRejectFlags = nil
	}
	k := p.regionKernel(&o)
	// Reset always starts on MachineMain. The initial active set can
	// enter C immediately unless it has a Go observer or a non-native
	// DFA. ContentMinBytes can change morphology on a per-field basis.
	if k.native && k.liveSubs == 0 && (p.standaloneAutoMask|p.trackStarts[TrackRaw])&^p.cPureDFAMask == 0 && o.ContentMinBytes == 0 {
		k.start = p.compileNativeStart(&o, &k)
	}
	return &RegionPlan{program: p, opts: o, kernel: k}, nil
}

func (p *Program) mergeReject(extra, dst *[FlagWords]uint64) *[FlagWords]uint64 {
	base := p.zeroSignalReject
	if extra == nil || base != nil && *extra == *base {
		return base
	}
	*dst = *extra
	if base != nil {
		for i, w := range base {
			dst[i] |= w
		}
	}
	return dst
}

// BeginPlan is Begin with the profile fixed at compilation. A plan cannot
// be used with another program, even if both use the same flag indices.
func (s *RegionScanner) BeginPlan(ctx ContextFlag, plan *RegionPlan, limits RegionLimits, visit RegionVisitor) error {
	if s.program == nil || s.active() {
		return errRegionState
	}
	if plan == nil || plan.program != s.program || limits.MaxRegions < 0 || limits.MaxBytes < 0 || visit == nil {
		return errRegionConfig
	}
	s.startMessage(ctx, plan.opts, limits, visit, plan)
	return nil
}

func (s *RegionScanner) startMessage(ctx ContextFlag, opts StreamOptions, limits RegionLimits, visit RegionVisitor, plan *RegionPlan) {
	s.ctx, s.opts, s.limits, s.visit = ctx, opts, limits, visit
	s.plan = plan
	s.arenaOn = false
	s.stats = RegionStats{}
	if s.outputs != nil {
		s.outputs.program = s.program
	}
}
