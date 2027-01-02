package ragel

import "errors"

// PacketScalarAdmit configures opaque bitmask rules for deciding whether a
// completed terminal rollup can bypass the action plan. All masks are opaque
// unsigned bitmasks supplied by the caller.
type PacketScalarAdmit struct {
	Enabled       bool
	IntegerMask   uint64
	DigestMask    uint64
	LettersAFMask uint64
	UUIDMask      uint64
	DashMask      uint64
	CarrierMask   uint64
	TextWordMask  uint64
	HasLetterTag  uint8
	DecimalLimit  uint8
	IdentLimit    uint8
	CarrierMinLen uint8
	AlphaMask     [24]uint8
	AlphaMaskLen  uint8
}

// PacketKernelOptions configures compilation of a whole-packet native kernel
// for one compiled FlowSource inside a FlowPlan.
type PacketKernelOptions struct {
	// DropPropertyRoles lists opaque PropertyIdentity.Role IDs whose linked
	// values may be screened in track-only mode by the native kernel when clean.
	// Minirehs interprets these values strictly as unsigned integers.
	DropPropertyRoles []Role
	// ZeroAllowFlags lists opaque FlagID bits that remain permissible on a
	// zero-effects action column (equivalent to FlowActions.IsZeroEffects).
	ZeroAllowFlags *[FlagWords]uint64
	// DropRejectFlags lists opaque FlagID bits that disqualify a field from
	// track-only drop classification and force full morphology evaluation.
	DropRejectFlags *[FlagWords]uint64
	// ZeroCheckRegs lists opaque RegID registers required to be zero on a
	// zero-effects action column.
	ZeroCheckRegs []RegID
	// ZeroAllowSlots lists opaque SlotID counters permissible on a fast-sink
	// zero-effects action column.
	ZeroAllowSlots []SlotID
	// ZeroCaptureSlots lists up to 4 opaque SlotID counters whose counts are
	// copied into CompactZeroStats / CompactDecZeroStats when any allowed slot
	// was touched on a zero-effects column.
	ZeroCaptureSlots []SlotID
	// ZeroB64ObserveMask is an optional opaque 256-bit byte mask checked
	// against the decoded Base64 preview track byte mask; CompactZeroStats.B64MaskHit
	// reports whether any bit intersected.
	ZeroB64ObserveMask *[4]uint64
	// RegionEOFRegs lists up to 4 opaque RegID registers copied into compact
	// zero-effects output records for caller regionEOF filter inspection.
	RegionEOFRegs []RegID
	// HasZeroCaptureReg and ZeroCaptureReg identify one optional opaque RegID
	// whose nonzero value produced during EOF-only submachine execution is
	// forwarded on CompactZeroStats / CompactDecZeroStats instead of forcing
	// full-lane delivery.
	HasZeroCaptureReg bool
	ZeroCaptureReg    RegID
	// ZeroIgnoreCategories indicates that the caller ignores category hit counts
	// and operator bigram transitions whenever all chains are inactive on a
	// zero-effects column.
	ZeroIgnoreCategories bool
	// ScalarAdmit configures opaque bitmask admission rules for terminal scalars.
	ScalarAdmit PacketScalarAdmit
	// EnableActions enables in-place native execution of attached FlowActionPlans.
	EnableActions bool
}

// PacketKernelStats summarizes the compiled transition tables and memory
// footprint of a PacketKernel.
type PacketKernelStats struct {
	States       int
	EqClasses    int
	TransBytes   int
	Edges        int
	Instrs       int
	Roles        int
	PlanBytes    int
	HasNative    bool
	SparseFactor float64
}

// PacketKernel is an immutable, protocol-agnostic native execution plan
// compiled from a FlowPlan and FlowKind. On !cgo builds, HasNative is false
// and execution transparently uses the Go FlowCursor.
type PacketKernel struct {
	flow          *FlowPlan
	kind          FlowKind
	eqClass       [256]byte
	numClasses    int
	numStates     int
	trans         []uint16
	eofEdge       []uint16
	rowUniversal  []byte
	dropPropRoles [4]uint64
	native        *pkPlanNative
	stats         PacketKernelStats
}

// Stats returns the compiled table sizes and compression ratio of this kernel.
func (k *PacketKernel) Stats() PacketKernelStats {
	if k == nil {
		return PacketKernelStats{}
	}
	return k.stats
}

// HasNative reports whether this kernel has a compiled native table.
func (k *PacketKernel) HasNative() bool {
	return k != nil && k.native != nil && k.stats.HasNative
}

func (s *flowSource) getKernel(fp *FlowPlan, kind FlowKind) *PacketKernel {
	if s == nil || s.kernelCache == nil || fp == nil || s.plan == nil || len(s.plan.rows) <= 2 {
		return nil
	}
	c := s.kernelCache
	c.once.Do(func() {
		opts := fp.kernelOpts
		opts.EnableActions = true
		k, err := CompilePacketKernel(fp, kind, opts)
		if err == nil && k != nil && k.HasNative() {
			c.kernel = k
		}
	})
	return c.kernel
}

// LookupEdge returns the edge ID for (state, b) via the compressed equivalence-class table.
func (k *PacketKernel) LookupEdge(state uint16, b byte) uint16 {
	if k == nil || int(state) >= k.numStates {
		return 0
	}
	return k.trans[int(state)*k.numClasses+int(k.eqClass[b])]
}

// CompilePacketKernel flattens a compiled FlowPlan source into a byte
// equivalence-class compressed L1D-resident native table.
func CompilePacketKernel(fp *FlowPlan, kind FlowKind, opts PacketKernelOptions) (*PacketKernel, error) {
	if fp == nil || int(kind) >= len(fp.sources) || fp.sources[kind] == nil {
		return nil, errors.New("ragel: invalid flow plan or kind for packet kernel")
	}
	src := fp.sources[kind]
	mp := src.plan
	if mp == nil || len(mp.rows) == 0 || len(mp.edges) == 0 {
		return nil, errors.New("ragel: uncompiled machine plan")
	}
	if len(mp.rows) > 65535 {
		return nil, errors.New("ragel: machine state count exceeds kernel limit")
	}
	if len(src.ports) > 64 {
		return nil, errors.New("ragel: role count exceeds kernel limit")
	}

	numStates := len(mp.rows)
	eqClass, reps := compressMachineByteClasses(mp.rows)
	numClasses := len(reps)

	trans := make([]uint16, numStates*numClasses)
	eofEdge := make([]uint16, numStates)
	rowUniversal := make([]byte, numStates)
	for s := 0; s < numStates; s++ {
		row := &mp.rows[s]
		eofEdge[s] = row.eof
		if row.universal {
			rowUniversal[s] = 1
		}
		base := s * numClasses
		for c, b := range reps {
			trans[base+c] = row.table[b]
		}
	}

	var dropRoles [4]uint64
	for _, r := range opts.DropPropertyRoles {
		if r < 256 {
			dropRoles[r>>6] |= uint64(1) << (r & 63)
		}
	}

	var totalInstrs int
	for i := range mp.edges {
		totalInstrs += len(mp.edges[i].ops)
	}

	k := &PacketKernel{
		flow:          fp,
		kind:          kind,
		eqClass:       eqClass,
		numClasses:    numClasses,
		numStates:     numStates,
		trans:         trans,
		eofEdge:       eofEdge,
		rowUniversal:  rowUniversal,
		dropPropRoles: dropRoles,
	}

	native := buildPKPlanNative(k, fp, src, mp, opts)
	k.native = native

	transBytes := len(trans) * 2
	rawBytes := numStates * 256 * 2
	planBytes := 256 + transBytes + numStates*3 + len(mp.edges)*40 + totalInstrs*40 + len(src.ports)*24
	k.stats = PacketKernelStats{
		States:       numStates,
		EqClasses:    numClasses,
		TransBytes:   transBytes,
		Edges:        len(mp.edges),
		Instrs:       totalInstrs,
		Roles:        len(src.ports),
		PlanBytes:    planBytes,
		HasNative:    native != nil,
		SparseFactor: float64(rawBytes) / float64(max(1, transBytes)),
	}
	return k, nil
}

// compressMachineByteClasses partitions bytes 0..255 into exact equivalence
// classes such that two bytes share a class iff every machine state maps them
// to the exact same transition edge ID.
func compressMachineByteClasses(rows []machineRow) (eqClass [256]byte, reps []byte) {
	reps = make([]byte, 0, 64)
	for b := 0; b < 256; b++ {
		found := -1
		for c, rep := range reps {
			same := true
			for s := range rows {
				if rows[s].table[b] != rows[s].table[rep] {
					same = false
					break
				}
			}
			if same {
				found = c
				break
			}
		}
		if found >= 0 {
			eqClass[b] = byte(found)
		} else {
			eqClass[b] = byte(len(reps))
			reps = append(reps, byte(b))
		}
	}
	return eqClass, reps
}
