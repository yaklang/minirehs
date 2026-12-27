package ragel

import "errors"

// RegionLimits bounds the payloads submitted to a RegionScanner. Zero means
// unlimited. An oversized region is skipped whole, leaving capacity for later
// regions. These limits apply to input, independently of MaxDecodeBytes.
type RegionLimits struct {
	MaxRegions int
	MaxBytes   int
}

// RegionStats accounts for an entire sequence, including the tail batch.
// After a successful Finish, Seen == Scanned + Skipped.
type RegionStats struct {
	Seen, Scanned, Skipped int
	Bytes, Batches         int
}

// RegionVisitor receives a completed, independent scan in submission order.
// The input and scratch (including raw/decoded tracks) are borrowed for the
// duration of this call. Copy only the features needed beyond the callback.
// Do not call back into the same scanner.
type RegionVisitor func(index int, data []byte, sc *Scratch)

// RegionScanner streams a dynamically sized sequence of complete regions into
// up to eight reusable scan lanes. The caller controls framing. A region can
// be a subslice of a larger message. Flags, decoder state and EOF are local
// to each region, never propagated across boundaries. Use one scanner per
// goroutine. A scanner must not be copied after first use.
const maxArenaRegions = 24

type regionArena struct {
	pending int
	modes   [maxArenaRegions]regionMode
	data    [maxArenaRegions][]byte
	ids     [maxArenaRegions]int
	lanes   [maxArenaRegions]*Scratch
	ordered [maxArenaRegions]*Scratch
}

type RegionScanner struct {
	program         *Program
	ctx             ContextFlag
	opts            StreamOptions
	limits          RegionLimits
	visit           RegionVisitor
	outputs         *regionDelivery
	stats           RegionStats
	pending         int
	decoding        regionModes
	nextSyntax      regionMode
	syntaxDirtyMask uint64
	data            [8][]byte
	ids             [8]int
	lanes           [8]*Scratch
	arena           *regionArena
	execWS          *arenaExecWorkspace
	plan            *RegionPlan
	arenaOn         bool
	syntax          regionSyntax
	shared          regionSharing
	rejectFlags     [FlagWords]uint64
}

func (s *RegionScanner) ensureExecWS() *arenaExecWorkspace {
	if s.execWS == nil {
		s.execWS = new(arenaExecWorkspace)
	}
	s.execWS.plan = s.plan
	return s.execWS
}

// Eight bits per input in an eight-region submission (low two bits: decoding
// mode; bit two: suppress per-region morpheme scan; bit three: zero-signal certification;
// bit four: per-slot syntax observer needed). Resolve the mode before
// compacting nonempty lanes or borrowing another lane's scratch.
type regionModes uint64
type regionMode uint8

const (
	regionAuto regionMode = iota
	regionLiteralPlus
	regionJSONString

	regionDecodeModeMask regionMode = 3
	regionNoMorpheme     regionMode = 1 << 2
	regionCertifyZero    regionMode = 1 << 3
	regionNeedSyntax     regionMode = 1 << 4
)

func (m regionModes) at(i int) regionMode { return regionMode(m >> (8 * i)) }

var (
	errRegionState  = errors.New("ragel: invalid region scanner state")
	errRegionConfig = errors.New("ragel: invalid region scanner configuration")
)

// NewRegionScanner binds a scanner to this program. Lanes are allocated
// lazily, independently of the region count. Close it before closing p.
func (p *Program) NewRegionScanner() (*RegionScanner, error) {
	if p == nil || (p.db == nil && len(p.machines) == 0) {
		return nil, errRegionConfig
	}
	return &RegionScanner{program: p}, nil
}

// Begin starts a message. Finish the preceding message before beginning
// another one. The same context is used to initialize every region.
func (s *RegionScanner) Begin(ctx ContextFlag, opts StreamOptions, limits RegionLimits, visit RegionVisitor) error {
	if s.program == nil || s.active() {
		return errRegionState
	}
	if limits.MaxRegions < 0 || limits.MaxBytes < 0 || visit == nil {
		return errRegionConfig
	}
	// Resolve the mask once, without mutating the program or caller's options.
	if opts.EnableZeroSignalFast {
		opts.ZeroSignalRejectFlags = s.program.mergeReject(opts.ZeroSignalRejectFlags, &s.rejectFlags)
	}
	s.startMessage(ctx, opts, limits, visit, nil)
	return nil
}

// EnableArena coalesces up to 24 independent regions per Flush. Large inputs
// can require multiple kernel calls. RegionStats.Batches continues to count
// logical groups of up to eight regions.
// Call immediately after Begin; incompatible with region sharing.
func (s *RegionScanner) EnableArena() bool {
	if !s.active() || s.stats.Seen != 0 || s.shared.enabled {
		return false
	}
	if s.arena == nil {
		s.arena = new(regionArena)
	}
	s.arena.pending = 0
	s.arenaOn = true
	return true
}

// MaterializeCurrent upgrades a certified lane during its RegionVisitor
// callback. The scan already committed the current region's tracks, spans,
// decoding mode and effects. Publish the deferred statistics from those
// facts without replaying the input or changing RegionStats. Repeated
// calls on the same completed lane are harmless.
func (s *RegionScanner) MaterializeCurrent(_ []byte, sc *Scratch) error {
	if s == nil || s.program == nil || sc == nil || !sc.Stats.ZeroSignalCertified {
		return nil
	}
	if sc.zero == nil || sc.rawTrack.prog != s.program {
		return errRegionState
	}
	sc.publishZeroSignal()
	return nil
}

// Push submits a complete region with a caller-defined identifier. Keep data
// immutable until its visit or the next Flush/Finish. A false result without
// an error indicates a budget skip. Empty regions count toward MaxRegions.
// ReuseEqualRegions and ReuseUnobservedRegions extend the input lifetime
// through Finish or Close.
func (s *RegionScanner) Push(index int, data []byte) (bool, error) {
	return s.push(index, data, regionAuto)
}

// PushZeroSignal is Push with inline zero-signal certification enabled on this region.
func (s *RegionScanner) PushZeroSignal(index int, data []byte) (bool, error) {
	return s.push(index, data, regionAuto|regionCertifyZero)
}

// PushNoMorpheme is Push with per-region MorphemeSummary tokenization suppressed
// even when StreamOptions.EnableMorpheme is active on the batch.
func (s *RegionScanner) PushNoMorpheme(index int, data []byte) (bool, error) {
	return s.push(index, data, regionAuto|regionNoMorpheme)
}

// PushNoMorphemeZeroSignal combines PushNoMorpheme with inline zero-signal certification.
func (s *RegionScanner) PushNoMorphemeZeroSignal(index int, data []byte) (bool, error) {
	return s.push(index, data, regionAuto|regionNoMorpheme|regionCertifyZero)
}

// PushLiteralPlus is Push for a region whose '+' characters are data.
// It also applies after a form parser has translated its separators.
// Inline percent decoding stays enabled, but the decoder need not
// infer query syntax from other bytes in this region.
func (s *RegionScanner) PushLiteralPlus(index int, data []byte) (bool, error) {
	return s.push(index, data, regionLiteralPlus)
}

// PushLiteralPlusZeroSignal combines PushLiteralPlus with inline zero-signal certification.
func (s *RegionScanner) PushLiteralPlusZeroSignal(index int, data []byte) (bool, error) {
	return s.push(index, data, regionLiteralPlus|regionCertifyZero)
}

// PushLiteralPlusNoMorpheme is PushLiteralPlus with per-region MorphemeSummary
// tokenization suppressed even when StreamOptions.EnableMorpheme is active.
func (s *RegionScanner) PushLiteralPlusNoMorpheme(index int, data []byte) (bool, error) {
	return s.push(index, data, regionLiteralPlus|regionNoMorpheme)
}

// PushLiteralPlusNoMorphemeZeroSignal combines PushLiteralPlusNoMorpheme with inline zero-signal certification.
func (s *RegionScanner) PushLiteralPlusNoMorphemeZeroSignal(index int, data []byte) (bool, error) {
	return s.push(index, data, regionLiteralPlus|regionNoMorpheme|regionCertifyZero)
}

// PushJSONStringZeroSignal combines PushJSONString with inline zero-signal certification.
func (s *RegionScanner) PushJSONStringZeroSignal(index int, data []byte) (bool, error) {
	return s.push(index, data, regionJSONString|regionCertifyZero)
}

// PushJSONString submits the original contents of a framed JSON string,
// without the surrounding quotes. With inline decoding on, an escaped
// quote or slash can start the normalized track at the first such escape.
// As in PushLiteralPlus, '+' is data. The caller still validates framing.
// This is the streaming normalizer, not a general-purpose JSON decoder.
func (s *RegionScanner) PushJSONString(index int, data []byte) (bool, error) {
	return s.push(index, data, regionJSONString)
}

// SetNextNeedSyntax marks the immediately following Push* call as requiring
// the active per-slot syntax/token plan when SetPerSlotSyntax(true) is enabled.
func (s *RegionScanner) SetNextNeedSyntax() {
	s.nextSyntax = regionNeedSyntax
}

func (s *RegionScanner) push(index int, data []byte, mode regionMode) (bool, error) {
	mode |= s.nextSyntax
	s.nextSyntax = 0
	if !s.active() {
		return false, errRegionState
	}
	s.stats.Seen++
	curPending := s.pending
	if s.arenaOn {
		curPending = s.arena.pending
	}
	if d := s.outputs; d != nil && (d.listening() || d.commit != nil) {
		d.slots[curPending] = d.next
		d.next = outputBinding{}
	}
	if (s.limits.MaxRegions > 0 && s.stats.Scanned+curPending >= s.limits.MaxRegions) ||
		(s.limits.MaxBytes > 0 && len(data) > s.limits.MaxBytes-s.stats.Bytes) {
		s.stats.Skipped++
		return false, nil
	}
	s.stats.Bytes += len(data)
	if s.arenaOn {
		a := s.arena
		a.modes[a.pending] = mode
		a.ids[a.pending], a.data[a.pending] = index, data
		a.pending++
		if a.pending == len(a.data) {
			if err := s.Flush(); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	s.decoding |= regionModes(mode) << (8 * s.pending)
	s.ids[s.pending], s.data[s.pending] = index, data
	s.pending++
	if s.pending == len(s.data) {
		if err := s.Flush(); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Flush completes all pending regions. It may be used to release borrowed
// buffers without ending the sequence unless region sharing was enabled.
// An error aborts the current message.
func (s *RegionScanner) Flush() error {
	if !s.active() {
		return errRegionState
	}
	if s.arenaOn {
		return s.flushArena()
	}
	n := s.pending
	if n == 0 {
		return nil
	}
	for i := 0; i < n; i++ {
		if s.lanes[i] == nil {
			sc, err := s.program.newScratch(true)
			if err != nil {
				s.abort()
				return err
			}
			sc.regionLaneIndex = uint8(i)
			s.lanes[i] = sc
		}
	}
	// A single large field can arrive at a different position in every
	// batch. Assign long fields to the same scratches without reordering
	// the inputs, actions or callbacks. The normal path only uses s.lanes.
	lanes := s.lanes[:n]
	var ordered [8]*Scratch
	if s.opts.EnableInlineDecode && n > 1 && (s.opts.MaxDecodeBytes <= 0 || s.opts.MaxDecodeBytes > regionDecodeMin) {
		for i, data := range s.data[:n] {
			if len(data) > regionDecodeMin {
				s.placeLongLanes(&ordered, i)
				lanes = ordered[:n]
				break
			}
		}
	}
	if s.syntax.active() {
		if err := s.selectSyntax(lanes); err != nil {
			s.abort()
			return err
		}
	}
	var err error
	if s.shared.enabled {
		if ordered[0] == nil {
			copy(ordered[:n], lanes)
			lanes = ordered[:n]
		}
		err = s.scanShared(lanes)
	} else {
		err = s.program.scanStreamBatchWS(s.data[:n], s.ctx, s.opts, lanes, s.decoding, s.ensureExecWS())
	}
	if err != nil {
		s.abort()
		return err
	}
	s.stats.Batches++
	for i := 0; i < n; i++ {
		sc := lanes[i]
		s.deliver(i, s.ids[i], s.data[i], sc)
		// The last streaming action may otherwise pin the entire message.
		sc.actx.raw, sc.actx.trackBuf = nil, nil
		s.stats.Scanned++
	}
	clear(s.data[:n])
	s.decoding = 0
	s.pending = 0
	return nil
}

func (s *RegionScanner) flushArena() error {
	a := s.arena
	n := a.pending
	if n == 0 {
		return nil
	}
	needPrimary := min(n, len(s.lanes))
	for i := 0; i < n; i++ {
		if i < len(s.lanes) {
			if s.lanes[i] == nil {
				sc, err := s.program.newScratch(true)
				if err != nil {
					s.abort()
					return err
				}
				sc.regionLaneIndex = uint8(i)
				s.lanes[i] = sc
			}
			a.lanes[i] = s.lanes[i]
		} else if a.lanes[i] == nil {
			sc, err := s.program.newScratch(true)
			if err != nil {
				s.abort()
				return err
			}
			sc.regionLaneIndex = uint8(i)
			a.lanes[i] = sc
		}
	}
	lanes := a.lanes[:n]
	if s.opts.EnableInlineDecode && n > 1 && (s.opts.MaxDecodeBytes <= 0 || s.opts.MaxDecodeBytes > regionDecodeMin) {
		for i, data := range a.data[:n] {
			if len(data) > regionDecodeMin {
				for k := needPrimary; k < len(s.lanes); k++ {
					if s.lanes[k] == nil {
						sc, err := s.program.newScratch(true)
						if err != nil {
							s.abort()
							return err
						}
						sc.regionLaneIndex = uint8(k)
						s.lanes[k] = sc
					}
				}
				s.placeLongLanesArena(a, i, n)
				lanes = a.ordered[:n]
				break
			}
		}
	}
	if s.syntax.active() {
		if err := s.selectSyntaxItemsArena(lanes, a.ids[:n], a.data[:n], a.modes[:n]); err != nil {
			s.abort()
			return err
		}
	}
	if err := s.program.scanStreamArenaWS(a.data[:n], s.ctx, s.opts, lanes, a.modes[:n], s.ensureExecWS()); err != nil {
		s.abort()
		return err
	}
	s.stats.Batches += (n + len(s.data) - 1) / len(s.data)
	for i := 0; i < n; i++ {
		sc := lanes[i]
		s.deliver(i, a.ids[i], a.data[i], sc)
		sc.actx.raw, sc.actx.trackBuf = nil, nil
		s.stats.Scanned++
	}
	clear(a.ordered[:n])
	clear(a.data[:n])
	a.pending = 0
	return nil
}

// placeLongLanesArena assigns up to eight >regionDecodeMin inputs in an arena
// batch to primary s.lanes[0..7] (sorted descending by length) so secondary
// arena scratches a.lanes[8..23] stay compact unless more than eight inputs
// need larger decode buffers.
func (s *RegionScanner) placeLongLanesArena(a *regionArena, first, n int) {
	clear(a.ordered[:n])
	var topIdx [8]int
	topN := 0
	for i := first; i < n; i++ {
		size := len(a.data[i])
		if size <= regionDecodeMin {
			continue
		}
		if topN < len(topIdx) {
			j := topN
			for j > 0 && len(a.data[topIdx[j-1]]) < size {
				topIdx[j] = topIdx[j-1]
				j--
			}
			topIdx[j] = i
			topN++
		} else if size > len(a.data[topIdx[len(topIdx)-1]]) {
			j := len(topIdx) - 1
			for j > 0 && len(a.data[topIdx[j-1]]) < size {
				topIdx[j] = topIdx[j-1]
				j--
			}
			topIdx[j] = i
		}
	}
	for lane := 0; lane < topN; lane++ {
		a.ordered[topIdx[lane]] = s.lanes[lane]
	}
	nextPrimary := topN
	nextSecondary := len(s.lanes)
	for i := 0; i < n; i++ {
		if a.ordered[i] != nil {
			continue
		}
		if nextPrimary < len(s.lanes) && s.lanes[nextPrimary] != nil {
			a.ordered[i] = s.lanes[nextPrimary]
			nextPrimary++
		} else {
			a.ordered[i] = a.lanes[nextSecondary]
			nextSecondary++
		}
	}
}

// Place the longest input in lane zero, the next largest in lane one,
// and so on. Short fields can use any remaining lane. Only lengths are
// consulted. Eight lanes bound the insertion sort.
func (s *RegionScanner) placeLongLanes(out *[8]*Scratch, first int) {
	var indices [8]int
	n := 0
	for i := first; i < s.pending; i++ {
		size := len(s.data[i])
		if size <= regionDecodeMin {
			continue
		}
		j := n
		for j > 0 && len(s.data[indices[j-1]]) < size {
			indices[j] = indices[j-1]
			j--
		}
		indices[j] = i
		n++
	}
	for lane, index := range indices[:n] {
		out[index] = s.lanes[lane]
	}
	for i := 0; i < s.pending; i++ {
		if out[i] == nil {
			out[i] = s.lanes[n]
			n++
		}
	}
}

func (s *RegionScanner) abort() {
	if s.shared.dirty {
		s.shared = regionSharing{}
	} else {
		s.shared.enabled = false
	}
	clear(s.data[:s.pending])
	s.decoding = 0
	s.nextSyntax = 0
	s.pending = 0
	if s.arena != nil && s.arena.pending > 0 {
		clear(s.arena.data[:s.arena.pending])
		s.arena.pending = 0
	}
	s.arenaOn = false
	s.visit = nil
	if s.outputs != nil {
		for d := s.outputs.owned; d != nil; {
			next := d.next
			d.release()
			d.next = nil
			d.retained = false
			d = next
		}
		s.outputs.owned = nil
		s.outputs.receiver = nil
		s.outputs.resolve = nil
		s.outputs.commit = nil
		s.outputs.all = false
		s.outputs.short = shortDelivery{}
		if s.outputs.edges.plan != nil {
			clear(s.outputs.committed[:])
			s.outputs.edges = edgeDelivery{}
		}
		s.outputs.next = outputBinding{}
	}
	s.opts = StreamOptions{}
	s.plan = nil
	if s.execWS != nil {
		s.execWS.plan = nil
	}
}

// Finish flushes the tail and releases the visitor, retaining the lanes.
func (s *RegionScanner) Finish() (RegionStats, error) {
	if err := s.Flush(); err != nil {
		return s.stats, err
	}
	s.abort()
	return s.stats, nil
}

// Close discards any pending input and releases all native scratch resources.
func (s *RegionScanner) Close() error {
	s.abort()
	s.syntax = regionSyntax{}
	s.program = nil
	var err error
	for i, sc := range s.lanes {
		if sc != nil {
			if e := sc.Close(); e != nil {
				err = errors.Join(err, e)
			}
			s.lanes[i] = nil
		}
	}
	if s.arena != nil {
		for i := len(s.lanes); i < len(s.arena.lanes); i++ {
			if sc := s.arena.lanes[i]; sc != nil {
				if e := sc.Close(); e != nil {
					err = errors.Join(err, e)
				}
				s.arena.lanes[i] = nil
			}
		}
		clear(s.arena.lanes[:len(s.lanes)])
	}
	return err
}
