package ragel

import (
	"fmt"
	"math/bits"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/yaklang/minirehs"
)

const (
	// MachineMain is the default root state machine entered at offset 0.
	MachineMain MachineID = 0
	// MaxCallStack bounds nested FCall / FRet machine invocations per track (zero heap allocs).
	MaxCallStack = 16

	// MaxFlags is the number of compile-time Ragel FlagID bits tracked per scan.
	MaxFlags = 1024
	// Bounds checks use the word index so the compiler can prove
	// that flag reads and writes stay within the array.
	FlagWords = MaxFlags / 64

	// MaxPendingFlags caps per-machine ExactTrimFlag and TrimSuffixFlag registrations.
	MaxPendingFlags  = 128
	PendingFlagWords = MaxPendingFlags / 64

	// MaxSlots is the number of compile-time Ragel int32 SlotID counters/scores per scan.
	MaxSlots = 128

	// MaxRegs is the number of compile-time Ragel int32 RegID scratch registers per track.
	MaxRegs = 128

	// MaxParallelDFAs bounds independent declarative ParallelDFAs per Program.
	MaxParallelDFAs = 64

	// MaxSubMachines bounds registered per-track TrackState sub-machines per Program.
	MaxSubMachines = 64

	// MaxFieldRoles bounds compile-time caller-declared FieldRole slots per RegionPlan.
	MaxFieldRoles = 64

	// DeadDFAState is the canonical sink state for parallel and prefix-trie DFAs.
	DeadDFAState DFAState = 0xffff

	// DFAStart is the initial entry state of every ParallelDFA.
	DFAStart DFAState = 0

	// DefaultMaxDecodeBytes caps inline multi-layer canonical decoding when StreamOptions.MaxDecodeBytes == 0.
	DefaultMaxDecodeBytes = 8192

	// MaxPercentAliases bounds caller-registered 6-byte percent-pair decode aliases (%P1%P2 -> Out).
	MaxPercentAliases = 16
)

// PercentAlias declares a case-insensitive 6-byte percent-pair decode alias
// matching '%' + Pair1[0..1] + '%' + Pair2[0..1] and emitting canonical byte Out.
type PercentAlias struct {
	Pair1 [2]byte
	Pair2 [2]byte
	Out   byte
}

var (
	streamDecodeSpecMu   sync.Mutex
	defaultB64PfxPacked  atomic.Uint32
	defaultPctAliasTable atomic.Pointer[percentAliasTable]
)

// SetBase64PriorityPrefix configures the process-default 3-byte Base64 priority
// prefix snapshotted into newly compiled Programs (and their C99 ragel_c_prog).
// Passing [3]byte{} disables priority-prefix extraction.
func SetBase64PriorityPrefix(prefix [3]byte) {
	streamDecodeSpecMu.Lock()
	defer streamDecodeSpecMu.Unlock()
	if prefix == [3]byte{} {
		defaultB64PfxPacked.Store(0)
		return
	}
	v := uint32(prefix[0]) | uint32(prefix[1])<<8 | uint32(prefix[2])<<16 | (3 << 24)
	defaultB64PfxPacked.Store(v)
}

// Base64PriorityPrefix returns the currently configured process-default 3-byte
// Base64 priority prefix and whether priority-prefix extraction is enabled.
func Base64PriorityPrefix() ([3]byte, bool) {
	v := defaultB64PfxPacked.Load()
	if v>>24 != 3 {
		return [3]byte{}, false
	}
	return [3]byte{byte(v), byte(v >> 8), byte(v >> 16)}, true
}

// SetPercentAliasTable configures the process-default 6-byte percent-pair decode
// alias table snapshotted into newly compiled Programs (and their C99 ragel_c_prog).
// Passing nil or an empty slice clears all registered aliases.
func SetPercentAliasTable(aliases []PercentAlias) error {
	if len(aliases) > MaxPercentAliases {
		return fmt.Errorf("ragel: SetPercentAliasTable count %d exceeds max %d", len(aliases), MaxPercentAliases)
	}
	var tbl percentAliasTable
	for _, a := range aliases {
		if a.Out == 0 {
			return fmt.Errorf("ragel: percent alias output byte must be non-zero")
		}
		p1 := [2]byte{asciiLowerLUT[a.Pair1[0]], asciiLowerLUT[a.Pair1[1]]}
		p2 := [2]byte{asciiLowerLUT[a.Pair2[0]], asciiLowerLUT[a.Pair2[1]]}
		for _, c := range [4]byte{p1[0], p1[1], p2[0], p2[1]} {
			if c <= 0x20 || c >= 0x7f || c == '%' {
				return fmt.Errorf("ragel: invalid percent alias byte 0x%02x", c)
			}
		}
		for j := uint8(0); j < tbl.count; j++ {
			if tbl.entries[j].p1 == p1 && tbl.entries[j].p2 == p2 {
				return fmt.Errorf("ragel: duplicate percent alias %%%s%%%s", string(p1[:]), string(p2[:]))
			}
		}
		tbl.entries[tbl.count] = compiledPercentAlias{
			p1:    p1,
			p2:    p2,
			out:   asciiLowerLUT[a.Out],
			p1Hex: isHexByte(p1[0]) && isHexByte(p1[1]),
		}
		tbl.leadMask[p1[0]>>6] |= uint64(1) << (p1[0] & 63)
		tbl.count++
	}
	streamDecodeSpecMu.Lock()
	defer streamDecodeSpecMu.Unlock()
	if tbl.count == 0 {
		defaultPctAliasTable.Store(nil)
		return nil
	}
	cp := tbl
	defaultPctAliasTable.Store(&cp)
	return nil
}

// PercentAliasTable returns a copy of the currently configured process-default
// percent-pair decode alias table.
func PercentAliasTable() []PercentAlias {
	tbl := defaultPctAliasTable.Load()
	if tbl == nil || tbl.count == 0 {
		return nil
	}
	out := make([]PercentAlias, tbl.count)
	for i := uint8(0); i < tbl.count; i++ {
		e := tbl.entries[i]
		out[i] = PercentAlias{Pair1: e.p1, Pair2: e.p2, Out: e.out}
	}
	return out
}

// MachineID identifies a named Ragel sub-machine within a compiled *Program.
type MachineID uint16

// FlagID identifies a registered boolean bit flag [0..MaxFlags-1] inside Scratch.
type FlagID uint16

// SlotID identifies a registered int32 counter/score slot [0..MaxSlots-1] inside Scratch.
type SlotID uint16

// RegID identifies a registered int32 per-track register [0..MaxRegs-1] inside Scratch.
type RegID uint16

// DFAID identifies a registered ParallelDFA [0..MaxParallelDFAs-1] inside *Program.
type DFAID uint16

// SubMachineID identifies a registered stateful TrackState [0..MaxSubMachines-1] inside *Program.
type SubMachineID uint16

// FieldRole identifies a caller-declared compile-time field role [0..MaxFieldRoles-1]
// used to specialize sub-machine activation and track finalization per submitted region.
type FieldRole uint8

// ScalarClass categorizes a bounded region certified by the single-pass
// fast scalar / zero-signal classifier without domain assumptions.
type ScalarClass uint8

const (
	ScalarNone ScalarClass = iota
	ScalarEmpty
	ScalarBooleanNull
	ScalarInteger
	ScalarDecimal
	ScalarUUID
	ScalarCleanSlash
	ScalarPlainIdent  // [A-Za-z0-9-]+ (1..64 bytes)
	ScalarSimpleIdent // [A-Za-z0-9_-]+ (1..64 bytes, contains '_')
	ScalarDottedIdent // [A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+ (1..64 bytes)
	ScalarHexDigest   // [0-9a-fA-F]{8,4096} free of FastPrefix4Veto
	ScalarDateTime    // ISO-8601 or RFC-1123 timestamp
	ScalarQuotedHex   // "hex" or W/"hex" (4..96 bytes, RFC 9110 entity tag)
)

// FastScalarPolicy selects which universal scalar grammars may short-circuit
// full AC/DFA/Decode/EOF traversal on a region when zero veto conditions hold.
type FastScalarPolicy uint16

const (
	FastScalarNone        FastScalarPolicy = 0
	FastScalarEmpty       FastScalarPolicy = 1 << 0
	FastScalarBoolNull    FastScalarPolicy = 1 << 1
	FastScalarUnsignedInt FastScalarPolicy = 1 << 2  // [0-9]{1,24}
	FastScalarSignedInt   FastScalarPolicy = 1 << 3  // -[0-9]{1,23}
	FastScalarDecimal     FastScalarPolicy = 1 << 4  // -?[0-9]+\.[0-9]{1,8} (width <= 20)
	FastScalarUUID        FastScalarPolicy = 1 << 5  // 36-byte 8-4-4-4-12 hex UUID free of FastPrefix4Veto
	FastScalarSlash       FastScalarPolicy = 1 << 6  // "/"
	FastScalarIdent       FastScalarPolicy = 1 << 7  // [A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)* (1..64B) free of FastIdentVetoMasks & FastPrefix4Veto
	FastScalarHexDigest   FastScalarPolicy = 1 << 8  // [0-9a-fA-F]{8,4096} free of FastPrefix4Veto
	FastScalarDateTime    FastScalarPolicy = 1 << 9  // ISO-8601 or RFC-1123 date/time string
	FastScalarQuotedHex   FastScalarPolicy = 1 << 10 // "hex" or W/"hex" (4..96B)
)

// DecodeFlags records single-pass lexical escape observations on raw and normalized views.
type DecodeFlags uint16

const (
	DecodeFlagPercentHex       DecodeFlags = 1 << 0 // Any %HH hex escape
	DecodeFlagPercentNon25     DecodeFlags = 1 << 1 // %HH (HH != "25") excluding <%def / <%call tag directives
	DecodeFlagPercentU         DecodeFlags = 1 << 2 // %uHHHH or %UHHHH
	DecodeFlagPercentAlnum     DecodeFlags = 1 << 3 // %HH decoding to ASCII [0-9A-Za-z]
	DecodeFlagDoublePctDelim   DecodeFlags = 1 << 4 // %25HH where decoded HH not in {' ', '$', '%'}
	DecodeFlagUnsafeUnicodeEsc DecodeFlags = 1 << 5 // \u or \U with malformed hex or control/invisible/surrogate/identifier codepoint
)

// DFAState identifies a state within a ParallelDFA (0 = start, DeadDFAState = permanent sink).
type DFAState uint16

// TrackKind identifies which byte stream track emitted a match or action callback.
type TrackKind uint8

const (
	TrackRaw     TrackKind = 0
	TrackDecoded TrackKind = 1
	TrackBase64  TrackKind = 2
)

// TrackMask selects one or more byte-stream tracks (TrackMaskRaw, TrackMaskDecoded, TrackMaskBase64).
type TrackMask uint8

const (
	TrackMaskRaw     TrackMask = 1 << TrackRaw
	TrackMaskDecoded TrackMask = 1 << TrackDecoded
	TrackMaskBase64  TrackMask = 1 << TrackBase64
	TrackMaskAll     TrackMask = TrackMaskRaw | TrackMaskDecoded | TrackMaskBase64
)

// PrefixMode selects where a declarative prefix-tree rule is anchored.
type PrefixMode uint8

const (
	// PrefixSOI anchors strictly at track byte offset 0.
	PrefixSOI PrefixMode = 0
	// PrefixTrimSOI anchors strictly at the first non-whitespace byte (after leading spaces/tabs/newlines).
	PrefixTrimSOI PrefixMode = 1
)

// ActionFunc is a compiled Ragel callback invoked synchronously when its attached rule matches,
// or on byte/EOF hooks inside a sub-machine. Callbacks run inline in causal byte order with 0 allocs.
type ActionFunc func(ctx *ActionCtx)

// TrackState defines a typed, zero-allocation per-track state machine whose instance
// is allocated once inside Scratch and stepped synchronously in causal byte order.
type TrackState interface {
	Reset()
	Step(ctx *ActionCtx, b byte) (keepActive bool)
	OnEOF(ctx *ActionCtx)
}

// EOFOnlyTrackState is an optional extension of TrackState implemented by
// sub-machines whose Step() is a no-op (always returning false) and only act
// via OnMatch callbacks and/or OnEOF(ctx). When autoStart is true, ScanStream
// records subEnteredMask so Reset() and OnEOF() execute normally while keeping
// activeSubMask == 0 from byte 0 so the C99 fast kernel runs from index 0.
//
// An auto-started observer used with SetRegionEOFFilter can implement
//
//	ReuseUnchangedRegionReset() bool
//
// Returning true allows a redundant Reset to be skipped if this instance
// was untouched since its last reset. Reset must be idempotent and local.
// Do not share the state, retain references between regions or depend on
// the number of resets. Only modify it through callbacks or explicit
// state lookups. Deferred sketch receivers always retain ordinary resets.
//
// With RegionScanner and EnableSketch12, a single active auto-start
// EOF-only state can opt into deferred raw hashing by implementing
//
//	DeferRegionRawSketch12(n int) []uint32
//
// Returning n-2 writable words requests rolling gram keys instead of
// RawSketch12. The first key is the first three ASCII-folded bytes,
// most significant byte first. Each subsequent key is a four-gram
// with the three-byte suffix in its low 24 bits. Read the keys at
// raw EOF or in the visitor. RawSketch12 stays zero for that lane.
// Other lengths, multiple receivers, syntax collection or a skipped
// state leave the ordinary sketch enabled. The method need not be called
// for every length. Reset should forget any previous transfer.
//
// For regions longer than 256 bytes the same receiver can also implement
//
//	DeferRegionPackedSketch12(n int) []uint32
//
// Returning (n+3)/4 words requests the same keys with overlapping
// bytes elided. Each word is the rolling key at the end of four
// bytes or at EOF, whichever comes first. The final partial group
// contributes only its low n%4 bytes. A receiver can decline by
// returning nil. The scanner may offer ordinary keys on a decline.
// Neither form requires retaining the input slice.
//
// The same receiver can optionally defer the normalized sketch with
//
//	DeferRegionNormSketch12(n int) []uint32
//
// After raw EOF, a normalized view with at least three bytes and no
// previously hashed prefix may be offered. The receiver may reuse its
// raw storage if it no longer needs the raw keys. Accept by returning
// n-2 words as above. Then NormSketch12 stays zero and the visitor reads
// the normalized keys. Otherwise the ordinary normalized sketch is
// returned. Base64 sketches are unaffected.
//
// To accept packed keys for short raw regions and normalized views
// as well, the raw receiver can additionally implement
//
//	DeferRegionCompactSketch12(track TrackKind, n int) []uint32
//
// This offer comes first for eligible views of at least five bytes.
// Return (n+3)/4 words in the packed format above, or decline without
// changing the previous view. TrackRaw follows the raw transfer rules.
// TrackDecoded is offered only to a normalized receiver after raw EOF
// and a successful raw transfer. Its n counts normalized bytes. A
// decline leaves the existing transfer methods and eager fallback in
// effect. The scanner does not keep any input bytes for later replay.
//
// For longer regions that do not fit the transfer buffer, a raw
// receiver can also implement
//
//	PreferRegionNormalizedSketch12(n int) bool
//
// With inline decoding enabled, returning true asks for a single view.
// RawSketch12 stays zero through raw EOF. At the region visitor, use
// NormSketch12 if HasDecoded && NormLen > 0, otherwise RawSketch12.
// In particular, an edit with empty output still requires the raw
// sketch. Only opt in if no raw action needs that sketch at EOF.
// Syntax collection, multiple receivers and non-region scans keep
// their existing eager behavior.
//
// By default the ordinary transfer is offered up to 128 bytes. To
// accept longer fields in the same transfer buffer it can also implement
// RegionRawSketchLimit() int. The scanner may apply a smaller bound.
type EOFOnlyTrackState interface {
	TrackState
	EOFOnly() bool
}

type regionResetObserver interface {
	EOFOnlyTrackState
	ReuseUnchangedRegionReset() bool
}

// regionSketchReceiver is the optional raw transfer described on
// EOFOnlyTrackState. The same state can accept some sizes and decline others.
type regionSketchReceiver interface {
	EOFOnlyTrackState
	DeferRegionRawSketch12(n int) []uint32
}

type regionNormSketchReceiver interface {
	DeferRegionNormSketch12(n int) []uint32
}

type regionCompactReceiver interface {
	DeferRegionCompactSketch12(TrackKind, int) []uint32
}

type trackStateSpec struct {
	id        SubMachineID
	name      string
	autoStart bool
	factory   func() TrackState
}

// Module represents a self-contained declarative Ragel rule unit that can be merged
// with other modules into a single compiled *Program via Builder.Module or CompileMerged.
type Module interface {
	Name() string
	Register(b *Builder)
}

// ModuleFunc adapts a plain function into a declarative Ragel Module.
type ModuleFunc struct {
	ModuleName string
	Build      func(b *Builder)
}

func (m ModuleFunc) Name() string { return m.ModuleName }
func (m ModuleFunc) Register(b *Builder) {
	if m.Build != nil {
		m.Build(b)
	}
}

type guardKind uint8

const (
	guardNone guardKind = iota
	guardLineStart
	guardNewlineStart
	guardExactLineStart
	guardPrevNot
	guardNotEntitySemicolon
	guardPrevInSet
	guardNextInSet
	guardPrevBoundary
	guardNextBoundary
	guardNextNot
	guardOffsetBelowReg
	guardMinRemaining
	guardTrack
	guardNotInFence
	guardFlagClear
	guardChainUnfencedHit
	guardPrevTrimInSet
	guardTagAttribute
	guardFlagSet
	guardAtEnd
	guardMaxEnd
	guardAtEndOrOffset
)

type flagWrapExpr struct {
	flag  FlagID
	inner Expr
}

func (*flagWrapExpr) isRagelExpr() {}

type countWrapExpr struct {
	slot  SlotID
	delta int32
	inner Expr
}

func (*countWrapExpr) isRagelExpr() {}

type actionWrapExpr struct {
	fn    ActionFunc
	inner Expr
}

func (*actionWrapExpr) isRagelExpr() {}

type guardWrapExpr struct {
	kind     guardKind
	argByte  byte
	argReg   RegID
	argLimit int32
	argMask  [4]uint64
	inner    Expr
}

func (*guardWrapExpr) isRagelExpr() {}

type prefixRuleSpec struct {
	enterDFA  uint8 // DFA id + 1 for a declarative EnterDFA action
	skipSub   uint8 // SubMachineID + 1; skip rule when sub-machine is skipped
	mode      PrefixMode
	tracks    TrackMask
	caseless  bool
	exactTrim bool
	hasFlag   bool
	flag      FlagID
	maxLen    int32 // 0 = unlimited; skip rule when track length exceeds maxLen
	fn        ActionFunc
	lits      []string
}

// PrefixGuard constrains a declarative prefix callback without entering Go
// when the track exceeds MaxLen or when SkipSub is masked by SkipSubMachines.
type PrefixGuard struct {
	SkipSub    SubMachineID
	HasSkipSub bool
	MaxLen     int
}

type linePrefixRuleSpec struct {
	enterDFA       uint8 // DFA id + 1 for a declarative activation
	afterBreak     bool
	allowLeadingWS bool
	tracks         TrackMask
	caseless       bool
	hasFlag        bool
	flag           FlagID
	fn             ActionFunc
	lits           []string
}

type trimSuffixRuleSpec struct {
	caseless bool
	flag     FlagID
	lits     []string
}

type dfaEffectOp uint8

const (
	dfaEffNone dfaEffectOp = iota
	dfaEffSetFlag
	dfaEffClearFlag
	dfaEffAddSlot
	dfaEffSetSlotMax
	dfaEffSetReg
	dfaEffAddReg
	dfaEffSetRegMax
	dfaEffAction
	dfaEffPark
	dfaEffEnterDFA
	dfaEffRestartDFA
	dfaEffEnterSub
)

// DFAEffect describes a single zero-allocation effect attached to a ParallelDFA edge or EOF state.
type DFAEffect struct {
	op  dfaEffectOp
	id  uint16
	val int32
	fn  ActionFunc
}

func EffectSetFlag(f FlagID) DFAEffect   { return DFAEffect{op: dfaEffSetFlag, id: uint16(f)} }
func EffectClearFlag(f FlagID) DFAEffect { return DFAEffect{op: dfaEffClearFlag, id: uint16(f)} }
func EffectAddSlot(s SlotID, delta int32) DFAEffect {
	return DFAEffect{op: dfaEffAddSlot, id: uint16(s), val: delta}
}
func EffectSetSlotMax(s SlotID, v int32) DFAEffect {
	return DFAEffect{op: dfaEffSetSlotMax, id: uint16(s), val: v}
}
func EffectSetReg(r RegID, v int32) DFAEffect {
	return DFAEffect{op: dfaEffSetReg, id: uint16(r), val: v}
}
func EffectAddReg(r RegID, delta int32) DFAEffect {
	return DFAEffect{op: dfaEffAddReg, id: uint16(r), val: delta}
}
func EffectSetRegMax(r RegID, v int32) DFAEffect {
	return DFAEffect{op: dfaEffSetRegMax, id: uint16(r), val: v}
}
func EffectAction(fn ActionFunc) DFAEffect {
	return DFAEffect{op: dfaEffAction, fn: fn}
}
func EffectPark() DFAEffect                    { return DFAEffect{op: dfaEffPark} }
func EffectEnterDFA(id DFAID) DFAEffect        { return DFAEffect{op: dfaEffEnterDFA, id: uint16(id)} }
func EffectRestartDFA(id DFAID) DFAEffect      { return DFAEffect{op: dfaEffRestartDFA, id: uint16(id)} }
func EffectEnterSub(id SubMachineID) DFAEffect { return DFAEffect{op: dfaEffEnterSub, id: uint16(id)} }

type dfaTransKey struct {
	from DFAState
	b    byte
}

type dfaEOFEntry struct {
	state   DFAState
	effects []DFAEffect
}

type parallelDFASpec struct {
	id          DFAID
	name        string
	autoStart   bool
	numStates   uint16
	transTarget map[dfaTransKey]DFAState
	transEff    map[dfaTransKey][]DFAEffect
	eofEntries  []dfaEOFEntry
}

// ParallelDFABuilder declaratively constructs a finite-state machine that runs in parallel
// inside a merged single-pass walk.
type ParallelDFABuilder struct {
	spec *parallelDFASpec
}

// Start returns DFAStart (state 0).
func (d *ParallelDFABuilder) Start() DFAState { return DFAStart }

// NewState allocates and returns a new named state in this ParallelDFA.
func (d *ParallelDFABuilder) NewState(_ string) DFAState {
	st := DFAState(d.spec.numStates)
	if st >= DeadDFAState {
		panic("ragel: ParallelDFA state limit exceeded")
	}
	d.spec.numStates++
	return st
}

func (d *ParallelDFABuilder) setTrans(from DFAState, b byte, to DFAState, effects []DFAEffect) {
	if from == DeadDFAState {
		return
	}
	k := dfaTransKey{from: from, b: b}
	d.spec.transTarget[k] = to
	if len(effects) > 0 {
		d.spec.transEff[k] = append([]DFAEffect(nil), effects...)
	} else {
		delete(d.spec.transEff, k)
	}
}

// OnByte adds a transition from `from` on byte `b` to `to` with optional effects.
func (d *ParallelDFABuilder) OnByte(from DFAState, b byte, to DFAState, effects ...DFAEffect) {
	d.setTrans(from, b, to, effects)
}

// OnCaseless adds transitions for `b` (and its ASCII opposite case if A-Z/a-z).
func (d *ParallelDFABuilder) OnCaseless(from DFAState, b byte, to DFAState, effects ...DFAEffect) {
	d.setTrans(from, b, to, effects)
	if b >= 'A' && b <= 'Z' {
		d.setTrans(from, b+('a'-'A'), to, effects)
	} else if b >= 'a' && b <= 'z' {
		d.setTrans(from, b-('a'-'A'), to, effects)
	}
}

// OnRange adds transitions for every byte c in [lo..hi] inclusive.
func (d *ParallelDFABuilder) OnRange(from DFAState, lo, hi byte, to DFAState, effects ...DFAEffect) {
	for c := int(lo); c <= int(hi); c++ {
		d.setTrans(from, byte(c), to, effects)
	}
}

// OnSet adds transitions for every byte appearing in chars.
func (d *ParallelDFABuilder) OnSet(from DFAState, chars string, to DFAState, effects ...DFAEffect) {
	for i := 0; i < len(chars); i++ {
		d.setTrans(from, chars[i], to, effects)
	}
}

// OnMask adds transitions for every byte enabled in the 256-bit mask.
func (d *ParallelDFABuilder) OnMask(from DFAState, mask [4]uint64, to DFAState, effects ...DFAEffect) {
	for c := 0; c < 256; c++ {
		if (mask[c>>6] & (uint64(1) << (c & 63))) != 0 {
			d.setTrans(from, byte(c), to, effects)
		}
	}
}

// OnAny overwrites all 256 outgoing byte transitions from `from` to `to` with optional effects.
func (d *ParallelDFABuilder) OnAny(from DFAState, to DFAState, effects ...DFAEffect) {
	for c := 0; c < 256; c++ {
		d.setTrans(from, byte(c), to, effects)
	}
}

// OnDefault assigns all unmapped outgoing bytes on state `from` to `to` with optional effects.
func (d *ParallelDFABuilder) OnDefault(from DFAState, to DFAState, effects ...DFAEffect) {
	for c := 0; c < 256; c++ {
		k := dfaTransKey{from: from, b: byte(c)}
		if _, exists := d.spec.transTarget[k]; !exists {
			d.setTrans(from, byte(c), to, effects)
		}
	}
}

// OnEOFState attaches arbitrary DFAEffects when this DFA ends in `st` at EOF (while entered/active).
func (d *ParallelDFABuilder) OnEOFState(st DFAState, effects ...DFAEffect) {
	if len(effects) == 0 {
		return
	}
	d.spec.eofEntries = append(d.spec.eofEntries, dfaEOFEntry{
		state:   st,
		effects: append([]DFAEffect(nil), effects...),
	})
}

// EOFSetFlag sets flag at EOF if this DFA ends in `st`.
func (d *ParallelDFABuilder) EOFSetFlag(st DFAState, f FlagID) {
	d.OnEOFState(st, EffectSetFlag(f))
}

// EOFAddSlot adds delta to slot s at EOF if this DFA ends in `st`.
func (d *ParallelDFABuilder) EOFAddSlot(st DFAState, s SlotID, delta int32) {
	d.OnEOFState(st, EffectAddSlot(s, delta))
}

// EOFAction invokes fn(ctx) at EOF if this DFA ends in `st`.
func (d *ParallelDFABuilder) EOFAction(st DFAState, fn ActionFunc) {
	if fn != nil {
		d.OnEOFState(st, EffectAction(fn))
	}
}

type machineRuleSpec struct {
	flagTest     bool
	captureEnd   uint8
	captureCount uint8
	captureCap   uint8
	restartDFA   uint8
	flagTestID   FlagID
	flagTestFn   func(data []byte, start, end int) bool
	expr         Expr
}

type machineSpec struct {
	id         MachineID
	name       string
	rules      []machineRuleSpec
	prefixes   []prefixRuleSpec
	lineStarts []linePrefixRuleSpec
	suffixes   []trimSuffixRuleSpec
	onAnyByte  ActionFunc
	onEOF      ActionFunc
}

// MachineBuilder registers pattern triggers, flag/slot emitters, prefix/line/suffix trees,
// parallel DFAs, and byte/EOF hooks scoped to a specific Ragel sub-machine.
type MachineBuilder struct {
	b *Builder
	m *machineSpec
}

// Module registers mod into b and records its module name.
func (b *Builder) Module(mod Module) *Builder {
	if b == nil || mod == nil {
		return b
	}
	b.modules = append(b.modules, mod.Name())
	mod.Register(b)
	return b
}

// Modules returns the ordered list of module names merged into this Builder.
func (b *Builder) Modules() []string {
	if b == nil {
		return nil
	}
	return append([]string(nil), b.modules...)
}

// CompileMerged registers all mods into a Builder and compiles them into one merged *Program.
func CompileMerged(mods ...Module) (*Program, error) {
	b := NewBuilder()
	for _, m := range mods {
		b.Module(m)
	}
	return b.Compile()
}

// CompileMergedWithOptions registers all mods into a Builder and compiles them with opts into one merged *Program.
func CompileMergedWithOptions(opts []minirehs.Option, mods ...Module) (*Program, error) {
	b := NewBuilder()
	for _, m := range mods {
		b.Module(m)
	}
	return b.Compile(opts...)
}

// Flag allocates and returns a new named FlagID (up to MaxFlags).
func (b *Builder) Flag(name string) FlagID {
	id := FlagID(b.numFlags)
	if int(id) >= MaxFlags {
		panic("ragel: FlagID limit (MaxFlags) exceeded")
	}
	b.numFlags++
	b.flagNames = append(b.flagNames, name)
	return id
}

// Slot allocates and returns a new named SlotID (up to MaxSlots).
func (b *Builder) Slot(name string) SlotID {
	id := SlotID(b.numSlots)
	if int(id) >= MaxSlots {
		panic("ragel: SlotID limit (MaxSlots) exceeded")
	}
	b.numSlots++
	b.slotNames = append(b.slotNames, name)
	return id
}

// Reg allocates and returns a new named RegID per-track register (up to MaxRegs).
func (b *Builder) Reg(name string) RegID {
	id := RegID(b.numRegs)
	if int(id) >= MaxRegs {
		panic("ragel: RegID limit (MaxRegs) exceeded")
	}
	b.numRegs++
	b.regNames = append(b.regNames, name)
	return id
}

// RegisterTrackState registers a zero-allocation per-track stateful sub-machine allocated once per Scratch.
func (b *Builder) RegisterTrackState(name string, autoStart bool, factory func() TrackState) SubMachineID {
	if factory == nil {
		panic("ragel: RegisterTrackState requires non-nil factory")
	}
	id := SubMachineID(len(b.trackStateSpecs))
	if int(id) >= MaxSubMachines {
		panic("ragel: SubMachineID limit (MaxSubMachines) exceeded")
	}
	b.trackStateSpecs = append(b.trackStateSpecs, trackStateSpec{
		id:        id,
		name:      name,
		autoStart: autoStart,
		factory:   factory,
	})
	return id
}

// SetRegionEOFFilter selects EOF-only callbacks on RegionScanner lanes.
// fn runs after all DFA end effects, before any TrackState.OnEOF. It sees
// the entered states and the states looked up via ActionCtx.TrackState on
// this track. Each bit corresponds to a SubMachineID. Clearing a bit must
// be safe even after earlier OnEOF callbacks have executed. Keep a bit
// when the decision depends on such a callback. fn must be read-only.
//
// The filter cannot wake an excluded state, filter a stepping observer,
// change Reset or reorder callbacks. Ordinary scans are unaffected.
func (b *Builder) SetRegionEOFFilter(fn func(ctx *ActionCtx, entered, accessed uint64) uint64) {
	if fn == nil || b.regionEOF != nil {
		panic("ragel: expected a single non-nil region EOF filter")
	}
	b.regionEOF = fn
}

// SubEOFGuard declares static O(1) preconditions for invoking an EOF-only
// TrackState's OnEOF hook. When none of the declared triggers hold (and
// either OrAccessed is false or the sub-machine was not accessed on this
// track), finalizeTrackEOF skips the sub-machine without constructing
// ActionCtx or invoking RegionEOFFilter.
type SubEOFGuard struct {
	RequireAnyFlags       []FlagID
	RequireReg            RegID
	HasRequireReg         bool
	RequireByteMask       [4]uint64
	HasByteMask           bool
	RejectByteMask        [4]uint64
	RejectByteMask2       [4]uint64
	HasRejectByteMask     bool
	HasRejectByteMask2    bool
	RejectFirstByte       byte // if non-zero, kill sub when firstNonWS>=0 && firstByte==RejectFirstByte
	AllowOnDecodedEscape  bool
	AllowOnDecodedComment bool // wake on TrackDecoded when CommentHits != 0
	AllowWrapByte         byte // if non-zero, allow when FirstByte==LastByte==AllowWrapByte && len>=AllowWrapMinLen
	AllowWrapMinLen       int
	RequireMinLen         int
	RequireMaxLen         int
	SkipTracks            uint8 // bitmask of 1<<TrackKind
	OrAccessed            bool
	OrActiveChain         bool
	OrMinNest             uint16 // when non-zero, wakes on TrackRaw if RawMaxBracketNest >= OrMinNest
	OrFlags               []FlagID
	OrMinWSRun            int32
	OrMinLen              int32
	Clauses               []SubEOFClause
	NeverEOF              bool
	// OrSubsets, when any slot has Enabled == true, wakes the sub-machine on any
	// track matching slot.Tracks whose length is within [slot.MinLen, slot.MaxLen],
	// satisfies (trackLen & int(slot.LenModMask)) == 0 when slot.LenModMask != 0,
	// whose byte-presence mask is a subset of slot.ByteMask, and which intersects
	// every non-zero mask in slot.ReqMasks.
	OrSubsets [2]SubEOFSubsetGuard
	// PostDecodeEOF schedules an EOFOnly TrackRaw sub-machine to execute after
	// inline decoding and TrackDecoded finalization complete, still observing
	// TrackRaw bytes/registers while seeing finalized decoded stats & tracks.
	PostDecodeEOF bool
}

// Generic radix decoded printability filter kinds for SubEOFSubsetGuard.
const (
	SubEOFDecodedNone    uint8 = 0
	SubEOFDecodedRadix64 uint8 = 1
	SubEOFDecodedRadix16 uint8 = 2
)

// SubEOFSubsetGuard describes a domain-neutral byte-alphabet and length
// precondition for waking an EOF-only TrackState.
type SubEOFSubsetGuard struct {
	Enabled              bool
	ByteMask             [4]uint64
	ReqMasks             [3][4]uint64
	StepMask             [4]uint64 // when StepStride > 0, every byte at offset 0, StepStride, 2*StepStride, ... must be in StepMask
	DecodedMask          [4]uint64 // when DecodedKind != 0, every decoded byte must be in DecodedMask unless MagicPrefix2 matched
	MagicPrefix2         [16]uint16
	AllowNulPrefix2      [8]uint16
	MinLen               int
	MaxLen               int
	Tracks               uint8
	LenModMask           uint8
	StepStride           uint8
	DecodedKind          uint8
	MagicPrefix2Count    uint8
	AllowNulPrefix2Count uint8
}

type compiledSubEOFSubset struct {
	enabled              bool
	tracks               uint8
	lenModMask           uint8
	stepStride           uint8
	decodedKind          uint8
	magicPrefix2Count    uint8
	allowNulPrefix2Count uint8
	minLen               int
	maxLen               int
	byteMask             [4]uint64
	reqMasks             [3][4]uint64
	stepMask             [4]uint64
	decodedMask          [4]uint64
	magicPrefix2         [16]uint16
	allowNulPrefix2      [8]uint16
}

func evalSubEOFSubsetDecoded(ss *compiledSubEOFSubset, buf []byte) bool {
	if ss.decodedKind == SubEOFDecodedRadix64 {
		n := len(buf)
		for n > 0 && buf[n-1] == '=' {
			n--
		}
		if n < 4 || (n&3) == 1 {
			return false
		}
		var acc uint32
		bits := 0
		out := 0
		var b0 byte
		allowNul := false
		for i := 0; i < n; i++ {
			c := buf[i]
			var v uint32
			switch {
			case c >= 'A' && c <= 'Z':
				v = uint32(c - 'A')
			case c >= 'a' && c <= 'z':
				v = uint32(c-'a') + 26
			case c >= '0' && c <= '9':
				v = uint32(c-'0') + 52
			case c == '+' || c == '-':
				v = 62
			case c == '/' || c == '_':
				v = 63
			default:
				return false
			}
			acc = (acc << 6) | v
			bits += 6
			if bits >= 8 {
				bits -= 8
				b := byte(acc >> uint(bits))
				if out == 0 {
					b0 = b
				} else if out == 1 {
					p2 := (uint16(b0) << 8) | uint16(b)
					for mi := uint8(0); mi < ss.magicPrefix2Count; mi++ {
						if ss.magicPrefix2[mi] == p2 {
							return true
						}
					}
					if ss.decodedMask[b0>>6]&(uint64(1)<<(b0&63)) == 0 ||
						ss.decodedMask[b>>6]&(uint64(1)<<(b&63)) == 0 {
						return false
					}
					for ni := uint8(0); ni < ss.allowNulPrefix2Count; ni++ {
						if ss.allowNulPrefix2[ni] == p2 {
							allowNul = true
							break
						}
					}
				} else {
					if ss.decodedMask[b>>6]&(uint64(1)<<(b&63)) == 0 && !(b == 0 && allowNul) {
						return false
					}
				}
				out++
			}
		}
		return out >= 4
	}
	if ss.decodedKind == SubEOFDecodedRadix16 {
		n := len(buf)
		if n < 4 || (n&1) != 0 {
			return false
		}
		hexVal := func(c byte) (byte, bool) {
			switch {
			case c >= '0' && c <= '9':
				return c - '0', true
			case c >= 'a' && c <= 'f':
				return c - 'a' + 10, true
			case c >= 'A' && c <= 'F':
				return c - 'A' + 10, true
			default:
				return 0, false
			}
		}
		h0, ok0 := hexVal(buf[0])
		l0, ok1 := hexVal(buf[1])
		h1, ok2 := hexVal(buf[2])
		l1, ok3 := hexVal(buf[3])
		if !ok0 || !ok1 || !ok2 || !ok3 {
			return false
		}
		b0 := (h0 << 4) | l0
		b1 := (h1 << 4) | l1
		p2 := (uint16(b0) << 8) | uint16(b1)
		for mi := uint8(0); mi < ss.magicPrefix2Count; mi++ {
			if ss.magicPrefix2[mi] == p2 {
				return true
			}
		}
		if ss.decodedMask[b0>>6]&(uint64(1)<<(b0&63)) == 0 ||
			ss.decodedMask[b1>>6]&(uint64(1)<<(b1&63)) == 0 {
			return false
		}
		for i := 4; i < n; i += 2 {
			hi, oka := hexVal(buf[i])
			lo, okb := hexVal(buf[i+1])
			if !oka || !okb {
				return false
			}
			b := (hi << 4) | lo
			if ss.decodedMask[b>>6]&(uint64(1)<<(b&63)) == 0 {
				return false
			}
		}
		return true
	}
	return true
}

// SubEOFPosCheck matches a single literal byte at Offset relative to FirstNonWS.
type SubEOFPosCheck struct {
	Offset uint8
	Byte   byte
}

// SubEOFClause is one conjunctive O(1) trigger clause; guard.Clauses is a disjunction.
type SubEOFClause struct {
	MinLen          int32
	MaxLen          int32
	ReqAllASCII     [2]uint64
	ReqAny          [3][4]uint64
	FirstByteMask   [4]uint64
	LastByteMask    [4]uint64
	PosChecks       [4]SubEOFPosCheck
	NumPosChecks    uint8
	RequireNoLeadWS bool
	RequireLeadWS   bool
	AllowAllWS      bool
	Tracks          uint8 // 0 = all non-skipped tracks; else bitmask of 1<<TrackKind
}

type compiledSubEOFClause struct {
	minLen      int32
	maxLen      int32
	numReqAny   uint8
	hasFirst    bool
	hasLast     bool
	reqNoLeadWS bool
	reqLeadWS   bool
	numPos      uint8
	tracks      uint8
	allowAllWS  bool
	reqAll      [2]uint64
	firstMask   [4]uint64
	lastMask    [2]uint64
	reqAny      [3][4]uint64
	posOff      [4]uint8
	posByte     [4]uint8
}

type subClauseBPTable struct {
	byteEnables [256]uint64
	firstOK     [256]uint64
	lastOK      [128]uint64
	trigUnion   [4]uint64
	trackMask   [3]uint64
	alwaysCand  uint64
	noLastMask  uint64
	allWSMask   uint64
	noFNWOK     uint64
	leadWS0OK   uint64
	leadWSGt0OK uint64
}

type compiledSubEOFGuard struct {
	id                    uint8
	bpIdx                 int8
	hasFlags              bool
	flagWordsMask         uint32
	flagMask              [FlagWords]uint64
	hasReg                bool
	regID                 RegID
	hasByteMask           bool
	hasRejectByteMask     bool
	hasRejectByteMask2    bool
	rejectFirstByte       byte
	allowOnDecodedEscape  bool
	allowOnDecodedComment bool
	allowWrapByte         byte
	allowWrapMinLen       int
	byteMask              [4]uint64
	rejectByteMask        [4]uint64
	rejectByteMask2       [4]uint64
	minLen                int
	maxLen                int
	skipTracks            uint8
	orAccessed            bool
	orActiveChain         bool
	orMinNest             uint16
	hasOrFlags            bool
	orFlagWordsMask       uint32
	orFlagMask            [FlagWords]uint64
	orMinWSRun            int32
	orMinLen              int32
	clauseStart           uint16
	clauseCount           uint16
	hasOrSubset           bool
	orSubsets             [2]compiledSubEOFSubset
}

// SetSubMachineEOFGuard attaches a static O(1) EOF precondition to an
// EOF-only TrackState registered on this builder.
func (b *Builder) SetSubMachineEOFGuard(id SubMachineID, g SubEOFGuard) {
	if int(id) >= len(b.trackStateSpecs) {
		panic("ragel: SetSubMachineEOFGuard invalid SubMachineID")
	}
	if b.subEOFGuards == nil {
		b.subEOFGuards = make(map[SubMachineID]SubEOFGuard)
	}
	b.subEOFGuards[id] = g
}

// DefineParallelDFA declaratively defines a finite-state machine stepped in parallel per track.
// Pure autoStart ParallelDFAs with compatible effects are automatically product-merged at compile time.
func (b *Builder) DefineParallelDFA(name string, autoStart bool, fn func(d *ParallelDFABuilder)) DFAID {
	id := DFAID(len(b.parallelDFAs))
	if int(id) >= MaxParallelDFAs {
		panic("ragel: DFAID limit (MaxParallelDFAs) exceeded")
	}
	spec := parallelDFASpec{
		id:          id,
		name:        name,
		autoStart:   autoStart,
		numStates:   1, // state 0 is always DFAStart
		transTarget: make(map[dfaTransKey]DFAState),
		transEff:    make(map[dfaTransKey][]DFAEffect),
	}
	if fn != nil {
		fn(&ParallelDFABuilder{spec: &spec})
	}
	b.parallelDFAs = append(b.parallelDFAs, spec)
	return id
}

// Mark attaches a FlagID emission to e so matching e automatically sets flag (overall & unfenced).
func (b *Builder) Mark(flag FlagID, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &flagWrapExpr{flag: flag, inner: e}
}

// Count attaches a SlotID counter increment (+delta) to e whenever e matches.
func (b *Builder) Count(slot SlotID, delta int32, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &countWrapExpr{slot: slot, delta: delta, inner: e}
}

// Action attaches an inline Ragel ActionFunc callback to e.
func (b *Builder) Action(fn ActionFunc, e Expr) Expr {
	if e == nil || fn == nil {
		return e
	}
	return &actionWrapExpr{fn: fn, inner: e}
}

// GuardLineStart constrains e to match only when MatchStart() == 0, or preceded by '\n'/'\r'/'\t',
// or preceded by ' ' that itself follows ' ', '\n', or '\t' (matches isAtLineOrIndentStart).
func (b *Builder) GuardLineStart(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardLineStart, inner: e}
}

// GuardNewlineStart constrains e to match only when MatchStart() == 0 or preceded by '\n'.
func (b *Builder) GuardNewlineStart(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardNewlineStart, inner: e}
}

// GuardExactLineStart constrains e to match only when MatchStart() == 0 or preceded by '\n' or '\r'.
func (b *Builder) GuardExactLineStart(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardExactLineStart, inner: e}
}

// GuardPrevNot constrains e to match only when MatchStart() == 0 or PrevByte() != forbid.
func (b *Builder) GuardPrevNot(forbid byte, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardPrevNot, argByte: forbid, inner: e}
}

// GuardNextNot constrains e to match only when MatchEnd() == len(track) or NextByte() != forbid.
func (b *Builder) GuardNextNot(forbid byte, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardNextNot, argByte: forbid, inner: e}
}

// GuardNotEntitySemicolon suppresses matches starting at ';' when preceded within 8 bytes
// by an HTML character entity prefix such as "&#34;" or "&quot;".
func (b *Builder) GuardNotEntitySemicolon(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardNotEntitySemicolon, inner: e}
}

// GuardPrevInSet constrains e to match only when MatchStart() > 0 and PrevByte() is in mask.
func (b *Builder) GuardPrevInSet(mask [4]uint64, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardPrevInSet, argMask: mask, inner: e}
}

// GuardNextInSet constrains e to match only when MatchEnd() < len(track) and NextByte() is in mask.
func (b *Builder) GuardNextInSet(mask [4]uint64, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardNextInSet, argMask: mask, inner: e}
}

// GuardPrevBoundary constrains e to match only when MatchStart() == 0 or PrevByte() is in mask.
func (b *Builder) GuardPrevBoundary(mask [4]uint64, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardPrevBoundary, argMask: mask, inner: e}
}

// GuardNextBoundary constrains e to match only when MatchEnd() == len(track) or NextByte() is in mask.
func (b *Builder) GuardNextBoundary(mask [4]uint64, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardNextBoundary, argMask: mask, inner: e}
}

// GuardOffsetBelow accepts matches whose start offset on this track is
// strictly below limit. A nonpositive limit excludes all matches.
func (b *Builder) GuardOffsetBelow(limit int32, e Expr) Expr {
	// MaxRegs cannot name a live register. Use the constant limit in both backends.
	return b.GuardOffsetBelowReg(MaxRegs, limit, e)
}

// GuardMinRemaining requires n bytes of lookahead after the match in
// the current track buffer. As with ActionCtx.Lookahead, a streaming
// decoded track may still be a prefix. A nonpositive n has no effect.
func (b *Builder) GuardMinRemaining(n int32, e Expr) Expr {
	if e == nil || n <= 0 {
		return e
	}
	return &guardWrapExpr{kind: guardMinRemaining, argLimit: n, inner: e}
}

// GuardOffsetBelowReg constrains e to match only when MatchStart() < limit, where limit is
// regs[reg] if regs[reg] > 0, or defaultLimit otherwise.
func (b *Builder) GuardOffsetBelowReg(reg RegID, defaultLimit int32, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardOffsetBelowReg, argReg: reg, argLimit: defaultLimit, inner: e}
}

// GuardTrack constrains e to match only on tracks enabled in tracks.
func (b *Builder) GuardTrack(tracks TrackMask, e Expr) Expr {
	if e == nil {
		return nil
	}
	tracks &= TrackMaskAll
	if tracks == TrackMaskAll {
		return e
	}
	return &guardWrapExpr{kind: guardTrack, argByte: byte(tracks), inner: e}
}

// GuardNotInFence constrains e to match only when the track is outside Markdown/HTML code fences.
func (b *Builder) GuardNotInFence(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardNotInFence, inner: e}
}

// GuardFlagClear constrains e to match only when flag has not yet been set on the current track.
func (b *Builder) GuardFlagClear(flag FlagID, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardFlagClear, argReg: RegID(flag), inner: e}
}

// GuardFlagSet constrains e to match only after flag has been set on the current track.
func (b *Builder) GuardFlagSet(flag FlagID, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardFlagSet, argReg: RegID(flag), inner: e}
}

// GuardAtEnd constrains e to match only when the match ends at the end of the track (mTo == len(track)).
func (b *Builder) GuardAtEnd(e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardAtEnd, inner: e}
}

// GuardMaxEnd constrains e to match only when the match ends at or before limit (mTo <= limit).
func (b *Builder) GuardMaxEnd(limit int32, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardMaxEnd, argLimit: limit, inner: e}
}

// GuardAtEndOrOffset constrains e to match only when the match ends at min(len(track), limit).
func (b *Builder) GuardAtEndOrOffset(limit int32, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardAtEndOrOffset, argLimit: limit, inner: e}
}

// GuardChainUnfencedHit constrains e to match only after chain has recorded at least one unfenced completion on the current track.
func (b *Builder) GuardChainUnfencedHit(chain ChainID, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{kind: guardChainUnfencedHit, argReg: RegID(chain), inner: e}
}

// GuardTagAttribute requires a preceding '<' and ASCII tag name within
// lookbehind bytes of the match, with no intervening '>'. The name must
// start with a letter and may continue with letters, digits, '-' or ':'.
// A control, space, slash or quote must follow the name, possibly as the
// first byte of the match. The match must end within reach bytes of the
// name's end. It matches only non-empty spans and never crosses '>'.
func (b *Builder) GuardTagAttribute(lookbehind uint16, maxName uint8, reach uint16, e Expr) Expr {
	if e == nil {
		return nil
	}
	return &guardWrapExpr{
		kind: guardTagAttribute, inner: e, argByte: maxName,
		argLimit: int32(lookbehind), argReg: RegID(reach),
	}
}

// GuardPrevTrimInSet constrains e to match only when MatchStart() < orBelowOffset, or when skipping
// backward past ASCII spaces/tabs (up to 40 bytes) reaches offset 0 (if allowSOI) or a byte in mask.
func (b *Builder) GuardPrevTrimInSet(mask [4]uint64, allowSOI bool, orBelowOffset int32, e Expr) Expr {
	if e == nil {
		return nil
	}
	var ab byte
	if allowSOI {
		ab = 1
	}
	return &guardWrapExpr{kind: guardPrevTrimInSet, argByte: ab, argLimit: orBelowOffset, argMask: mask, inner: e}
}

func (b *Builder) ensureMachine(id MachineID) *machineSpec {
	for len(b.machines) <= int(id) {
		mid := MachineID(len(b.machines))
		name := "main"
		if mid != 0 {
			name = "machine"
		}
		b.machines = append(b.machines, machineSpec{id: mid, name: name})
	}
	return &b.machines[id]
}

// DefineMachine registers a new named Ragel sub-machine and returns its MachineID.
func (b *Builder) DefineMachine(name string) MachineID {
	b.ensureMachine(MachineMain)
	id := MachineID(len(b.machines))
	b.machines = append(b.machines, machineSpec{id: id, name: name})
	return id
}

// InMachine configures standalone rules, flags, slots, and byte/EOF hooks inside sub-machine m.
func (b *Builder) InMachine(m MachineID, fn func(mb *MachineBuilder)) {
	if fn == nil {
		return
	}
	ms := b.ensureMachine(m)
	mb := &MachineBuilder{b: b, m: ms}
	fn(mb)
}

// RuleFlag registers a standalone rule inside MachineMain that sets flag whenever e matches.
func (b *Builder) RuleFlag(flag FlagID, e Expr) {
	if e == nil {
		return
	}
	ms := b.ensureMachine(MachineMain)
	ms.rules = append(ms.rules, machineRuleSpec{expr: b.Mark(flag, e)})
}

// RuleFlagIf sets flag when e matches and test accepts the byte range
// [start, end) on the matching track. The slice is borrowed and read-only.
// The predicate receives only the matching bytes and offsets. It must
// not retain the input or reenter the scanner. As with other rules, it
// may run concurrently on independent scratches.
func (b *Builder) RuleFlagIf(flag FlagID, e Expr, test func(data []byte, start, end int) bool) {
	if e == nil || test == nil {
		return
	}
	fn := func(c *ActionCtx) {
		if test(c.TrackBytes(), c.MatchStart(), c.MatchEnd()) {
			c.SetFlag(flag)
		}
	}
	ms := b.ensureMachine(MachineMain)
	ms.rules = append(ms.rules, machineRuleSpec{
		expr:       b.Action(fn, e),
		flagTest:   true,
		flagTestID: flag,
		flagTestFn: test,
	})
}

// RuleCount registers a standalone rule inside MachineMain that adds delta to slot whenever e matches.
func (b *Builder) RuleCount(slot SlotID, delta int32, e Expr) {
	if e == nil {
		return
	}
	ms := b.ensureMachine(MachineMain)
	ms.rules = append(ms.rules, machineRuleSpec{expr: b.Count(slot, delta, e)})
}

// CaptureEndOrCall stores the exclusive track end of a match in a zero
// register. When the register is occupied, or the end is not representable
// as a positive int32, it calls fn instead. The callback can read or clear
// the register just like a regular OnMatch action.
func (b *Builder) CaptureEndOrCall(r RegID, e Expr, fn ActionFunc) {
	if e == nil || fn == nil {
		return
	}
	if r >= MaxRegs {
		panic("ragel: invalid capture register")
	}
	act := func(c *ActionCtx) {
		if end := c.MatchEnd(); c.Reg(r) == 0 && end > 0 && end <= 0x7fffffff {
			c.SetReg(r, int32(end))
			return
		}
		fn(c)
	}
	ms := b.ensureMachine(MachineMain)
	ms.rules = append(ms.rules, machineRuleSpec{expr: b.Action(act, e), captureEnd: uint8(r + 1)})
}

// CaptureEndsOrCall appends up to cap exclusive match ends into consecutive
// registers [first .. first+cap-1] while tracking the occupied slot count in
// register count. When the window is full, or the end is not representable as
// a positive int32, it invokes fn instead. Pure native scanners execute the
// in-capacity path without yielding to Go.
func (b *Builder) CaptureEndsOrCall(first, count RegID, cap int, e Expr, fn ActionFunc) {
	if e == nil || fn == nil {
		return
	}
	if cap < 1 || cap > 32 || int(first)+cap > MaxRegs || count >= MaxRegs ||
		(count >= first && count < first+RegID(cap)) {
		panic("ragel: invalid capture register window")
	}
	act := func(c *ActionCtx) {
		if end := c.MatchEnd(); end > 0 && end <= 0x7fffffff {
			if cnt := int(c.Reg(count)); cnt >= 0 && cnt < cap {
				c.SetReg(first+RegID(cnt), int32(end))
				c.SetReg(count, int32(cnt+1))
				return
			}
		}
		fn(c)
	}
	ms := b.ensureMachine(MachineMain)
	ms.rules = append(ms.rules, machineRuleSpec{
		expr:         b.Action(act, e),
		captureEnd:   uint8(first + 1),
		captureCount: uint8(count + 1),
		captureCap:   uint8(cap),
	})
}

// RuleRestartDFA restarts ParallelDFA id at DFAStart whenever e matches,
// beginning transitions on the following byte. Pure DFAs execute natively in C99.
func (b *Builder) RuleRestartDFA(id DFAID, e Expr) {
	if e == nil {
		return
	}
	if int(id) >= MaxParallelDFAs {
		panic("ragel: invalid restart DFA")
	}
	act := func(c *ActionCtx) {
		c.RestartDFA(id)
	}
	ms := b.ensureMachine(MachineMain)
	ms.rules = append(ms.rules, machineRuleSpec{expr: b.Action(act, e), restartDFA: uint8(id + 1)})
}

// OnMatch registers a standalone rule inside MachineMain that invokes fn whenever e matches.
func (b *Builder) OnMatch(e Expr, fn ActionFunc) {
	if e == nil || fn == nil {
		return
	}
	ms := b.ensureMachine(MachineMain)
	ms.rules = append(ms.rules, machineRuleSpec{expr: b.Action(fn, e)})
}

// PrefixFlag registers declarative prefix-tree literals in MachineMain anchored at PrefixSOI or PrefixTrimSOI.
func (b *Builder) PrefixFlag(mode PrefixMode, caseless bool, flag FlagID, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).PrefixFlag(mode, caseless, flag, lits...)
}

// ExactTrimFlag registers declarative literals in MachineMain that match the entire whitespace-trimmed track.
func (b *Builder) ExactTrimFlag(caseless bool, flag FlagID, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).ExactTrimFlag(caseless, flag, lits...)
}

// OnPrefix registers declarative prefix-tree literals in MachineMain invoking fn on match.
func (b *Builder) OnPrefix(mode PrefixMode, caseless bool, fn ActionFunc, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).OnPrefix(mode, caseless, fn, lits...)
}

// OnPrefixTrack registers declarative prefix-tree literals restricted to tracks.
func (b *Builder) OnPrefixTrack(mode PrefixMode, tracks TrackMask, caseless bool, fn ActionFunc, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).OnPrefixTrack(mode, tracks, caseless, fn, lits...)
}

// OnPrefixTrackGuarded registers declarative prefix-tree literals restricted to
// tracks and skipped natively when guard rejects the track length or sub-machine.
func (b *Builder) OnPrefixTrackGuarded(mode PrefixMode, tracks TrackMask, caseless bool, guard PrefixGuard, fn ActionFunc, lits ...string) {
	if fn == nil || len(lits) == 0 || tracks&TrackMaskAll == 0 {
		return
	}
	var skipSub uint8
	if guard.HasSkipSub {
		if int(guard.SkipSub) >= MaxSubMachines {
			panic("ragel: invalid prefix skip sub-machine")
		}
		skipSub = uint8(guard.SkipSub) + 1
	}
	var maxLen int32
	if guard.MaxLen > 0 {
		if guard.MaxLen > 0x7fffffff {
			maxLen = 0x7fffffff
		} else {
			maxLen = int32(guard.MaxLen)
		}
	}
	b.ensureMachine(MachineMain)
	m := &b.machines[MachineMain]
	m.prefixes = append(m.prefixes, prefixRuleSpec{
		mode:     mode,
		tracks:   tracks & TrackMaskAll,
		caseless: caseless,
		skipSub:  skipSub,
		maxLen:   maxLen,
		fn:       fn,
		lits:     append([]string(nil), lits...),
	})
}

// PrefixEnterDFA is equivalent to OnPrefixTrack with a single EnterDFA
// action. A dormant DFA starts with the byte following the prefix. An
// already active DFA keeps its state and consumes the current byte.
// The native scanner can execute this action without yielding to Go.
func (b *Builder) PrefixEnterDFA(mode PrefixMode, tracks TrackMask, caseless bool, id DFAID, lits ...string) {
	if len(lits) == 0 || tracks&TrackMaskAll == 0 || id >= MaxParallelDFAs {
		return
	}
	b.ensureMachine(MachineMain)
	m := &b.machines[MachineMain]
	m.prefixes = append(m.prefixes, prefixRuleSpec{
		mode: mode, tracks: tracks & TrackMaskAll, caseless: caseless, enterDFA: uint8(id) + 1,
		fn:   func(c *ActionCtx) { c.EnterDFA(id) },
		lits: append([]string(nil), lits...),
	})
}

// LinePrefixAfterBreakEnterDFA is equivalent to OnLinePrefixAfterBreakTrack with
// a single EnterDFA action. The first byte after CR or LF starts a
// strict prefix. A dormant DFA consumes only bytes after that prefix.
func (b *Builder) LinePrefixAfterBreakEnterDFA(tracks TrackMask, caseless bool, id DFAID, lits ...string) {
	if len(lits) == 0 || tracks&TrackMaskAll == 0 || id >= MaxParallelDFAs {
		return
	}
	b.ensureMachine(MachineMain)
	m := &b.machines[MachineMain]
	m.lineStarts = append(m.lineStarts, linePrefixRuleSpec{
		afterBreak: true, tracks: tracks & TrackMaskAll, caseless: caseless, enterDFA: uint8(id) + 1,
		fn:   func(c *ActionCtx) { c.EnterDFA(id) },
		lits: append([]string(nil), lits...),
	})
}

// LinePrefixFlag registers declarative line-start prefix-tree literals in MachineMain.
func (b *Builder) LinePrefixFlag(allowLeadingWS bool, caseless bool, flag FlagID, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).LinePrefixFlag(allowLeadingWS, caseless, flag, lits...)
}

// OnLinePrefix registers declarative line-start prefix-tree literals in MachineMain invoking fn on match.
func (b *Builder) OnLinePrefix(allowLeadingWS bool, caseless bool, fn ActionFunc, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).OnLinePrefix(allowLeadingWS, caseless, fn, lits...)
}

// OnLinePrefixTrack registers declarative line-start prefix-tree literals restricted to tracks.
func (b *Builder) OnLinePrefixTrack(allowLeadingWS bool, tracks TrackMask, caseless bool, fn ActionFunc, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).OnLinePrefixTrack(allowLeadingWS, tracks, caseless, fn, lits...)
}

// OnLinePrefixAfterBreak invokes fn only for strict line prefixes
// immediately after CR or LF. The start of a track is not a line break.
// The match excludes the delimiter and uses offsets in the current track.
func (b *Builder) OnLinePrefixAfterBreak(caseless bool, fn ActionFunc, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).OnLinePrefixAfterBreak(caseless, fn, lits...)
}

// OnLinePrefixAfterBreakTrack restricts OnLinePrefixAfterBreak to tracks.
func (b *Builder) OnLinePrefixAfterBreakTrack(tracks TrackMask, caseless bool, fn ActionFunc, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).OnLinePrefixAfterBreakTrack(tracks, caseless, fn, lits...)
}

// TrimSuffixFlag registers declarative suffix literals in MachineMain equivalent to HasSuffix(TrimSpace(b), lit).
func (b *Builder) TrimSuffixFlag(caseless bool, flag FlagID, lits ...string) {
	b.ensureMachine(MachineMain)
	(&MachineBuilder{b: b, m: &b.machines[MachineMain]}).TrimSuffixFlag(caseless, flag, lits...)
}

// DefineParallelDFA forwards ParallelDFA registration from a MachineBuilder to its parent Builder.
func (mb *MachineBuilder) DefineParallelDFA(name string, autoStart bool, fn func(d *ParallelDFABuilder)) DFAID {
	return mb.b.DefineParallelDFA(name, autoStart, fn)
}

// RuleFlag registers a standalone flag-marking rule scoped to this MachineBuilder.
func (mb *MachineBuilder) RuleFlag(flag FlagID, e Expr) {
	if e == nil {
		return
	}
	mb.m.rules = append(mb.m.rules, machineRuleSpec{expr: mb.b.Mark(flag, e)})
}

// RuleCount registers a standalone counter-incrementing rule scoped to this MachineBuilder.
func (mb *MachineBuilder) RuleCount(slot SlotID, delta int32, e Expr) {
	if e == nil {
		return
	}
	mb.m.rules = append(mb.m.rules, machineRuleSpec{expr: mb.b.Count(slot, delta, e)})
}

// OnMatch registers a callback rule scoped to this MachineBuilder.
func (mb *MachineBuilder) OnMatch(e Expr, fn ActionFunc) {
	if e == nil || fn == nil {
		return
	}
	mb.m.rules = append(mb.m.rules, machineRuleSpec{expr: mb.b.Action(fn, e)})
}

// PrefixFlag compiles lits into the SOI or TrimSOI prefix-tree DFA for this sub-machine and sets flag on match.
func (mb *MachineBuilder) PrefixFlag(mode PrefixMode, caseless bool, flag FlagID, lits ...string) {
	if len(lits) == 0 {
		return
	}
	mb.m.prefixes = append(mb.m.prefixes, prefixRuleSpec{
		mode:     mode,
		caseless: caseless,
		hasFlag:  true,
		flag:     flag,
		lits:     append([]string(nil), lits...),
	})
}

// ExactTrimFlag compiles lits into the TrimSOI prefix-tree DFA and commits flag at EOF only if nothing
// other than ASCII whitespace follows the match.
func (mb *MachineBuilder) ExactTrimFlag(caseless bool, flag FlagID, lits ...string) {
	if len(lits) == 0 {
		return
	}
	mb.m.prefixes = append(mb.m.prefixes, prefixRuleSpec{
		mode:      PrefixTrimSOI,
		caseless:  caseless,
		exactTrim: true,
		hasFlag:   true,
		flag:      flag,
		lits:      append([]string(nil), lits...),
	})
}

// OnPrefix compiles lits into the SOI or TrimSOI prefix-tree DFA and invokes fn(ctx) on match.
func (mb *MachineBuilder) OnPrefix(mode PrefixMode, caseless bool, fn ActionFunc, lits ...string) {
	mb.OnPrefixTrack(mode, TrackMaskAll, caseless, fn, lits...)
}

// OnPrefixTrack compiles lits into the SOI or TrimSOI prefix-tree DFA restricted to tracks.
func (mb *MachineBuilder) OnPrefixTrack(mode PrefixMode, tracks TrackMask, caseless bool, fn ActionFunc, lits ...string) {
	tracks &= TrackMaskAll
	if len(lits) == 0 || fn == nil || tracks == 0 {
		return
	}
	mb.m.prefixes = append(mb.m.prefixes, prefixRuleSpec{
		mode:     mode,
		tracks:   tracks,
		caseless: caseless,
		fn:       fn,
		lits:     append([]string(nil), lits...),
	})
}

// LinePrefixFlag compiles lits into the line-start prefix-tree DFA for this sub-machine and sets flag on match.
func (mb *MachineBuilder) LinePrefixFlag(allowLeadingWS bool, caseless bool, flag FlagID, lits ...string) {
	if len(lits) == 0 {
		return
	}
	mb.m.lineStarts = append(mb.m.lineStarts, linePrefixRuleSpec{
		allowLeadingWS: allowLeadingWS,
		tracks:         TrackMaskAll,
		caseless:       caseless,
		hasFlag:        true,
		flag:           flag,
		lits:           append([]string(nil), lits...),
	})
}

// OnLinePrefix compiles lits into the line-start prefix-tree DFA and invokes fn(ctx) on match.
func (mb *MachineBuilder) OnLinePrefix(allowLeadingWS bool, caseless bool, fn ActionFunc, lits ...string) {
	mb.onLinePrefix(allowLeadingWS, false, TrackMaskAll, caseless, fn, lits)
}

// OnLinePrefixTrack compiles lits into the line-start prefix-tree DFA restricted to tracks.
func (mb *MachineBuilder) OnLinePrefixTrack(allowLeadingWS bool, tracks TrackMask, caseless bool, fn ActionFunc, lits ...string) {
	mb.onLinePrefix(allowLeadingWS, false, tracks, caseless, fn, lits)
}

func (mb *MachineBuilder) onLinePrefix(allowLeadingWS, afterBreak bool, tracks TrackMask, caseless bool, fn ActionFunc, lits []string) {
	tracks &= TrackMaskAll
	if len(lits) == 0 || fn == nil || tracks == 0 {
		return
	}
	mb.m.lineStarts = append(mb.m.lineStarts, linePrefixRuleSpec{
		afterBreak:     afterBreak,
		allowLeadingWS: allowLeadingWS,
		tracks:         tracks,
		caseless:       caseless,
		fn:             fn,
		lits:           append([]string(nil), lits...),
	})
}

// OnLinePrefixAfterBreak is the sub-machine version of Builder.OnLinePrefixAfterBreak.
func (mb *MachineBuilder) OnLinePrefixAfterBreak(caseless bool, fn ActionFunc, lits ...string) {
	mb.onLinePrefix(false, true, TrackMaskAll, caseless, fn, lits)
}

// OnLinePrefixAfterBreakTrack restricts OnLinePrefixAfterBreak to tracks.
func (mb *MachineBuilder) OnLinePrefixAfterBreakTrack(tracks TrackMask, caseless bool, fn ActionFunc, lits ...string) {
	mb.onLinePrefix(false, true, tracks, caseless, fn, lits)
}

// TrimSuffixFlag compiles lits into this sub-machine's Aho-Corasick DFA as trailing-whitespace-tolerant
// suffix recognizers, committing flag at EOF when no non-whitespace bytes follow the match.
func (mb *MachineBuilder) TrimSuffixFlag(caseless bool, flag FlagID, lits ...string) {
	if len(lits) == 0 {
		return
	}
	mb.m.suffixes = append(mb.m.suffixes, trimSuffixRuleSpec{
		caseless: caseless,
		flag:     flag,
		lits:     append([]string(nil), lits...),
	})
}

// OnAnyByte registers a per-byte callback invoked on every byte processed while this sub-machine is active.
func (mb *MachineBuilder) OnAnyByte(fn ActionFunc) {
	mb.m.onAnyByte = fn
}

// OnEOF registers a callback invoked at end-of-stream if this sub-machine is active.
func (mb *MachineBuilder) OnEOF(fn ActionFunc) {
	mb.m.onEOF = fn
}

// StreamOptions configures optional inline decoding, morphology statistics, window entropy,
// and N-gram sketch collection during a single-pass Program.ScanStream execution.
type StreamOptions struct {
	// Trailing subscribes to the ending alphabet on raw and decoded
	// tracks, gated by the first byte of the original field.
	Trailing              *TrailingClass
	EnableInlineDecode    bool
	MaxDecodeBytes        int
	EnableBase64Peek      bool
	CollectMorphology     bool
	RoleLUT               *[256]uint8 // byte to role 0..5, checked before collecting morphology
	EnableSyntaxWindow    bool        // track the densest raw punctuation window
	EnableWindowEntropy   bool
	EnableSketch12        bool
	SkipSubMachines       uint64
	LazyEOFSubMachines    uint64
	RoleSkipSubMachines   *[MaxFieldRoles]uint64
	FastIdentVetoMasks    *[8][2]uint64
	FastPrefix4Veto       *[4]uint32
	SkipLegacyMaterialize bool
	// ContentMinBytes enables extra raw run statistics and exact byte
	// histograms for inputs at least this long. Zero disables collection.
	// See Scratch.ContentStats. No second scan is made at selection time.
	ContentMinBytes int
	// CollectChainPositions tracks distinct unfenced completion ends.
	// See Scratch.TrackChainPositions. This does not retain input bytes.
	CollectChainPositions bool
	// CollectRawLayout indexes the separators of short raw inputs.
	// See Scratch.RawLayout for the exact bounds and overflow behavior.
	CollectRawLayout bool
	// CollectDecodedLayout indexes each short decoded track independently.
	// It does not turn on decoding. See Scratch.TrackLayout.
	CollectDecodedLayout bool
	// ExtendedLayout raises the separator limit to MaxRunSeparators on
	// tracks selected above. Use Scratch.TrackRuns for the wider index.
	// The existing RawLayout and TrackLayout views keep their short limit.
	ExtendedLayout bool
	// CompactLargeOffsets reduces the growth of the offset tables for
	// long decoded inputs from about 3 to 0.69 bytes per byte of decoder
	// capacity. The tables retain their high-water mark and enough space
	// for shorter lanes. Use this for sparse evidence lookups. Leave it
	// disabled for frequent per-byte NormRawRange calls.
	CompactLargeOffsets bool
	// EnableMorpheme collects the bounded single-pass C99/Go MorphemeSummary
	// (lexical atoms, 24 boundary evidence classes, MagKey, 16-depth operator-precedence
	// shift-reduce composites, TopIsland, and 2-gram/3-gram structural pair cues)
	// into Scratch.Morpheme during ScanStream / ScanStreamBatch.
	EnableMorpheme bool
	// LazyMorpheme defers EnableMorpheme collection during ScanStream / ScanStreamBatch
	// until Program.EnsureMorpheme(sc, raw) is explicitly requested on that lane.
	LazyMorpheme bool
	// LazySpectrum defers publication of window entropy and reduction of
	// gram counts. Gathering both is part of the original stream. Use
	// RegionFacts.DeferredSketch inside a delivery, or Program.EnsureSpectrum
	// for standalone statistics. Content subscribers request eager outputs.
	LazySpectrum bool
	// MinC99Bytes optionally raises the minimum input / arena byte floor required
	// before crossing CGO into the C99 kernel (0 uses package default).
	MinC99Bytes int
	// EnableZeroSignalFast requests inline certification on the ZeroSignal
	// variants of RegionScanner.Push. Batch execution uses the same contract.
	// Candidates are bounded printable ASCII regions
	// (raw or single-layer URL-encoded) that produce zero reject flags, zero slots,
	// zero chains, zero registers, and zero Base64 extractions.
	// Both backends use the ordinary stream once. For a certified lane,
	// ZeroSignalCertified is true and full histogram, role, entropy and
	// Sketch12 synthesis is deferred until RegionScanner.MaterializeCurrent.
	// A failed certification supplies the complete result of that same scan.
	EnableZeroSignalFast bool
	// ZeroSignalRejectFlags adds to the program's disqualifying FlagID bits
	// for this message. Begin copies this mask. A match requires a full scan.
	ZeroSignalRejectFlags *[FlagWords]uint64
	// NarrowingText optionally evaluates a caller-declared TextPlan over the
	// bounded narrowed cast window when UTF-16->8-bit narrowing occurs.
	NarrowingText *TextPlan
	// NarrowingMask optionally evaluates caller-declared literal bits over
	// bounded narrowed cast windows without exposing input slices.
	NarrowingMask *LiteralMask
}

// NarrowCluster* bits describe structural proximity and paired-syntax
// properties observed inside bounded UTF-16->8-bit narrowed windows.
const (
	NarrowClusterExpr uint8 = 1 << iota
	NarrowClusterAngle
	NarrowClusterSemiSlash
	NarrowClusterQuoteEq
	NarrowClusterPaired
	NarrowClusterTagName
)

// NarrowingFacts summarizes non-ASCII / high-codepoint UTF-16 -> 8-bit narrowing
// observations accumulated in single pass during ScanStream.
type NarrowingFacts struct {
	Count            int
	NulCount         int
	CRLFCount        int
	OpCount          int
	FirstOffset      int
	LastOffset       int
	WindowMask       [4]uint64
	TextWords        uint64
	ChangedWords     uint64
	TextClasses      uint64
	TextForms        uint64
	NulPrefixWords   uint64
	NulPrefixClasses uint64
	AfterCRLFWords   uint64
	AfterCRLFClasses uint64
	AfterCRLFChanged uint64
	Mask             [2]uint64
	PlainMask        [2]uint64
	ChangedMask      [2]uint64
	TokenEndMask     [2]uint64
	TokenEndPlain    [2]uint64
	NulPrefixMask    [2]uint64
	NulTerminalMask  [2]uint64
	AfterCRLFMask    [2]uint64
	AfterCRLFPlain   [2]uint64
	ClusterFlags     uint8
	NarrowedQuotes   int
	HasNulTrail      bool
	HexFolded        bool
	HasNarrowedSep   bool
	WordRejected     bool
	HasText          bool
}

// Lexical BehaviorWitness bit definitions packed in StreamStats.BehaviorWitness.
// Bits [0..15] summarize TrackRaw; bits [16..31] summarize TrackDecoded (when HasDecoded && NormLen > 0).
const (
	WitnessDotDot          uint32 = 1 << 0  // ".."
	WitnessSlashPair       uint32 = 1 << 1  // "//", ":/", "/.", "./"
	WitnessSemiOrBackslash uint32 = 1 << 2  // ";.", ";/", "\\"
	WitnessSpaceFlag       uint32 = 1 << 3  // " -", "\t-", " /", "\t/", or leading '-' with space/'='
	WitnessTailExt         uint32 = 1 << 4  // '.' in last 8 trimmed bytes or trailing '.'/' '/'\t'
	WitnessColonToken      uint32 = 1 << 5  // ':' preceded by [A-Za-z0-9_-]
	WitnessProtoToken      uint32 = 1 << 6  // '['+']', or caller-configured token substrings in WitnessSpec
	WitnessMagicLead       uint32 = 1 << 7  // leading "0x" hex prefix, or caller-configured prefixes in WitnessSpec
	WitnessCallOrMacro     uint32 = 1 << 8  // "${", "$(", "{{", "{%", "<%", "<!", "</", "<alpha", or '('
	WitnessQuoteOrComment  uint32 = 1 << 9  // '\'', '"', '`', "/*", "--", "&#"
	WitnessMultiAssign     uint32 = 1 << 10 // '=' with '&', ';', ',', ' ', or multiple non-pad '='
	WitnessControlOrHigh   uint32 = 1 << 11 // byte < 0x20 or >= 0x7f
	WitnessB64OrHexRun     uint32 = 1 << 12 // 8..384B pure B64/pct token or >=16B mixed B64 candidate
	WitnessLeadSlashOrCmd  uint32 = 1 << 13 // leading '/', '\\', '~', or caller-configured leading words in WitnessSpec

	WitnessNormShift = 16
	WitnessRawAll    = uint32(0xffff)
)

// WitnessAny expands a raw Witness* mask to test either TrackRaw [0..15] or TrackDecoded [16..31].
func WitnessAny(mask uint32) uint32 {
	return mask | (mask << WitnessNormShift)
}

// StreamStats holds zero-allocation morphology, lexical balance, UTF-8 validity,
// sliding-window entropy, inline decoding telemetry, and 12d N-gram sketches collected
// during Program.ScanStream.
type StreamStats struct {
	SyntaxWindow SyntaxWindow
	BytesTotal   int
	Freq         [256]uint16
	HeadRoles    [6]int
	TailRoles    [6]int
	Trans        [36]int

	Digits        int
	Alphas        int
	Uppers        int
	Lowers        int
	HexChars      int
	B64Chars      int
	Spaces        int
	WeirdSpaces   int
	Ctrls         int
	HighBytes     int
	Symbols       int
	DistinctSyms  int
	Slashes       int
	Backslashes   int
	QuotesSingle  int
	QuotesDouble  int
	QuotesTick    int
	Vowels        int
	CaseFlips     int
	AlphaAdj      int
	RepeatAdj     int
	PeriodicAdj   int
	TokenSwitches int

	RawMaxBracketNest int
	RawBracketImb     int

	HasFences        bool
	LexUnclosedQuote bool
	LexBracketImb    int

	ValidUTF8 bool

	HasWinEntropy bool
	MinWinEntropy float64
	MaxWinEntropy float64

	HasDecoded       bool
	QueryPlusDecoded bool // At least one raw '+' was inferred to be a query space.
	// SingleLayerURL is true when inline decoding completed over the full input
	// in exactly one URL percent-decode layer (optionally with QueryPlusDecoded)
	// with zero non-URL escapes, zero NULs, zero comments, and zero residual '%'.
	SingleLayerURL bool
	// URLDecodedUpper is true when Stage-0 URL decoding observed at least one
	// literal or percent-decoded uppercase ASCII letter ('A'..'Z') prior to case folding.
	URLDecodedUpper bool
	NormLen         int
	URLEncBytes     int
	HTMLEntCount    int
	HexUniEsc       int
	// Subsets of HexUniEsc and HTMLEntCount across all decoding layers.
	// Count only lower-case \u00HH and semicolon-terminated numeric
	// references for printable ASCII. These do not imply a JSON or HTML
	// container, or that the entire input was decoded.
	JSONASCIIEscapes, HTMLNumericASCII int
	EvasionUnicodeHits                 int
	BidiMarkHits                       int // Subset of EvasionUnicodeHits due to U+200E (LRM) and U+200F (RLM).
	// LatinFoldHits counts U+010A and U+010D folded to LF and CR next
	// to an ASCII letter on the same decoder stage. LatinInfixHits is
	// the subset between two letters. Both are observations only. The
	// canonical track and EvasionUnicodeHits still include every fold.
	LatinFoldHits, LatinInfixHits int
	CommentHits                   int
	NullBytes                     int
	NestedLayers                  int
	B64Len                        int
	RawDecodeFlags                DecodeFlags
	NormDecodeFlags               DecodeFlags

	RawTrim  TrackTrimStats
	NormTrim TrackTrimStats

	RawMaxWSRun       int
	NormMaxWSRun      int
	RawIndentedLines  int
	NormIndentedLines int

	Q1ByteMask [4]uint64
	Q1Len      int
	Q1NulCount int
	Q1Changed  bool

	Narrowing NarrowingFacts

	NormDigits    int
	NormAlphas    int
	NormVowels    int
	NormBlanks    int
	NormSpaces    int
	NormNewlines  int
	NormSlashes   int
	NormHighBytes int
	// NormLetterBytes counts UTF-8 bytes belonging to non-ASCII Unicode
	// letters. Compare with NormHighBytes only for a valid normalized
	// track. ASCII letters remain in NormAlphas.
	NormLetterBytes   int
	NormOverlongLeads int // illegal two-byte UTF-8 lead bytes (C0, C1) in the normalized stream
	NormSymbols       int
	NormValidUTF8     bool

	RawSketch12  [12]float32
	NormSketch12 [12]float32
	B64Sketch12  [12]float32

	RawByteMask  [4]uint64
	NormByteMask [4]uint64
	// NormPrefix counts the declared byte sets on the final normalized prefix.
	NormPrefix [4]uint16

	// ZeroSignalCertified identifies a region certified by EnableZeroSignalFast
	// with full histogram, role, entropy and Sketch12 synthesis still deferred.
	ZeroSignalCertified bool
	// FastScalarCertified identifies a region certified by FastScalarPolicy
	// in single-pass C99/Go fast-scalar mode with ScalarClass populated.
	FastScalarCertified bool
	ScalarClass         ScalarClass
	// BehaviorWitness is lazy. Call Scratch.EnsureBehaviorWitness with the
	// current raw region before reading it. A zero value before that call
	// does not establish the absence of a witness.
	// It packs 16 lexical witness bits on TrackRaw in [0..15]
	// and the same 16 bits on TrackDecoded (when HasDecoded && NormLen > 0) in [16..31].
	BehaviorWitness uint32
}

// TrackTrimStats records whitespace-trimmed slice boundaries and interior counts in a single forward pass.
type TrackTrimStats struct {
	FirstNonWS   int
	LastNonWS    int
	TrimLen      int
	LeadWS       int
	TrailWS      int
	FirstByte    byte
	LastByte     byte
	LeadIdent64  bool
	TrimSpaces   int
	TrimNewlines int
}

func hasLeadIdent64(b []byte) bool {
	if len(b) < 256 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := b[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// BuildByteSetMask precomputes a 256-bit byte membership mask for O(1) StreamStats or slice byte-set tests.
func BuildByteSetMask(chars string) [4]uint64 {
	var m [4]uint64
	for i := 0; i < len(chars); i++ {
		c := chars[i]
		m[c>>6] |= uint64(1) << (c & 63)
	}
	return m
}

// HasAnyByteInSlice checks in one forward pass whether b contains any byte enabled in mask.
func HasAnyByteInSlice(b []byte, mask *[4]uint64) bool {
	if mask == nil {
		return false
	}
	m0, m1, m2, m3 := mask[0], mask[1], mask[2], mask[3]
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch c >> 6 {
		case 0:
			if (m0 & (uint64(1) << (c & 63))) != 0 {
				return true
			}
		case 1:
			if (m1 & (uint64(1) << (c & 63))) != 0 {
				return true
			}
		case 2:
			if (m2 & (uint64(1) << (c & 63))) != 0 {
				return true
			}
		case 3:
			if (m3 & (uint64(1) << (c & 63))) != 0 {
				return true
			}
		}
	}
	return false
}

// HasAnyRawByte tests in O(1) (4 word bitwise ANDs) whether any byte in mask occurred in raw input.
func (st *StreamStats) HasAnyRawByte(mask *[4]uint64) bool {
	if st == nil || mask == nil {
		return false
	}
	return (st.RawByteMask[0]&mask[0]) != 0 ||
		(st.RawByteMask[1]&mask[1]) != 0 ||
		(st.RawByteMask[2]&mask[2]) != 0 ||
		(st.RawByteMask[3]&mask[3]) != 0
}

// ActiveNUL answers for one spelling only. NullBytes counts decoder
// events too, including removed bytes that reached neither spelling.
func (st *StreamStats) ActiveNUL(normal bool) bool {
	if normal && st.HasDecoded {
		return st.NormByteMask[0]&1 != 0
	}
	return st.RawByteMask[0]&1 != 0
}

// HasAnyActiveByte tests in O(1) against NormByteMask when useNorm && st.HasDecoded, else RawByteMask.
func (st *StreamStats) HasAnyActiveByte(useNorm bool, mask *[4]uint64) bool {
	if st == nil || mask == nil {
		return false
	}
	if useNorm && st.HasDecoded {
		return (st.NormByteMask[0]&mask[0]) != 0 ||
			(st.NormByteMask[1]&mask[1]) != 0 ||
			(st.NormByteMask[2]&mask[2]) != 0 ||
			(st.NormByteMask[3]&mask[3]) != 0
	}
	return (st.RawByteMask[0]&mask[0]) != 0 ||
		(st.RawByteMask[1]&mask[1]) != 0 ||
		(st.RawByteMask[2]&mask[2]) != 0 ||
		(st.RawByteMask[3]&mask[3]) != 0
}

// ActionCtx provides zero-allocation bounded lookaround, flag/slot mutation,
// match vetoing, and Ragel control-flow transitions (FGoto/FCall/FRet/FHold)
// inside ActionFunc callbacks.
type ActionCtx struct {
	sc        *Scratch
	tr        *trackRuntime
	trackKind TrackKind
	raw       []byte
	trackBuf  []byte
	curByte   byte
	mFrom     int
	mTo       int
	rawFrom   int
	rawTo     int
	vetoed    bool
	jmpOp     uint8 // 0=none, 1=goto, 2=call, 3=ret
	jmpTarget MachineID
	hold      bool
}

const (
	jmpNone uint8 = 0
	jmpGoto uint8 = 1
	jmpCall uint8 = 2
	jmpRet  uint8 = 3
)

func (c *ActionCtx) Track() TrackKind     { return c.trackKind }
func (c *ActionCtx) CurrentByte() byte    { return c.curByte }
func (c *ActionCtx) MatchStart() int      { return c.mFrom }
func (c *ActionCtx) MatchEnd() int        { return c.mTo }
func (c *ActionCtx) RawStart() int        { return c.rawFrom }
func (c *ActionCtx) RawEnd() int          { return c.rawTo }
func (c *ActionCtx) RawLen() int          { return len(c.raw) }
func (c *ActionCtx) TrackLen() int        { return len(c.trackBuf) }
func (c *ActionCtx) RawInput() []byte     { return c.raw }
func (c *ActionCtx) TrackBytes() []byte   { return c.trackBuf }
func (c *ActionCtx) Scratch() *Scratch    { return c.sc }
func (c *ActionCtx) Stats() *StreamStats  { return &c.sc.Stats }
func (c *ActionCtx) FieldRole() FieldRole { return c.sc.fieldRole }

// ClassifyTrack runs a compiled whole-buffer ASCIIClassifier over the active
// track bytes inside a callback without exposing raw slices.
func (c *ActionCtx) ClassifyTrack(plan *ASCIIClassifier) uint64 {
	if c == nil || plan == nil {
		return 0
	}
	return plan.Classify(c.trackBuf)
}

// ClassifyTrackPrefix runs a compiled ASCIIClassifier over the exact n-byte
// prefix of the active track without exposing raw slices.
func (c *ActionCtx) ClassifyTrackPrefix(plan *ASCIIClassifier, n int) uint64 {
	if c == nil || plan == nil || n <= 0 || len(c.trackBuf) < n {
		return 0
	}
	return plan.Classify(c.trackBuf[:n])
}
func (c *ActionCtx) MatchedBytes() []byte {
	if c.mFrom < 0 || c.mTo > len(c.trackBuf) || c.mFrom > c.mTo {
		return nil
	}
	return c.trackBuf[c.mFrom:c.mTo]
}
func (c *ActionCtx) PrevByte() byte {
	if c.mFrom <= 0 || c.mFrom > len(c.trackBuf) {
		return 0
	}
	return c.trackBuf[c.mFrom-1]
}
func (c *ActionCtx) NextByte() byte {
	if c.mTo < 0 || c.mTo >= len(c.trackBuf) {
		return 0
	}
	return c.trackBuf[c.mTo]
}
func (c *ActionCtx) TrackByteAt(pos int) (byte, bool) {
	if pos < 0 || pos >= len(c.trackBuf) {
		return 0, false
	}
	return c.trackBuf[pos], true
}

func (c *ActionCtx) Lookbehind(maxBytes int) []byte {
	if maxBytes <= 0 || c.mFrom <= 0 {
		return nil
	}
	lo := c.mFrom - maxBytes
	if lo < 0 {
		lo = 0
	}
	hi := c.mFrom
	if hi > len(c.trackBuf) {
		hi = len(c.trackBuf)
	}
	if lo >= hi {
		return nil
	}
	return c.trackBuf[lo:hi]
}
func (c *ActionCtx) Lookahead(maxBytes int) []byte {
	if maxBytes <= 0 || c.mTo < 0 || c.mTo >= len(c.trackBuf) {
		return nil
	}
	hi := c.mTo + maxBytes
	if hi > len(c.trackBuf) {
		hi = len(c.trackBuf)
	}
	if c.mTo >= hi {
		return nil
	}
	return c.trackBuf[c.mTo:hi]
}
func (c *ActionCtx) AtLineStart() bool {
	if c.mFrom <= 0 {
		return true
	}
	prev := c.trackBuf[c.mFrom-1]
	if prev == '\n' || prev == '\r' || prev == '\t' {
		return true
	}
	if prev == ' ' && c.mFrom >= 2 {
		p2 := c.trackBuf[c.mFrom-2]
		return p2 == ' ' || p2 == '\n' || p2 == '\t'
	}
	return false
}
func (c *ActionCtx) Context() ContextFlag       { return c.tr.ctx }
func (c *ActionCtx) SetContext(ctx ContextFlag) { c.tr.ctx = ctx }
func (c *ActionCtx) InCodeFence() bool          { return (c.tr.ctx & CtxCodeFenceMask) != 0 }
func (c *ActionCtx) QuoteState() byte           { return c.sc.curQuoteByte }
func (c *ActionCtx) BracketDepth() int          { return c.sc.curBracketDepth }

// UnfencedSpan returns the last completed unfenced span on this track, if any.
func (c *ActionCtx) UnfencedSpan(id ChainID) (int32, int32, bool) {
	if c == nil || c.tr == nil || int(id) >= len(c.tr.unfencedHits) || c.tr.unfencedHits[id] == 0 {
		return -1, -1, false
	}
	return c.tr.unfencedSpanFrom[id], c.tr.unfencedSpanTo[id], true
}

// UnfencedHits returns the number of unfenced completions for chain id on this track.
func (c *ActionCtx) UnfencedHits(id ChainID) uint16 {
	if c == nil || c.tr == nil || int(id) >= len(c.tr.unfencedHits) {
		return 0
	}
	return c.tr.unfencedHits[id]
}

// IntersectsChains reports whether any chain in mask has advanced on this track.
func (c *ActionCtx) IntersectsChains(mask *[DirtyChainWords]uint64) bool {
	if c == nil || c.tr == nil || mask == nil {
		return false
	}
	for i := 0; i < DirtyChainWords; i++ {
		if c.tr.dirtyChainMask[i]&mask[i] != 0 {
			return true
		}
	}
	return false
}

// OnlyUnfencedHits reports whether every chain with an unfenced completion on this
// track is included in the 64-bit allowed mask.
func (c *ActionCtx) OnlyUnfencedHits(allowed uint64) bool {
	if c == nil || c.tr == nil {
		return true
	}
	v := c.tr.dirtyChainMask[0] &^ allowed
	for v != 0 {
		cid := bits.TrailingZeros64(v)
		v &= v - 1
		if cid < len(c.tr.unfencedHits) && c.tr.unfencedHits[cid] > 0 {
			return false
		}
	}
	for w := 1; w < DirtyChainWords; w++ {
		m := c.tr.dirtyChainMask[w]
		for m != 0 {
			cid := w*64 + bits.TrailingZeros64(m)
			m &= m - 1
			if cid < len(c.tr.unfencedHits) && c.tr.unfencedHits[cid] > 0 {
				return false
			}
		}
	}
	return true
}

// HasAnyChain reports whether any multi-step chain has advanced on this track.
func (c *ActionCtx) HasAnyChain() bool {
	if c == nil || c.tr == nil {
		return false
	}
	return c.tr.dirtyChainMask != [DirtyChainWords]uint64{}
}
func (c *ActionCtx) Machine() MachineID { return c.tr.curMachine }
func (c *ActionCtx) CallDepth() int     { return c.tr.callTop }

func (c *ActionCtx) SetFlag(f FlagID) {
	if w := f >> 6; w < FlagWords {
		bit := uint64(1) << (f & 63)
		c.tr.flags[w] |= bit
		if (c.tr.ctx & CtxCodeFenceMask) == 0 {
			c.tr.unfFlags[w] |= bit
		}
		c.tr.dirtyFlagWords |= uint32(1) << w
	}
}
func (c *ActionCtx) ClearFlag(f FlagID) {
	if w := f >> 6; w < FlagWords {
		bit := uint64(1) << (f & 63)
		c.tr.flags[w] &^= bit
		c.tr.unfFlags[w] &^= bit
	}
}
func (c *ActionCtx) HasFlag(f FlagID) bool {
	if f>>6 >= FlagWords {
		return false
	}
	return (c.tr.flags[f>>6] & (uint64(1) << (f & 63))) != 0
}
func (c *ActionCtx) Flag(f FlagID) bool { return c.HasFlag(f) }

// HasActiveChain reports whether any chain on the active track has been touched.
func (c *ActionCtx) HasActiveChain() bool {
	return c.tr != nil && c.tr.dirtyChainMask != [DirtyChainWords]uint64{}
}

func (c *ActionCtx) AddSlot(s SlotID, delta int32) {
	if int(s) < MaxSlots {
		c.tr.slots[s] += delta
		c.tr.dirtySlotMask[s>>6] |= uint64(1) << (s & 63)
	}
}
func (c *ActionCtx) SetSlot(s SlotID, val int32) {
	if int(s) < MaxSlots {
		c.tr.slots[s] = val
		c.tr.dirtySlotMask[s>>6] |= uint64(1) << (s & 63)
	}
}
func (c *ActionCtx) SetSlotMax(s SlotID, val int32) {
	if int(s) < MaxSlots && val > c.tr.slots[s] {
		c.tr.slots[s] = val
		c.tr.dirtySlotMask[s>>6] |= uint64(1) << (s & 63)
	}
}
func (c *ActionCtx) Slot(s SlotID) int32 {
	if int(s) >= MaxSlots {
		return 0
	}
	return c.tr.slots[s]
}

func (c *ActionCtx) Reg(r RegID) int32 {
	if int(r) >= MaxRegs {
		return 0
	}
	return c.tr.regs[r]
}
func (c *ActionCtx) SetReg(r RegID, val int32) {
	if int(r) < MaxRegs {
		c.tr.regs[r] = val
		c.tr.dirtyRegMask[r>>6] |= uint64(1) << (r & 63)
	}
}
func (c *ActionCtx) AddReg(r RegID, delta int32) {
	if int(r) < MaxRegs {
		c.tr.regs[r] += delta
		c.tr.dirtyRegMask[r>>6] |= uint64(1) << (r & 63)
	}
}
func (c *ActionCtx) SetRegMax(r RegID, val int32) {
	if int(r) < MaxRegs && val > c.tr.regs[r] {
		c.tr.regs[r] = val
		c.tr.dirtyRegMask[r>>6] |= uint64(1) << (r & 63)
	}
}

func (tr *trackRuntime) startDFA(id DFAID) {
	bit := uint64(1) << id
	tr.activeDFAMask |= bit
	tr.dfaEnteredMask |= bit
	tr.dfaStartedMask |= bit
	tr.dfaStates[id] = DFAStart
}

// EnterDFA activates dormant ParallelDFA id at DFAStart (no-op if already active).
// The first transition consumes the byte after the activating match.
func (c *ActionCtx) EnterDFA(id DFAID) {
	if int(id) >= MaxParallelDFAs {
		return
	}
	bit := uint64(1) << id
	if (c.tr.activeDFAMask & bit) == 0 {
		c.tr.startDFA(id)
	}
}

// RestartDFA forces ParallelDFA id active at DFAStart even if already running.
// As with EnterDFA, the new run starts on the following byte.
func (c *ActionCtx) RestartDFA(id DFAID) {
	if int(id) >= MaxParallelDFAs {
		return
	}
	c.tr.startDFA(id)
}

// ParkDFA suspends ParallelDFA id so it consumes zero transitions until re-entered.
func (c *ActionCtx) ParkDFA(id DFAID) {
	if int(id) >= MaxParallelDFAs {
		return
	}
	c.tr.activeDFAMask &^= uint64(1) << id
}

// DFAState returns the current state of ParallelDFA id on this track.
func (c *ActionCtx) DFAState(id DFAID) DFAState {
	if int(id) >= MaxParallelDFAs {
		return DeadDFAState
	}
	return c.tr.dfaStateOf(id)
}

// TrackState returns the persistent per-track TrackState instance for SubMachineID id.
func (c *ActionCtx) TrackState(id SubMachineID) TrackState {
	if int(id) >= len(c.tr.subs) {
		return nil
	}
	c.tr.subAccessMask |= uint64(1) << id
	return c.tr.subs[id]
}

// EnterSubMachine resets and wakes dormant TrackState sub-machine id (no-op if already active).
func (c *ActionCtx) EnterSubMachine(id SubMachineID) {
	if int(id) >= len(c.tr.subs) {
		return
	}
	bit := uint64(1) << id
	if (c.tr.activeSubMask & bit) == 0 {
		if c.tr.subs[id] != nil {
			c.tr.subs[id].Reset()
		}
		c.tr.freshSubs &^= bit
		c.tr.activeSubMask |= bit
		c.tr.subEnteredMask |= bit
	}
}

// ParkSubMachine suspends TrackState sub-machine id on this track.
func (c *ActionCtx) ParkSubMachine(id SubMachineID) {
	if int(id) >= MaxSubMachines {
		return
	}
	c.tr.activeSubMask &^= uint64(1) << id
}

// Veto suppresses all downstream Mark/Count/Cat/Chain effects of the current match.
func (c *ActionCtx) Veto() { c.vetoed = true }

// FGoto immediately switches the active sub-machine to target.
func (c *ActionCtx) FGoto(target MachineID) {
	c.jmpOp = jmpGoto
	c.jmpTarget = target
}

// FCall pushes the current sub-machine and state onto the call stack and enters target.
func (c *ActionCtx) FCall(target MachineID) {
	c.jmpOp = jmpCall
	c.jmpTarget = target
}

// FRet pops the caller sub-machine and state from the call stack.
func (c *ActionCtx) FRet() {
	c.jmpOp = jmpRet
}

// FHold re-consumes the current byte on the active/new sub-machine.
func (c *ActionCtx) FHold() {
	c.hold = true
}

// Scratch accessors for streaming features and per-track results.

// MorphemeReady reports whether Scratch.Morpheme has been populated for the current scan.
func (sc *Scratch) MorphemeReady() bool {
	return sc != nil && sc.morphemeDirty
}

func (sc *Scratch) NormBytes() []byte {
	if !sc.Stats.HasDecoded || sc.Stats.NormLen <= 0 {
		return nil
	}
	return sc.normBuf[:sc.Stats.NormLen]
}

func (sc *Scratch) NormRawRange(from, to int) (int, int) {
	return sc.normMap().project(from, to)
}

func (sc *Scratch) B64Bytes() []byte {
	if sc.Stats.B64Len <= 0 {
		return nil
	}
	return sc.b64Buf[:sc.Stats.B64Len]
}

// Base64Boundary reports the offset of the synthetic space when two
// candidates contributed to B64Bytes. Zero means no join. Repeated is
// true only when both projections use the same source sextets, regardless
// of padding. Two tokens with identical text at different offsets are
// separate sources.
func (sc *Scratch) Base64Boundary() (int, bool) {
	if sc == nil {
		return 0, false
	}
	return sc.transferMap().boundary()
}

// TrackRawRange projects a nonempty half-open interval from one completed
// track into the current input. Invalid ranges and ranges containing the
// synthetic space between two Base64 candidates have no single source.
// A successful projection says nothing about coverage outside the interval.
// Use FieldSyntax.RawRange for a context-specific field transformation.
func (sc *Scratch) TrackRawRange(track TrackKind, from, to int) (int, int, bool) {
	if sc == nil {
		return 0, 0, false
	}
	return sc.sourceMap().TrackRawRange(track, from, to)
}

func (sc *Scratch) trackPtr(tr TrackKind) *trackRuntime {
	switch tr {
	case TrackDecoded:
		if !sc.Stats.HasDecoded {
			return nil
		}
		return sc.decTrack.trackRuntime
	case TrackBase64:
		if sc.Stats.B64Len <= 0 {
			return nil
		}
		return sc.b64Track.trackRuntime
	default:
		return &sc.rawTrack
	}
}

func (sc *Scratch) HasFlag(f FlagID) bool {
	w := f >> 6
	if w >= FlagWords {
		return false
	}
	matches := sc.rawTrack.flags[w]
	if sc.Stats.HasDecoded && sc.decTrack.trackRuntime != nil {
		matches |= sc.decTrack.flags[w]
	}
	if sc.Stats.B64Len > 0 && sc.b64Track.trackRuntime != nil {
		matches |= sc.b64Track.flags[w]
	}
	return matches&(uint64(1)<<(f&63)) != 0
}

func (sc *Scratch) HasUnfencedFlag(f FlagID) bool {
	w := f >> 6
	if w >= FlagWords {
		return false
	}
	matches := sc.rawTrack.unfFlags[w]
	if sc.Stats.HasDecoded && sc.decTrack.trackRuntime != nil {
		matches |= sc.decTrack.unfFlags[w]
	}
	if sc.Stats.B64Len > 0 && sc.b64Track.trackRuntime != nil {
		matches |= sc.b64Track.unfFlags[w]
	}
	return matches&(uint64(1)<<(f&63)) != 0
}

// BuildFlagMask compiles a group of flags of the same program for
// TrackHasAnyFlag. Repeated and out-of-range IDs have no additional effect.
func BuildFlagMask(flags ...FlagID) (mask [FlagWords]uint64) {
	for _, f := range flags {
		if f>>6 < FlagWords {
			mask[f>>6] |= uint64(1) << (f & 63)
		}
	}
	return
}

// TrackHasAnyFlag tests for a match in one track without copying its
// flags or checking availability separately for each ID. An unavailable
// track or nil mask never matches.
func (sc *Scratch) TrackHasAnyFlag(tr TrackKind, mask *[FlagWords]uint64) bool {
	if sc == nil || mask == nil {
		return false
	}
	t := sc.trackPtr(tr)
	if t == nil || (t.initialized && t.dirtyFlagWords == 0) {
		return false
	}
	for j, bits := range mask {
		if t.flags[j]&bits != 0 {
			return true
		}
	}
	return false
}

func (sc *Scratch) TrackHasFlag(tr TrackKind, f FlagID) bool {
	if f>>6 >= FlagWords {
		return false
	}
	t := sc.trackPtr(tr)
	if t == nil {
		return false
	}
	return (t.flags[f>>6] & (uint64(1) << (f & 63))) != 0
}

func (sc *Scratch) TrackHasUnfencedFlag(tr TrackKind, f FlagID) bool {
	if f>>6 >= FlagWords {
		return false
	}
	t := sc.trackPtr(tr)
	if t == nil {
		return false
	}
	return (t.unfFlags[f>>6] & (uint64(1) << (f & 63))) != 0
}

func (sc *Scratch) Slot(s SlotID) int32 {
	if int(s) >= MaxSlots {
		return 0
	}
	v := sc.rawTrack.slots[s]
	if sc.Stats.HasDecoded && sc.decTrack.trackRuntime != nil && sc.decTrack.slots[s] > v {
		v = sc.decTrack.slots[s]
	}
	if sc.Stats.B64Len > 0 && sc.b64Track.trackRuntime != nil && sc.b64Track.slots[s] > v {
		v = sc.b64Track.slots[s]
	}
	return v
}

// TrackEffects tests for any selected flag and any nonzero selected
// slot in one track. Bit i of word w selects ID 64*w+i. A nil mask
// selects nothing. The third result follows TrackActiveChainMask,
// including its all-ones sentinel for programs with over 64 chains.
// An unavailable track returns false, false, 0.
func (sc *Scratch) TrackEffects(tr TrackKind, flags *[FlagWords]uint64, slots *[MaxSlots / 64]uint64) (hasFlag, hasSlot bool, chains uint64) {
	if sc == nil {
		return
	}
	t := sc.trackPtr(tr)
	if t == nil {
		return
	}
	chains = t.dirtyChainMask[0]
	if len(t.chainHits) > 64 {
		chains = ^uint64(0)
	}
	// The dirty sets only filter candidates. An action may have
	// cleared the flag or restored a slot to zero later in the scan.
	if slots != nil {
		for w, used := range t.dirtySlotMask {
			for hits := used & slots[w]; hits != 0; hits &= hits - 1 {
				if t.slots[64*w+bits.TrailingZeros64(hits)] != 0 {
					hasSlot = true
					break
				}
			}
		}
	}
	if flags != nil && t.dirtyFlagWords != 0 {
		// Test the first four words together. Higher flag IDs can
		// be sparse, so consult the remaining dirty words directly.
		hasFlag = t.flags[0]&flags[0]|t.flags[1]&flags[1]|t.flags[2]&flags[2]|t.flags[3]&flags[3] != 0
		for active := t.dirtyFlagWords &^ 15; active != 0 && !hasFlag; active &= active - 1 {
			i := bits.TrailingZeros32(active)
			hasFlag = t.flags[i]&flags[i] != 0
		}
	}
	return
}

func (sc *Scratch) TrackSlot(tr TrackKind, s SlotID) int32 {
	if int(s) >= MaxSlots {
		return 0
	}
	t := sc.trackPtr(tr)
	if t == nil {
		return 0
	}
	return t.slots[s]
}

func (sc *Scratch) Reg(r RegID) int32 {
	if int(r) >= MaxRegs {
		return 0
	}
	v := sc.rawTrack.regs[r]
	if sc.Stats.HasDecoded && sc.decTrack.trackRuntime != nil && sc.decTrack.regs[r] > v {
		v = sc.decTrack.regs[r]
	}
	if sc.Stats.B64Len > 0 && sc.b64Track.trackRuntime != nil && sc.b64Track.regs[r] > v {
		v = sc.b64Track.regs[r]
	}
	return v
}

func (sc *Scratch) TrackReg(tr TrackKind, r RegID) int32 {
	if int(r) >= MaxRegs {
		return 0
	}
	t := sc.trackPtr(tr)
	if t == nil {
		return 0
	}
	return t.regs[r]
}

func (sc *Scratch) TrackDFAState(tr TrackKind, id DFAID) DFAState {
	if int(id) >= MaxParallelDFAs {
		return DeadDFAState
	}
	t := sc.trackPtr(tr)
	if t == nil {
		return DeadDFAState
	}
	return t.dfaStateOf(id)
}

func (sc *Scratch) TrackSubState(tr TrackKind, id SubMachineID) TrackState {
	t := sc.trackPtr(tr)
	if t == nil || int(id) >= len(t.subs) {
		return nil
	}
	// A visitor can mutate a borrowed observer, even after EOF.
	if bit := uint64(1) << id; t.freshSubs&bit != 0 {
		t.freshSubs &^= bit
	}
	return t.subs[id]
}

func (sc *Scratch) TrackChainHits(tr TrackKind, cid ChainID) uint16 {
	t := sc.trackPtr(tr)
	if t == nil || int(cid) >= len(t.chainHits) {
		return 0
	}
	return t.chainHits[cid]
}

func (sc *Scratch) TrackUnfencedHits(tr TrackKind, cid ChainID) uint16 {
	t := sc.trackPtr(tr)
	if t == nil || int(cid) >= len(t.unfencedHits) {
		return 0
	}
	return t.unfencedHits[cid]
}

func (sc *Scratch) TrackFencedHits(tr TrackKind, cid ChainID) uint16 {
	t := sc.trackPtr(tr)
	if t == nil || int(cid) >= len(t.fencedHits) {
		return 0
	}
	return t.fencedHits[cid]
}

func (sc *Scratch) TrackChainDepth(tr TrackKind, cid ChainID) float32 {
	t := sc.trackPtr(tr)
	if t == nil || int(cid) >= len(t.chainDepth) {
		return 0
	}
	return t.chainDepth[cid]
}

func (sc *Scratch) TrackUnfencedDepth(tr TrackKind, cid ChainID) float32 {
	t := sc.trackPtr(tr)
	if t == nil || int(cid) >= len(t.unfencedDepth) {
		return 0
	}
	return t.unfencedDepth[cid]
}

func (sc *Scratch) TrackUnfencedSpan(tr TrackKind, cid ChainID) (from, to int32) {
	t := sc.trackPtr(tr)
	if t == nil || int(cid) >= len(t.unfencedSpanFrom) {
		return -1, -1
	}
	return t.unfencedSpanFrom[cid], t.unfencedSpanTo[cid]
}

func (sc *Scratch) TrackCatHits(tr TrackKind) *[MaxCategories]uint16 {
	t := sc.trackPtr(tr)
	if t == nil {
		return nil
	}
	return &t.catHits
}

func (sc *Scratch) TrackBigram(tr TrackKind) *[MaxCategories][MaxCategories]uint16 {
	t := sc.trackPtr(tr)
	if t == nil {
		return nil
	}
	return &t.bigram
}

func (sc *Scratch) TrackTotalFenceToggles(tr TrackKind) uint16 {
	t := sc.trackPtr(tr)
	if t == nil {
		return 0
	}
	return t.totalFenceToggles
}

// DirtyChainWords is the number of 64-bit dirty bitmask words tracked per track (up to 256 chains).
const DirtyChainWords = 4

// TrackActiveChainMask returns a 64-bit mask of ChainIDs (0..63) that recorded any
// step progression or completion on track tr. When numChains > 64, returns ^uint64(0).
func (sc *Scratch) TrackActiveChainMask(tr TrackKind) uint64 {
	t := sc.trackPtr(tr)
	if t == nil {
		return 0
	}
	if len(t.chainHits) > 64 {
		return ^uint64(0)
	}
	return t.dirtyChainMask[0]
}

// TrackActiveChainWords returns a 256-bit (4x64) mask of ChainIDs (0..255) that recorded
// any step progression or completion on track tr. When numChains > 256, returns all ones.
func (sc *Scratch) TrackActiveChainWords(tr TrackKind) [DirtyChainWords]uint64 {
	t := sc.trackPtr(tr)
	if t == nil {
		return [DirtyChainWords]uint64{}
	}
	if len(t.chainHits) > DirtyChainWords*64 {
		return [DirtyChainWords]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
	}
	return t.dirtyChainMask
}

func (t *trackRuntime) hasDirtyEffectExcept(ignore uint32, ignoreRegs [2]uint64) bool {
	if len(t.chainHits) > DirtyChainWords*64 {
		return true
	}
	return (t.dirtyChainMask[0] | t.dirtyChainMask[1] | t.dirtyChainMask[2] | t.dirtyChainMask[3] |
		uint64(t.dirtyFlagWords&^ignore) |
		t.dirtySlotMask[0] | t.dirtySlotMask[1] |
		(t.dirtyRegMask[0] &^ ignoreRegs[0]) | (t.dirtyRegMask[1] &^ ignoreRegs[1])) != 0
}

// ZeroTrackEffects reports in O(1) whether TrackRaw, any active TrackDecoded,
// and any active TrackBase64 completed with zero chain progressions/hits,
// zero flags, zero nonzero slots, and zero nonzero registers.
func (sc *Scratch) ZeroTrackEffects() bool { return sc.zeroTrackEffectsExcept(0, [2]uint64{}) }
func (sc *Scratch) zeroTrackEffectsExcept(ignore uint32, ignoreRegs [2]uint64) bool {
	if sc == nil || sc.rawTrack.hasDirtyEffectExcept(ignore, ignoreRegs) {
		return false
	}
	if sc.Stats.HasDecoded && sc.decTrack.trackRuntime != nil && sc.decTrack.hasDirtyEffectExcept(ignore, ignoreRegs) {
		return false
	}
	if sc.Stats.B64Len > 0 && sc.b64Track.trackRuntime != nil && sc.b64Track.hasDirtyEffectExcept(ignore, ignoreRegs) {
		return false
	}
	return true
}

// utf8CheckRuneLen keeps unused-import quiet if needed; incremental UTF-8 uses Bjoern Hoehrmann's DFA in stream_decode.go.
var _ = utf8.RuneError
