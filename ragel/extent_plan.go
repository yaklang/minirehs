package ragel

import "errors"

// ExtentCodec is selected only from previously committed flags. An
// unrecognized or conflicting declaration cannot enable a text decoder.
type ExtentCodec uint8

const (
	ExtentIdentity ExtentCodec = iota
	ExtentGzip
	ExtentDeflate
	ExtentUnknown
	ExtentConflict
)

type ExtentRule struct {
	Mask, Value uint64
	Codec       ExtentCodec
}

// ExtentSpec selects one bounded transfer view per record. A zero
// Segmented mask denotes plain framing. The first satisfied rule wins;
// no match means identity. Semantic roles remain in the enclosing machine.
type ExtentSpec struct {
	Plain                            []PlainExtent
	Segmented                        uint64
	Rules                            []ExtentRule
	MaxInput, MaxOutput, MaxSegments int
}
type ExtentPlan struct{ spec ExtentSpec }

func CompileExtent(s ExtentSpec) (*ExtentPlan, error) {
	if s.MaxInput <= 0 || s.MaxInput > 1<<28 || s.MaxOutput <= 0 || s.MaxOutput > 1<<28 || s.MaxSegments < 0 || s.MaxSegments > 65536 {
		return nil, errors.New("ragel: invalid extent budget")
	}
	s.Plain = append([]PlainExtent(nil), s.Plain...)
	if len(s.Plain) > 32 {
		return nil, errors.New("ragel: too many identity selectors")
	}
	for _, a := range s.Plain {
		if a.Required == 0 || len(a.Start) == 0 || len(a.Start) > 16 {
			return nil, errors.New("ragel: invalid identity selector")
		}
	}
	s.Rules = append([]ExtentRule(nil), s.Rules...)
	for i, q := range s.Rules {
		if q.Value&^q.Mask != 0 || q.Mask == 0 || q.Codec > ExtentConflict {
			return nil, errors.New("ragel: invalid extent guard")
		}
		for _, t := range s.Rules[:i] {
			if q.Mask&t.Mask == t.Mask && q.Value&t.Mask == t.Value {
				return nil, errors.New("ragel: shadowed extent guard")
			}
		}
	}
	return &ExtentPlan{spec: s}, nil
}

// OpenExtent begins a delimited region after the edge that resolved the
// controlling context. Segment controls stay in the physical cursor.
func OpenExtent() Op { return action(opOpenExtent, 0) }

// ExtentOptions controls a particular delivery, never the shared plan.
// Decoded is an explicit assertion about the supplied data. Disabling
// content transforms does not disable transfer framing.
type ExtentOptions struct {
	Decoded      bool
	RestorePlain bool
	MaxOutput    int
}

type ExtentSpan struct{ Start, Offset, Bytes int }

// ExtentFacts describes coverage separately from the lexical status of
// fields. Start and End are physical. Segment offsets refer to the joined
// transfer, while field offsets after a transform refer to the entity.
type ExtentFacts struct {
	Declared                                            ExtentCodec
	PlainMismatch, RestoredPlain                        bool
	TinySegments                                        int
	Codec                                               ExtentCodec
	Open, Closed, Segmented, MapLimited, Short, Trusted bool
	Start, End, Input, Output, Segments                 int
	Status                                              GrammarStatus
}

// ExtentOrigin distinguishes logical coordinates from a physical byte
// range. An inflated field has no byte-for-byte inverse on the wire.
type ExtentOrigin uint8

const (
	PhysicalOrigin ExtentOrigin = iota
	JoinedOrigin
	InflatedOrigin
)

func (r *FlowCursor) ConfigureExtent(opt ExtentOptions) error {
	c := &r.machine
	if c.plan == nil || c.running || c.done || c.pos != c.base || c.extent.plan == nil || opt.MaxOutput < 0 {
		return errGrammarLifecycle
	}
	c.extent.opts = opt
	return nil
}
func (r *FlowCursor) Extent() ExtentFacts { return r.machine.extent.facts }
func (r *FlowCursor) Segment(i int) (ExtentSpan, bool) {
	spans := r.machine.extent.spans
	if i < 0 || i >= len(spans) {
		return ExtentSpan{}, false
	}
	return spans[i], true
}

// ExtentMaterial returns only a derived, cursor-owned delivery buffer for
// rendering submitted ranges. It is never a view of the input and must
// not be used to start a second recognizer. Its lifetime ends at Reset.
func (r *FlowCursor) ExtentMaterial() []byte {
	data := r.machine.extent.logical
	return data[:len(data):len(data)]
}

// ControlBits is a snapshot of committed grammar flags.
func (r *FlowCursor) ControlBits() uint64 { return r.machine.flags }
