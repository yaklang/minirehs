package ragel

import (
	"fmt"
	"sort"
)

// MachineSpec describes a deterministic byte transducer. Each transition
// consumes one byte. A state may additionally declare one terminal action.
// Empty targets are self transitions. Only the builder sees state names.
type MachineSpec struct {
	Envelope  *EnvelopeSpec
	Delimiter *DelimiterSpec
	Start     string
	States    States
	Schema    Schema
	Programs  []FieldProgram
	MaxFields int
	// MaxDepth bounds inline nested continuations (default 32, maximum 64).
	MaxDepth int
	// SpillDepth explicitly reserves up to 64 more continuations after
	// all 64 inline entries. Only deeply nested inputs allocate the slab.
	SpillDepth int
	// OptionMask limits the cursor flags a caller can supply before the first byte.
	OptionMask uint64
	// OnShort applies when EOF interrupts a counted run or a state
	// without a terminal edge. Retain the observed prefix as incomplete.
	OnShort GrammarStatus
}

type States map[string][]Edge

type Edge struct {
	kind      byte
	bytes, to string
	ops       []Op
}

// On matches any byte in set. Otherwise covers the remaining bytes.
func On(set, to string, ops ...Op) Edge   { return Edge{'b', set, to, ops} }
func Otherwise(to string, ops ...Op) Edge { return Edge{kind: '*', to: to, ops: ops} }

// AtEnd accepts a complete final record in this state. Missing AtEnd
// reports Partial at EOF, including a short counted region.
func AtEnd(ops ...Op) Edge { return Edge{kind: '$', ops: ops} }

type opKind uint8

const (
	opTake opKind = iota + 1
	opPad
	opEmit
	opLink
	opProbe
	opFlush
	opMark
	opForget
	opJump
	opReport
	opReportField
	opDigit
	opBound
	opSegment
	opStop
	opEnter
	opLeave
	opSaveToken
	opSealToken
	opDelimited
	opEnvelope
	opOpenExtent
	opRecover
	opWithhold
	opPublish
	opDropHeld
	opDelay
	opResume
	opSeparate
	opLinkHeld
	opEndHeld
	opCountEvent
)

// Op is a closed action. Conditions inspect registers or the last emitted
// field. No action may seek, call arbitrary code or retain the source.
type Op struct {
	instruction
	to, zero string
}
type instruction struct {
	require, exclude uint64
	class            Class
	arg              uint64
	to, zero         uint16
	kind             opKind
}

func action(kind opKind, arg uint64) Op { return Op{instruction: instruction{kind: kind, arg: arg}} }

// Take appends the current byte to the indicated field, starting it if needed.
// Emit ends a field before the current byte, emitting an empty field if needed.
// Flush ends an open field without manufacturing an empty one.
func Take(role Role) Op { return action(opTake, uint64(role)) }

// Pad delays an interior byte until a subsequent Take confirms that
// it is not right padding. It never changes the input cursor.
func Pad(role Role) Op  { return action(opPad, uint64(role)) }
func Emit(role Role) Op { return action(opEmit, uint64(role)) }

// Link ends the first member and binds the separator to its group.
func Link(role Role) Op { return action(opLink, uint64(role)) }

// Probe classifies the current prefix as if it ended at this boundary.
// It neither commits the field nor resets the live matcher.
func Probe() Op             { return action(opProbe, 0) }
func Flush() Op             { return action(opFlush, 0) }
func Mark(bits uint64) Op   { return action(opMark, bits) }
func Forget(bits uint64) Op { return action(opForget, bits) }

// ReportField attributes a framing error to the currently open column
// and the message. It does not invalidate bytes already accepted by the
// lexical or action readers. Emit must follow to close the column.
func ReportField(status GrammarStatus) Op { return action(opReportField, uint64(status)) }
func Report(status GrammarStatus) Op      { return action(opReport, uint64(status)) }
func Jump(to string) Op                   { o := action(opJump, 0); o.to = to; return o }

// Enter saves the continuation for one nested production. The edge
// selects its first state. Exhaustion goes forward to the declared state.
func Enter(tag uint8, after, exhausted string) Op {
	o := action(opEnter, uint64(tag))
	o.to, o.zero = after, exhausted
	return o
}

// EnterCounting retains just one return point at exhaustion. The
// overflow state must count structural EnterCounting and Leave edges
// and separate quoted material. No field in that state owns the last
// retained parent key. Overflow remains visible after local recovery.
func EnterCounting(tag uint8, after, exhausted string) Op {
	o := Enter(tag, after, exhausted)
	if tag != 0 {
		o.arg |= 1 << 8
	}
	return o
}

// Leave closes one production. A mismatched tag records recovery and
// unwinds that production only. An empty stack goes to unpaired.
func Leave(tag uint8, unpaired string) Op {
	o := action(opLeave, uint64(tag))
	o.to = unpaired
	return o
}
func Stop() Op { return action(opStop, 0) }

// Digit accumulates an unsigned ASCII integer. Bound ends the record
// after exactly that many subsequent bytes, leaving any suffix unconsumed.
func Digit(base int) Op { return action(opDigit, uint64(base)) }
func Bound() Op         { return action(opBound, 0) }

// Segment carries a logical substream across length-delimited fragments.
// A positive count resumes the suspended state and returns to after when
// exhausted. Zero commits the logical stream and enters zero. The intervening
// transitions can parse the next counter without touching the suspended field.
func Segment(after, zero string) Op { o := action(opSegment, 0); o.to, o.zero = after, zero; return o }

// If requires all bits, Unless rejects any of the specified bits.
// ForClass requires at least one class from the last raw field.
func (o Op) If(bits uint64) Op         { o.require |= bits; return o }
func (o Op) Unless(bits uint64) Op     { o.exclude |= bits; return o }
func (o Op) ForClass(classes Class) Op { o.class |= classes; return o }

const (
	edgeFastSlow uint8 = iota
	edgeFastNop
	edgeFastCommit
)

type machineEdge struct {
	ops        []instruction
	span       *spanProgram
	delimSpan  *spanProgram
	probe      *edgeProbe
	fastMark   uint64
	fastForget uint64
	next       uint16
	fastNext   uint16
	lexLoopID  uint16
	lexPadID   uint16
	take       Role
	delim      Role
	fastRole   Role
	fastReport GrammarStatus
	fastKind   uint8
	fastLink   bool
	width      uint8
	delimWidth uint8
	lexical    bool
	touchTail  bool
}

func (e *machineEdge) compileFast() {
	if e.take != 0 {
		return
	}
	next := e.next
	var mark, forget uint64
	var report GrammarStatus
	hasCommit := false
	var cRole Role
	cLink := false
	for i := range e.ops {
		// A sink can inspect the cursor flags and status at the commit.
		// Never hoist a later action over an observable notification.
		if hasCommit {
			return
		}
		o := &e.ops[i]
		if o.require != 0 || o.exclude != 0 || o.class != 0 {
			return
		}
		switch o.kind {
		case opMark:
			mark |= o.arg
		case opForget:
			forget |= o.arg
			mark &^= o.arg
		case opReport:
			report |= GrammarStatus(o.arg)
		case opJump:
			next = o.to
		case opEmit:
			hasCommit = true
			cRole = Role(o.arg)
			cLink = false
		case opLink:
			hasCommit = true
			cRole = Role(o.arg)
			cLink = true
		case opFlush:
			hasCommit = true
			cRole = 0
			cLink = false
		default:
			return
		}
	}
	e.fastMark = mark
	e.fastForget = forget
	e.fastReport = report
	e.fastNext = next
	if hasCommit {
		e.fastKind = edgeFastCommit
		e.fastRole = cRole
		e.fastLink = cLink
	} else {
		e.fastKind = edgeFastNop
	}
}

type machineRow struct {
	table     [256]uint16
	eof       uint16
	universal bool
}

// MachinePlan contains no input, user callbacks or mutable cursor state.
type MachinePlan struct {
	options  uint64
	envelope EnvelopeSpec
	isolated []bool
	delim    *compiledDelimiter
	short    GrammarStatus
	depth    uint8
	guards   []*ASCIIClassifier
	rows     []machineRow
	edges    []machineEdge
	start    uint16
	fields   *GrammarPlan
	bindings []*GrammarPlan
	limit    int
}

func MustCompileMachine(spec MachineSpec) *MachinePlan {
	p, err := CompileMachine(spec)
	if err != nil {
		panic(err)
	}
	return p
}

// CompileMachine resolves all targets and expands disjoint byte classes.
// One table lookup selects the transition. Take-only loops have no op list.
func CompileMachine(spec MachineSpec) (*MachinePlan, error) {
	if len(spec.States) == 0 || len(spec.States) > 65535 || spec.MaxFields < 0 || spec.MaxDepth < 0 || spec.MaxDepth > inlineScopes || spec.SpillDepth < 0 || spec.SpillDepth > inlineScopes || spec.SpillDepth > 0 && spec.MaxDepth != inlineScopes {
		return nil, fmt.Errorf("ragel: invalid machine size or budget")
	}
	keys := make([]string, 0, len(spec.States))
	for k := range spec.States {
		if k == "" {
			return nil, fmt.Errorf("ragel: empty state name")
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ids := make(map[string]uint16, len(keys))
	for i, k := range keys {
		ids[k] = uint16(i + 1)
	}
	if ids[spec.Start] == 0 {
		return nil, fmt.Errorf("ragel: unknown start %q", spec.Start)
	}
	fields, err := CompileSchema(spec.Schema)
	if err != nil {
		return nil, err
	}
	// A framer's dispatch vocabulary is accounted separately from
	// child text dictionaries. The parent owns this freshly compiled plan.
	fields.framing = true
	p := &MachinePlan{short: spec.OnShort, rows: make([]machineRow, len(keys)+1), edges: []machineEdge{{}}, start: ids[spec.Start], fields: fields, limit: spec.MaxFields}
	p.options = spec.OptionMask
	p.depth = uint8(spec.MaxDepth + spec.SpillDepth)
	if p.depth == 0 {
		p.depth = 32
	}
	if spec.Delimiter != nil {
		p.delim, err = compileDelimiter(*spec.Delimiter, ids)
		if err != nil {
			return nil, err
		}
	}
	if spec.Envelope != nil {
		if spec.Envelope.Role == 0 || spec.Envelope.Rollup == nil || spec.Envelope.Rollup.limit == 0 {
			return nil, fmt.Errorf("ragel: invalid envelope")
		}
		if v := spec.Envelope.Statistics; v != nil && (v.surface == nil || v.terminal == nil || v.terminal.forms == nil || v.terminal.rollup != spec.Envelope.Rollup) {
			return nil, fmt.Errorf("ragel: incompatible envelope statistics")
		}
		p.envelope = *spec.Envelope
	}
	if err := p.bind(spec.Programs); err != nil {
		return nil, err
	}
	if p.limit == 0 {
		p.limit = 1024
	}
	for _, name := range keys {
		row := &p.rows[ids[name]]
		var fallback uint16
		for _, e := range spec.States[name] {
			if len(p.edges) > 65535 {
				return nil, fmt.Errorf("ragel: too many transitions")
			}
			for _, o := range e.ops {
				if o.kind == opEnvelope && p.envelope.Role == 0 {
					return nil, fmt.Errorf("ragel: absent envelope declaration")
				}
				if (o.kind == opSaveToken || o.kind == opSealToken || o.kind == opDelimited) && p.delim == nil {
					return nil, fmt.Errorf("ragel: absent delimiter declaration")
				}
			}
			compiled, err := compileEdge(e, ids, name)
			if err != nil {
				return nil, fmt.Errorf("ragel: state %q: %w", name, err)
			}
			id := uint16(len(p.edges))
			p.edges = append(p.edges, compiled)
			switch e.kind {
			case '$':
				if row.eof != 0 {
					return nil, fmt.Errorf("ragel: duplicate end in %q", name)
				}
				row.eof = id
			case '*':
				if fallback != 0 {
					return nil, fmt.Errorf("ragel: duplicate default in %q", name)
				}
				fallback = id
			case 'b':
				if len(e.bytes) == 0 {
					return nil, fmt.Errorf("ragel: empty byte set in %q", name)
				}
				for i := 0; i < len(e.bytes); i++ {
					b := e.bytes[i]
					if row.table[b] != 0 {
						return nil, fmt.Errorf("ragel: overlapping byte %#x in %q", b, name)
					}
					row.table[b] = id
				}
			default:
				return nil, fmt.Errorf("ragel: missing matcher in %q", name)
			}
		}
		for b, id := range row.table {
			if id != 0 {
				continue
			}
			if fallback == 0 {
				return nil, fmt.Errorf("ragel: uncovered byte %#x in %q", b, name)
			}
			row.table[b] = fallback
		}
		univ := true
		id0 := row.table[0]
		for b := 1; b < 256; b++ {
			if row.table[b] != id0 {
				univ = false
				break
			}
		}
		row.universal = univ
	}
	if err := p.validateChild(); err != nil {
		return nil, err
	}
	p.compileSpans()
	return p, nil
}

func compileEdge(e Edge, ids map[string]uint16, from string) (machineEdge, error) {
	t := machineEdge{next: ids[from]}
	if e.to != "" {
		t.next = ids[e.to]
		if t.next == 0 {
			return t, fmt.Errorf("unknown target %q", e.to)
		}
	}
	took := false
	for _, op := range e.ops {
		o := op.instruction
		if o.require&o.exclude != 0 {
			return t, fmt.Errorf("conflicting guards")
		}
		switch o.kind {
		case opWithhold, opDelay:
			if e.kind == '$' || took {
				return t, fmt.Errorf("provisional byte requires a unique input edge")
			}
			took = true
		case opDropHeld:
		case opLinkHeld, opEndHeld:
			if Role(o.arg) == 0 || Role(o.arg>>16) == 0 || Role(o.arg) == Role(o.arg>>16) {
				return t, fmt.Errorf("invalid deferred link roles")
			}
		case opSeparate:
			if Role(o.arg>>16) == 0 || o.arg>>32 > 32 {
				return t, fmt.Errorf("invalid boundary destination or width")
			}
		case opResume, opTake, opEmit, opLink, opPad, opDelimited, opPublish:
			if o.arg == 0 {
				return t, fmt.Errorf("empty field role")
			}
			if o.kind == opTake || o.kind == opPad || o.kind == opDelimited {
				if took {
					return t, fmt.Errorf("multiple consumers for one byte")
				}
				took = true
			}
		case opCountEvent:
			if o.arg >= eventSlots {
				return t, fmt.Errorf("event slot outside fixed range")
			}
		case opDigit:
			if o.arg < 2 || o.arg > 16 {
				return t, fmt.Errorf("digit base outside 2..16")
			}
		case opJump, opSegment, opEnter, opLeave:
			if (o.kind == opEnter || o.kind == opLeave) && o.arg == 0 {
				return t, fmt.Errorf("empty continuation tag")
			}
			o.to = ids[op.to]
			if o.to == 0 {
				return t, fmt.Errorf("unknown target %q", op.to)
			}
			if o.kind == opSegment || o.kind == opEnter {
				o.zero = ids[op.zero]
				if o.zero == 0 {
					return t, fmt.Errorf("unknown target %q", op.zero)
				}
			}
		case opEnvelope, opOpenExtent, opRecover, opSaveToken, opSealToken, opProbe, opReport, opReportField, opBound, opFlush, opMark, opForget, opStop:
		default:
			return t, fmt.Errorf("unknown operation")
		}
		if e.kind == '$' && o.kind != opCountEvent && o.kind != opEndHeld && o.kind != opResume && o.kind != opSeparate && o.kind != opPublish && o.kind != opDropHeld && o.kind != opRecover && o.kind != opEmit && o.kind != opFlush && o.kind != opReport && o.kind != opReportField && o.kind != opMark && o.kind != opForget {
			return t, fmt.Errorf("terminal action cannot consume or transition")
		}
		if len(e.ops) == 1 && o.kind == opTake && o.require == 0 && o.exclude == 0 && o.class == 0 {
			t.take = Role(o.arg)
		} else {
			if len(e.ops) == 1 && o.kind == opDelimited && o.require == 0 && o.exclude == 0 && o.class == 0 {
				t.delim = Role(o.arg)
			}
			t.ops = append(t.ops, o)
		}
	}
	return t, nil
}
