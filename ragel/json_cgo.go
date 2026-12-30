//go:build cgo && go1.24

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#cgo noescape ragel_json_drain
#cgo nocallback ragel_json_drain
#include "json_fast.h"
*/
import "C"
import (
	"runtime"
	"unsafe"
)

type jsonPlanNative struct {
	cp *C.ragel_c_json_plan
}

// JSONBatchBuf owns a reusable, pointer-free (noscan) exchange buffer
// for JSONCursor native batching, eliminating cgoCheckPointer overhead
// when a cursor is embedded inside a large pooled workspace.
type JSONBatchBuf struct {
	buf *C.ragel_c_json_batch_buf
}

type jsonCursorNative struct {
	extBuf     *JSONBatchBuf
	curPath    uint64
	curArrName JSONSpan
	curScope   int
	idx        int
	count      int
	eofPos     int
	skipRefill uint8
	bailStreak uint8
	lastDelim  C.uint8_t
	curIsArray bool
	eofNewline bool
	eofAfter   bool
	batchProbe bool
	useExt     bool
	strClean   bool
	numClean   bool
	inlineEvs  [C.RAGEL_JSON_INLINE_EVS]C.ragel_c_json_ev
}

// UseBatchBuf attaches a caller-owned reusable native buffer to c.
// The attachment survives subsequent ReadInto calls on c.
func (c *JSONCursor) UseBatchBuf(b *JSONBatchBuf) {
	c.native.extBuf = b
}

func (p *JSONContainerPlan) rebuildNative() {
	if p == nil || p.components.Plan != nil || p.spec.TokenSpelling != nil || p.spec.KeySpelling != nil || p.spec.Records == JSONQuotedRecord {
		p.native = nil
		return
	}
	s := &p.spec
	if s.Keys == nil || s.Strings == nil || s.Scalars == nil {
		p.native = nil
		return
	}
	cp := C.ragel_json_plan_new()
	if cp == nil {
		p.native = nil
		return
	}

	var keyNamePos [256]C.uint64_t
	var keyNameShape [256]C.uint32_t
	var keyStarts, keyAnch, keyHit, keyExact C.uint64_t
	var keyPosPtr *C.uint64_t
	var keyShapePtr *C.uint32_t
	if kn := s.Keys.names; kn != nil {
		for i := 0; i < 256; i++ {
			keyNamePos[i] = C.uint64_t(kn.key[i].positions)
			keyNameShape[i] = C.uint32_t(kn.key[i].shape)
		}
		keyStarts = C.uint64_t(kn.starts)
		keyAnch = C.uint64_t(kn.anchored)
		keyHit = C.uint64_t(kn.hit)
		keyExact = C.uint64_t(kn.exact)
		keyPosPtr = &keyNamePos[0]
		keyShapePtr = &keyNameShape[0]
	}

	keyHasSpell := s.Keys.mapping != nil
	keySpellChangedOnly := keyHasSpell && s.Keys.mapping.changedOnly

	ok := C.ragel_json_plan_init(
		cp,
		C.int32_t(s.Limits.Depth),
		C.int32_t(s.Limits.Events),
		C.int32_t(s.Limits.DerivedBytes),
		C.int32_t(s.MaxKeyBytes),
		C.int32_t(s.MaxStringBytes),
		C.int16_t(s.Scalars.fraction),
		C.int16_t(s.Scalars.exponent),
		C.uint64_t(s.FoldedKeySeed),
		C.uint8_t(s.Records),
		boolToU8(s.Loose),
		boolToU8(s.BoundariesOnly),
		boolToU8(s.Paths),
		boolToU8(s.CheckDelimiters),
		boolToU8(s.Keys.names != nil),
		boolToU8(keyHasSpell),
		boolToU8(keySpellChangedOnly),
		boolToU8(s.Keys.words != nil),
		boolToU8(s.Strings.names != nil),
		boolToU8(s.Strings.asciiTags),
		boolToU8(s.Strings.mapping != nil),
		boolToU8(s.Strings.words != nil),
		(*C.uint32_t)(unsafe.Pointer(&s.Keys.raw[0])),
		keyPosPtr,
		keyShapePtr,
		keyStarts,
		keyAnch,
		keyHit,
		keyExact,
		(*C.uint32_t)(unsafe.Pointer(&s.Strings.raw[0])),
	) == 0

	if !ok {
		C.ragel_json_plan_free(cp)
		p.native = nil
		return
	}

	jn := &jsonPlanNative{cp: cp}
	runtime.SetFinalizer(jn, func(x *jsonPlanNative) {
		if x.cp != nil {
			C.ragel_json_plan_free(x.cp)
			x.cp = nil
		}
	})
	p.native = jn
}

func (c *JSONCursor) resetNative() {
	c.native.idx = 0
	c.native.count = 0
	c.native.skipRefill = 0
	c.native.bailStreak = 0
	c.native.eofAfter = false
	c.native.useExt = false
	c.native.strClean = false
	c.native.numClean = false
}

func (c *JSONCursor) invalidateNative() {
	c.native.idx = 0
	c.native.count = 0
	c.native.eofAfter = false
	c.native.useExt = false
	c.native.strClean = false
	c.native.numClean = false
}

func packJSONDelim(d *jsonDelimiters) C.uint8_t {
	var f C.uint8_t
	if d.active {
		f |= C.RAGEL_JSON_DELIM_ACTIVE
	}
	if d.awaitingColon {
		f |= C.RAGEL_JSON_DELIM_AWAIT
	}
	if d.numeric {
		f |= C.RAGEL_JSON_DELIM_NUMERIC
	}
	if d.digit {
		f |= C.RAGEL_JSON_DELIM_DIGIT
	}
	if d.space {
		f |= C.RAGEL_JSON_DELIM_SPACE
	}
	if d.padding {
		f |= C.RAGEL_JSON_DELIM_PADDING
	}
	return f
}

func unpackJSONDelim(d *jsonDelimiters, f C.uint8_t) {
	d.active = f&C.RAGEL_JSON_DELIM_ACTIVE != 0
	d.awaitingColon = f&C.RAGEL_JSON_DELIM_AWAIT != 0
	d.numeric = f&C.RAGEL_JSON_DELIM_NUMERIC != 0
	d.digit = f&C.RAGEL_JSON_DELIM_DIGIT != 0
	d.space = f&C.RAGEL_JSON_DELIM_SPACE != 0
	d.padding = f&C.RAGEL_JSON_DELIM_PADDING != 0
}

func (c *JSONCursor) syncFrameCache() {
	depth := c.summary.Depth
	if depth > 0 && depth <= c.p.spec.Limits.Depth {
		top := &c.frames[depth-1]
		c.native.curScope = top.at
		c.native.curIsArray = top.open == '['
		c.native.curPath = top.path
		c.native.curArrName = top.arrayName
		return
	}
	c.native.curScope = -1
	c.native.curIsArray = false
	c.native.curArrName = JSONSpan{}
	if depth == 0 && c.p.spec.Paths {
		c.native.curPath = c.root
	} else {
		c.native.curPath = 0
	}
}

func (c *JSONCursor) nextNative(out *JSONEvent) (ok, handled bool) {
	if c.native.idx >= c.native.count || c.native.batchProbe != c.ProbeContainers {
		if ok, handled = c.refillNative(); !handled || !ok {
			return ok, handled
		}
	}

	var ev *C.ragel_c_json_ev
	if c.native.useExt {
		ev = &c.native.extBuf.buf.evs[c.native.idx]
	} else {
		ev = &c.native.inlineEvs[c.native.idx]
	}
	c.native.idx++

	flags := uint16(ev.flags)
	recBreak := flags&C.RAGEL_JSON_EV_RECORD_BREAK != 0
	if recBreak {
		c.member = JSONSpan{}
		c.expect = false
	}

	member := c.member
	name := member
	if c.native.curIsArray && name.Start == 0 {
		name = c.native.curArrName
	}

	start := int(ev.start)
	end := int(ev.end)
	kind := JSONEventKind(ev.kind)
	first := byte(ev.first)
	evStatus := GrammarStatus(ev.status)
	depth := c.summary.Depth

	*out = JSONEvent{
		Start:       start,
		End:         end,
		Depth:       depth,
		Scope:       c.native.curScope,
		Member:      member,
		Name:        name,
		Path:        c.native.curPath,
		Kind:        kind,
		First:       first,
		Status:      evStatus,
		Array:       c.native.curIsArray,
		RecordBreak: recBreak,
	}

	c.pos = int(ev.next_pos)
	c.state = JSONState(ev.after_state)
	c.expect = flags&C.RAGEL_JSON_EV_AFTER_EXPECT != 0
	c.newline = flags&C.RAGEL_JSON_EV_AFTER_NEWLINE != 0
	c.summary.Events++
	if evStatus != 0 {
		c.summary.Status |= evStatus
	}
	if ev.after_delim != c.native.lastDelim {
		c.native.lastDelim = ev.after_delim
		unpackJSONDelim(&c.delimiters, ev.after_delim)
	}

	switch kind {
	case JSONColon:
		return true, true

	case JSONComma:
		c.member = JSONSpan{}
		return true, true

	case JSONKey:
		p := c.p
		strStart := start + 1
		strEnd := end - 1
		strLen := strEnd - strStart
		c.key = true
		c.summary.Fields++
		c.member = JSONSpan{strStart, strEnd}
		c.memberHash = uint64(ev.aux1)
		c.str.plan = p.spec.Keys
		if !c.native.strClean {
			c.str.marks = JSONTextMarks{}
			c.str.facts = JSONString{Closed: true}
			c.str.key = jsonKeyProjection{
				recover: p.spec.RecoverKeys,
				hashing: p.spec.FoldedKeySeed != 0,
			}
			c.spelling.Available = false
			c.spelling.Overflow = false
			c.spelling.skip = false
			c.spelling.n = 0
			c.spelling.Exact = ""
			c.native.strClean = true
		}
		f := &c.str.facts
		f.Start = strStart
		f.End = strEnd
		f.Bytes = strLen
		f.Tags = uint16(ev.tags)
		f.Status = GrammarStatus(ev.str_status)
		f.Name = NameFacts{
			Shape:      uint32(ev.name_shape),
			FirstShape: uint32(ev.first_shape),
			Exact:      flags&C.RAGEL_JSON_EV_NAME_EXACT != 0,
			Contains:   flags&C.RAGEL_JSON_EV_NAME_CONTAINS != 0,
			first:      uint64(ev.aux0),
		}
		c.str.key.hash = uint64(ev.aux2)
		if p.spec.Keys.mapping != nil {
			ov := flags&C.RAGEL_JSON_EV_SPEC_OVERFLOW != 0
			c.spelling.Overflow = ov
			c.spelling.skip = ov
			c.spelling.Tags = byte(ev.spell_tags)
		}
		if maxK := p.spec.MaxKeyBytes; maxK != 0 {
			capK := min(maxK, p.spec.Limits.DerivedBytes-c.summary.DerivedBytes)
			c.copied = true
			c.deferredCopy = true
			c.capacity = capK
			c.summary.DerivedBytes += min(strLen, capK)
		} else {
			c.copied = false
			c.deferredCopy = false
			c.capacity = 0
		}
		return true, true

	case JSONStringValue:
		p := c.p
		strStart := start + 1
		strEnd := end - 1
		strLen := strEnd - strStart
		wasKey := c.key
		c.key = false
		c.summary.Fields++
		c.member = JSONSpan{}
		c.str.plan = p.spec.Strings
		if !c.native.strClean {
			c.str.marks = JSONTextMarks{}
			c.str.facts = JSONString{Closed: true}
			c.str.key = jsonKeyProjection{
				recover: p.spec.RecoverKeys,
				hashing: p.spec.FoldedKeySeed != 0,
			}
			c.spelling.Available = false
			c.spelling.Overflow = false
			c.spelling.skip = false
			c.spelling.n = 0
			c.spelling.Exact = ""
			c.native.strClean = true
		} else if wasKey {
			c.str.facts.Name = NameFacts{}
		}
		f := &c.str.facts
		f.Start = strStart
		f.End = strEnd
		f.Bytes = strLen
		f.Tags = uint16(ev.tags)
		f.Status = GrammarStatus(ev.str_status)
		if maxS := p.spec.MaxStringBytes; maxS != 0 {
			capS := min(maxS, p.spec.Limits.DerivedBytes-c.summary.DerivedBytes)
			c.copied = true
			c.deferredCopy = true
			c.capacity = capS
			c.summary.DerivedBytes += min(strLen, capS)
		} else {
			c.copied = false
			c.deferredCopy = false
			c.capacity = 0
		}
		return true, true

	case JSONScalarValue:
		c.summary.Fields++
		c.member = JSONSpan{}
		skind := JSONScalarKind(ev.scalar_kind)
		if skind == JSONNumber {
			c.delimiters.numberEnd = end
		}
		aux1 := uint64(ev.aux1)
		if !c.native.numClean {
			c.num = JSONScalarReader{plan: c.p.spec.Scalars, phase: scalarDone}
			c.native.numClean = true
		}
		t := &c.num.token
		t.Start = start
		t.End = end
		t.Coefficient = uint64(ev.aux0)
		t.Power = int16(uint16(aux1))
		t.Kind = skind
		t.Real = flags&C.RAGEL_JSON_EV_SCALAR_REAL != 0
		t.Negative = flags&C.RAGEL_JSON_EV_SCALAR_NEG != 0
		t.Status = evStatus
		c.num.exponent = int16(uint16(aux1 >> 32))
		c.num.invert = flags&C.RAGEL_JSON_EV_SCALAR_INV != 0
		c.num.expOverflow = flags&C.RAGEL_JSON_EV_SCALAR_EXPOV != 0
		return true, true

	case JSONOpen:
		newPath := uint64(ev.aux0)
		out.Path = newPath
		f := &c.frames[depth]
		f.at = start
		f.open = first
		f.path = newPath
		isArr := first == '['
		if isArr {
			f.arrayName = name
		} else {
			f.arrayName = JSONSpan{}
		}
		c.summary.Depth = depth + 1
		if depth+1 > c.summary.MaxDepth {
			c.summary.MaxDepth = depth + 1
		}
		c.member = JSONSpan{}
		c.native.curScope = start
		c.native.curIsArray = isArr
		c.native.curPath = newPath
		c.native.curArrName = f.arrayName
		return true, true

	case JSONClose:
		c.summary.Depth = depth - 1
		c.member = JSONSpan{}
		c.syncFrameCache()
		return true, true
	}

	return true, true
}

//go:noinline
func (c *JSONCursor) refillNative() (ok, handled bool) {
	p := c.p
	if p == nil || p.native == nil || p.native.cp == nil || c.lex != nil {
		return false, false
	}
	if c.probing || c.done || c.phase != jsonBetween || c.recovering {
		c.native.idx = 0
		c.native.count = 0
		c.native.eofAfter = false
		return false, false
	}
	if c.native.idx < c.native.count {
		c.native.idx = 0
		c.native.count = 0
		c.native.eofAfter = false
	}
	if c.native.eofAfter {
		c.native.eofAfter = false
		c.pos = c.native.eofPos
		c.newline = c.native.eofNewline
		c.finish()
		return false, true
	}
	if c.native.skipRefill > 0 {
		c.native.skipRefill--
		return false, false
	}
	if len(c.data)-c.pos < 32 {
		return false, false
	}
	if c.summary.Events >= p.spec.Limits.Events {
		return false, false
	}

	var stackSt C.ragel_c_json_state
	var stackFrames [C.RAGEL_JSON_STACK_FRAMES]C.ragel_c_json_frame
	var stPtr *C.ragel_c_json_state
	var framePtr *C.ragel_c_json_frame
	var evPtr *C.ragel_c_json_ev
	var maxFrames C.int32_t
	var maxOut C.int32_t
	useExt := false

	if c.native.extBuf != nil {
		if c.native.extBuf.buf == nil {
			c.native.extBuf.buf = new(C.ragel_c_json_batch_buf)
		}
		b := c.native.extBuf.buf
		stPtr = &b.st
		framePtr = &b.frames[0]
		evPtr = &b.evs[0]
		maxFrames = C.RAGEL_JSON_MAX_DEPTH
		maxOut = C.RAGEL_JSON_BATCH_EVS
		useExt = true
	} else {
		if c.summary.Depth > C.RAGEL_JSON_STACK_FRAMES {
			return false, false
		}
		stPtr = &stackSt
		framePtr = &stackFrames[0]
		evPtr = &c.native.inlineEvs[0]
		maxFrames = C.RAGEL_JSON_STACK_FRAMES
		maxOut = C.RAGEL_JSON_INLINE_EVS
	}

	delimBits := packJSONDelim(&c.delimiters)
	c.native.lastDelim = delimBits

	stPtr.pos = C.int32_t(c.pos)
	stPtr.depth = C.int32_t(c.summary.Depth)
	stPtr.max_depth = C.int32_t(c.summary.MaxDepth)
	stPtr.events = C.int32_t(c.summary.Events)
	stPtr.fields = C.int32_t(c.summary.Fields)
	stPtr.derived_bytes = C.int32_t(c.summary.DerivedBytes)
	stPtr.member_start = C.int32_t(c.member.Start)
	stPtr.member_end = C.int32_t(c.member.End)
	stPtr.delim_num_end = C.int32_t(c.delimiters.numberEnd)
	stPtr.root = C.uint64_t(c.root)
	stPtr.member_hash = C.uint64_t(c.memberHash)
	stPtr.state = C.uint8_t(c.state)
	stPtr.expect = boolToU8(c.expect)
	stPtr.newline = boolToU8(c.newline)
	stPtr.split = boolToU8(c.split)
	stPtr.probe_containers = boolToU8(c.ProbeContainers)
	stPtr.syntax_error = boolToU8(c.summary.SyntaxError)
	stPtr.broken = boolToU8(c.summary.Broken)
	stPtr.delim_flags = delimBits

	d := c.summary.Depth
	if d > p.spec.Limits.Depth {
		d = p.spec.Limits.Depth
	}
	frameSlice := unsafe.Slice(framePtr, int(maxFrames))
	for i := 0; i < d; i++ {
		f := &c.frames[i]
		frameSlice[i] = C.ragel_c_json_frame{
			at:             C.int32_t(f.at),
			arr_name_start: C.int32_t(f.arrayName.Start),
			arr_name_end:   C.int32_t(f.arrayName.End),
			open:           C.uint8_t(f.open),
			path:           C.uint64_t(f.path),
		}
	}

	n := int(C.ragel_json_drain(
		p.native.cp,
		(*C.uint8_t)(unsafe.Pointer(&c.data[0])),
		C.int32_t(len(c.data)),
		stPtr,
		framePtr,
		maxFrames,
		evPtr,
		maxOut,
	))
	if n <= 0 {
		if stPtr.reached_eof != 0 {
			c.pos = int(stPtr.pos)
			c.newline = stPtr.newline != 0
			c.finish()
			return false, true
		}
		if stPtr.bailed != 0 {
			c.native.bailStreak++
			if c.native.bailStreak >= 2 || (stPtr.bailed == 2 && len(c.data)-c.pos < 256) {
				c.native.skipRefill = 64
			} else {
				c.native.skipRefill = 2
			}
		}
		return false, false
	}
	if stPtr.bailed != 0 && n <= 3 {
		c.native.bailStreak++
		if c.native.bailStreak >= 2 || (stPtr.bailed == 2 && n <= 1 && len(c.data)-c.pos < 256) {
			c.native.skipRefill = 64
		} else {
			c.native.skipRefill = 2
		}
	} else if n >= 8 {
		c.native.bailStreak = 0
	}

	c.native.idx = 0
	c.native.count = n
	c.native.useExt = useExt
	c.native.batchProbe = c.ProbeContainers
	c.native.eofAfter = stPtr.reached_eof != 0
	if c.native.eofAfter {
		c.native.eofPos = int(stPtr.pos)
		c.native.eofNewline = stPtr.newline != 0
	}
	c.split = false
	c.syncFrameCache()
	return true, true
}
