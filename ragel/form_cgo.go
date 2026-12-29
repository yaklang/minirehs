//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#cgo noescape ragel_form_drain
#cgo nocallback ragel_form_drain
#include "form_fast.h"
*/
import "C"
import (
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"
	"weak"
)

type formPlanNative struct {
	owner *FormPlan
	cp    *C.ragel_c_form_plan
}

type formPlanCacheEntry struct {
	owner weak.Pointer[FormPlan]
	nat   *formPlanNative
}

type formPlanCache struct {
	entries []formPlanCacheEntry
}

var (
	formPlanCachePtr atomic.Pointer[formPlanCache]
	formPlanCacheMu  sync.Mutex
)

// FormBatchBuf owns a reusable, pointer-free (noscan) exchange buffer
// for FormCursor native batching, avoiding stack zeroing on FormCursor
// and eliminating cgoCheckPointer scanning on pooled workspaces.
type FormBatchBuf struct {
	buf *C.ragel_c_form_batch_buf
}

type formCursorNative struct {
	plan    *formPlanNative
	extBuf  *FormBatchBuf
	idx     int
	count   int
	tracked bool
}

// UseBatchBuf attaches a caller-owned reusable native batch buffer to c.
// The attachment survives subsequent ReadInto calls on c.
func (c *FormCursor) UseBatchBuf(b *FormBatchBuf) {
	c.native.extBuf = b
	c.native.idx = 0
	c.native.count = 0
	if b != nil {
		if b.buf == nil {
			b.buf = new(C.ragel_c_form_batch_buf)
		}
		if c.p != nil {
			c.native.plan = c.p.getNative()
		} else {
			c.native.plan = nil
		}
	} else {
		c.native.plan = nil
	}
}

func (p *FormPlan) rebuildNative() {
	if p == nil {
		return
	}
	p.native = buildFormPlanNative(p)
}

func (p *FormPlan) getNative() *formPlanNative {
	if p == nil {
		return nil
	}
	if n := p.native; n != nil && n.owner == p {
		return n
	}
	if cache := formPlanCachePtr.Load(); cache != nil {
		for i := range cache.entries {
			if cache.entries[i].owner.Value() == p {
				return cache.entries[i].nat
			}
		}
	}
	return p.ensureClonedNative()
}

func (p *FormPlan) ensureClonedNative() *formPlanNative {
	formPlanCacheMu.Lock()
	defer formPlanCacheMu.Unlock()

	var live []formPlanCacheEntry
	if cache := formPlanCachePtr.Load(); cache != nil {
		for _, e := range cache.entries {
			v := e.owner.Value()
			if v == p {
				return e.nat
			}
			if v != nil {
				live = append(live, e)
			}
		}
	}
	nat := buildFormPlanNative(p)
	live = append(live, formPlanCacheEntry{owner: weak.Make(p), nat: nat})
	formPlanCachePtr.Store(&formPlanCache{entries: live})
	return nat
}

func buildFormPlanNative(p *FormPlan) *formPlanNative {
	if p == nil || p.names == nil {
		return nil
	}
	cp := C.ragel_form_plan_new()
	if cp == nil {
		return nil
	}

	var namePos [256]C.uint64_t
	var nameShape [256]C.uint32_t
	var nameAlpha [256]C.uint8_t
	for i := 0; i < 256; i++ {
		k := &p.names.key[i]
		namePos[i] = C.uint64_t(k.positions)
		nameShape[i] = C.uint32_t(k.shape)
		nameAlpha[i] = C.uint8_t(k.alphabet)
	}

	ok := C.ragel_form_plan_init(
		cp,
		(*C.uint64_t)(unsafe.Pointer(&p.value[0])),
		C.uint8_t(p.root),
		boolToU8(p.literalPlus),
		boolToU8(p.padded),
		boolToU8(p.objects != nil),
		C.uint8_t(p.maxDepth),
		C.uint8_t(p.maxPart),
		&namePos[0],
		&nameShape[0],
		&nameAlpha[0],
		C.uint64_t(p.names.starts),
		C.uint64_t(p.names.anchored),
		C.uint64_t(p.names.hit),
		C.uint64_t(p.names.exact),
	) == 0

	if ok && p.assignment != nil {
		a := p.assignment
		var keyMapPtr *C.uint8_t
		if a.keyMap != nil {
			keyMapPtr = (*C.uint8_t)(unsafe.Pointer(&a.keyMap[0]))
		}
		var keyClasses [64]C.uint64_t
		maxLen := 0
		for i := 0; i < 64; i++ {
			keyClasses[i] = C.uint64_t(a.keys.classes[i])
			if int(a.keys.size[i]) > maxLen {
				maxLen = int(a.keys.size[i])
			}
		}
		rowWidth := maxLen + 1
		var keyAcceptPtr *C.uint64_t
		if len(a.keys.accept) > 0 {
			keyAcceptPtr = (*C.uint64_t)(unsafe.Pointer(&a.keys.accept[0]))
		}

		var fragAlphaPtr *C.uint8_t
		var fragRowShift, fragOutShift C.uint8_t
		var fragTransPtr *C.uint16_t
		var fragTransLen C.int32_t
		var fragOutLo []C.uint64_t
		var fragOutPtr *C.uint64_t
		var fragOutLen C.int32_t
		if a.fragments != nil && len(a.fragments.trans) > 0 && len(a.fragments.output) > 0 {
			fm := a.fragments
			fragAlphaPtr = (*C.uint8_t)(unsafe.Pointer(&fm.alpha[0]))
			fragRowShift = C.uint8_t(fm.rowShift)
			fragOutShift = C.uint8_t(fm.outputShift)
			fragTransPtr = (*C.uint16_t)(unsafe.Pointer(&fm.trans[0]))
			fragTransLen = C.int32_t(len(fm.trans))
			fragOutLo = make([]C.uint64_t, len(fm.output))
			for j, o := range fm.output {
				fragOutLo[j] = C.uint64_t(o[0])
			}
			fragOutPtr = &fragOutLo[0]
			fragOutLen = C.int32_t(len(fragOutLo))
		}

		var tripleIdxPtr *C.uint8_t
		var tripleRes []C.ragel_c_form_triple
		var tripleResPtr *C.ragel_c_form_triple
		var tripleResLen C.int32_t
		if a.triples != nil && len(a.triples.results) > 0 {
			tripleIdxPtr = (*C.uint8_t)(unsafe.Pointer(&a.triples.index[0]))
			tripleRes = make([]C.ragel_c_form_triple, len(a.triples.results))
			for j, tr := range a.triples.results {
				tripleRes[j] = C.ragel_c_form_triple{
					emitted: C.uint64_t(tr.emitted),
					pending: C.uint64_t(tr.pending),
					next:    C.uint16_t(tr.next),
				}
			}
			tripleResPtr = &tripleRes[0]
			tripleResLen = C.int32_t(len(tripleRes))
		}

		if C.ragel_form_plan_set_assignment(
			cp,
			keyMapPtr,
			C.uint64_t(a.keys.ids),
			(*C.uint8_t)(unsafe.Pointer(&a.keys.size[0])),
			&keyClasses[0],
			keyAcceptPtr,
			C.int32_t(len(a.keys.accept)),
			C.int32_t(rowWidth),
			C.uint64_t(a.followed),
			fragAlphaPtr,
			fragRowShift,
			fragOutShift,
			fragTransPtr,
			fragTransLen,
			fragOutPtr,
			fragOutLen,
			tripleIdxPtr,
			tripleResPtr,
			tripleResLen,
		) != 0 {
			ok = false
		}
	}

	if !ok {
		C.ragel_form_plan_free(cp)
		return nil
	}

	nat := &formPlanNative{owner: p, cp: cp}
	runtime.SetFinalizer(nat, func(x *formPlanNative) {
		if x.cp != nil {
			C.ragel_form_plan_free(x.cp)
			x.cp = nil
		}
	})
	return nat
}

func (c *FormCursor) nextNative(out *FormPair, index *FormIndex) (ok, handled bool) {
	ext := c.native.extBuf
	nat := c.native.plan
	if ext == nil || ext.buf == nil || nat == nil || nat.cp == nil || c.p == nil || len(c.data) == 0 {
		return false, false
	}
	wantTrack := index != nil && c.p.maxDepth != 0
	if c.native.idx < c.native.count && wantTrack && !c.native.tracked {
		c.native.idx = 0
		c.native.count = 0
	}

	b := ext.buf
	if c.native.idx >= c.native.count {
		if c.pos >= len(c.data) {
			return false, true
		}
		n := int(C.ragel_form_drain(
			nat.cp,
			(*C.uint8_t)(unsafe.Pointer(&c.data[0])),
			C.int32_t(len(c.data)),
			C.int32_t(c.pos),
			boolToU8(wantTrack),
			&b.evs[0],
			C.RAGEL_FORM_BATCH_EVS,
			&b.idxs[0],
			C.RAGEL_FORM_BATCH_IDXS,
		))
		if n <= 0 {
			return false, false
		}
		c.native.idx = 0
		c.native.count = n
		c.native.tracked = wantTrack
	}

	ev := &b.evs[c.native.idx]
	c.native.idx++

	flags := uint16(ev.flags)
	c.start = int(ev.start)
	c.end = int(ev.end)
	c.pos = int(ev.next_pos)

	if ev.first_plus >= 0 {
		c.count = 1
		c.plus[0] = int(ev.first_plus)
		c.extraAt = int(ev.second_plus)
	} else {
		c.count = 0
		c.extraAt = 0
	}

	c.details = FormDetails{
		KeyPlus:     flags&C.RAGEL_FORM_EV_KEY_PLUS != 0,
		ValuePlus:   flags&C.RAGEL_FORM_EV_VAL_PLUS != 0,
		PaddingOnly: flags&C.RAGEL_FORM_EV_PADDING_ONLY != 0,
		Introduced:  flags&C.RAGEL_FORM_EV_INTRODUCED != 0,
	}

	if c.p.assignment != nil {
		c.assignment.facts = Assignment{
			KeyTokens:   uint64(ev.key_tokens),
			ValueTokens: uint64(ev.value_tokens),
			KeyClass:    Class(ev.key_class),
			KeyHash:     uint32(ev.key_hash),
			MappedHash:  uint32(ev.mapped_hash),
			KeyTags:     uint16(ev.key_tags),
			ValueTags:   uint16(ev.value_tags),
		}
		if c.p.padded {
			c.edge.AssignmentEdges = AssignmentEdges{
				Leading:   int(ev.edge_leading),
				Trailing:  int(ev.edge_trailing),
				Tags:      uint16(ev.edge_tags),
				EndTokens: uint64(ev.edge_end_tokens),
			}
		}
	}

	*out = FormPair{
		Start: int(ev.start),
		Equal: int(ev.equal),
		End:   int(ev.end),
		Name: NameFacts{
			Shape:      uint32(ev.name_shape),
			FirstShape: uint32(ev.name_first_shape),
			Exact:      flags&C.RAGEL_FORM_EV_NAME_EXACT != 0,
			Contains:   flags&C.RAGEL_FORM_EV_NAME_CONTAINS != 0,
			first:      uint64(ev.name_first),
		},
		ValueFlags:        uint16(ev.value_flags),
		AssignmentDepth:   0,
		Plus:              flags&C.RAGEL_FORM_EV_PLUS != 0,
		Observed:          flags&C.RAGEL_FORM_EV_OBSERVED != 0,
		Rooted:            flags&C.RAGEL_FORM_EV_ROOTED != 0,
		RawBase64Alphabet: flags&C.RAGEL_FORM_EV_RAW_B64 != 0,
	}

	if index != nil {
		index.Bytes = uint16(ev.idx_bytes)
		index.Joins = uint8(ev.idx_joins)
		index.Invalid = c.p.maxDepth == 0 || flags&C.RAGEL_FORM_EV_IDX_INVALID != 0
		index.open = flags&C.RAGEL_FORM_EV_IDX_OPEN != 0
		index.closed = flags&C.RAGEL_FORM_EV_IDX_CLOSED != 0
		index.afterJoin = flags&C.RAGEL_FORM_EV_IDX_AFTER_JOIN != 0
		if slot := int(ev.idx_slot); slot >= 0 {
			src := &b.idxs[slot]
			d := int(src.depth)
			index.Depth = uint8(d)
			for j := 0; j < d; j++ {
				index.Parts[j] = FormPart{
					Slot:   uint32(src.parts[j].slot),
					Width:  uint8(src.parts[j].width),
					Member: src.parts[j].member != 0,
				}
			}
		} else {
			index.Depth = 0
		}
	}

	return true, true
}
