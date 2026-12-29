//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#cgo noescape ragel_http_frame_headers
#cgo nocallback ragel_http_frame_headers
#include "http_head_fast.h"
*/
import "C"
import (
	"runtime"
	"unsafe"
)

type httpPlanNative struct {
	cp *C.ragel_c_http_plan
}

// Pointer-free exchange buffer allocated once per HTTPHeadBatch so
// cgoCheckPointer skips pointer scanning (noscan span) and only 1 pointer
// crosses into C instead of 4.
type httpHeadBatchNative struct {
	buf         *C.ragel_c_http_batch_buf
	idx         int
	count       int
	baseOff     int
	filled      bool
	reachedEnd  bool
	lastColPlan *HeaderColumnPlan
}

func (p *HTTPPlan) rebuildNative() {
	if p == nil || p.headers == nil || p.headers.keys == nil || p.headers.tokens == nil {
		p.native = nil
		return
	}
	hp := p.headers
	fk := hp.keys
	if len(hp.fields) == 0 || len(fk.keys) != len(hp.fields) || len(p.actions) != len(hp.fields) {
		p.native = nil
		return
	}
	cp := C.ragel_http_plan_new()
	if cp == nil {
		p.native = nil
		return
	}

	cfields := make([]C.ragel_c_http_field, len(hp.fields))
	for i := 1; i < len(hp.fields); i++ {
		fe := &hp.fields[i]
		kk := &fk.keys[i]
		act := p.actions[i]
		var isCookie uint8
		if p.cookie != 0 && fe.Role == p.cookie {
			isCookie = 1
		}
		cf := &cfields[i]
		for j := 0; j < 4; j++ {
			cf.word[j] = C.uint64_t(kk.word[j])
			cf.fold[j] = C.uint64_t(kk.fold[j])
		}
		cf.value_mask = C.uint16_t(fe.ValueMask)
		cf.next = C.uint16_t(kk.next)
		cf.key_len = C.uint8_t(kk.n)
		cf.action_kind = C.uint8_t(act.kind)
		cf.is_cookie = C.uint8_t(isCookie)
	}

	ok := C.ragel_http_plan_init(
		cp,
		(*C.uint8_t)(unsafe.Pointer(&fk.at[0])),
		(*C.uint16_t)(unsafe.Pointer(&fk.first[0][0])),
		(*C.ragel_c_http_field)(unsafe.Pointer(&cfields[0])),
		C.int32_t(len(cfields)),
		(*C.uint8_t)(unsafe.Pointer(&hp.tokens.fold[0])),
		C.uint64_t(hp.tokens.seed),
		C.uint8_t(hp.tokens.delim),
		(*C.uint32_t)(unsafe.Pointer(&hp.value[0])),
	) == 0

	if ok && p.values != nil {
		for id := 1; id < len(p.values.byID); id++ {
			ex := p.values.byID[id]
			if ex == nil || len(ex.next) == 0 || len(ex.out) == 0 {
				continue
			}
			if C.ragel_http_plan_add_exact(
				cp,
				C.uint16_t(id),
				(*C.uint16_t)(unsafe.Pointer(&ex.class[0])),
				C.int32_t(ex.width),
				(*C.uint16_t)(unsafe.Pointer(&ex.next[0])),
				C.int32_t(len(ex.next)),
				(*C.uint16_t)(unsafe.Pointer(&ex.out[0])),
				C.int32_t(len(ex.out)),
			) != 0 {
				ok = false
				break
			}
		}
	}

	if ok {
		for id := 1; id < len(p.actions); id++ {
			act := p.actions[id]
			if (act.kind != HTTPTransfer && act.kind != HTTPLiterals) || act.terms == nil {
				continue
			}
			tm := act.terms
			if len(tm.trans) == 0 || len(tm.output) == 0 {
				continue
			}
			outLo := make([]C.uint64_t, len(tm.output))
			outHi := make([]C.uint64_t, len(tm.output))
			for j, o := range tm.output {
				outLo[j] = C.uint64_t(o[0])
				outHi[j] = C.uint64_t(o[1])
			}
			if C.ragel_http_plan_add_terms(
				cp,
				C.uint16_t(id),
				(*C.uint8_t)(unsafe.Pointer(&tm.alpha[0])),
				C.uint8_t(tm.rowShift),
				C.uint8_t(tm.outputShift),
				(*C.uint16_t)(unsafe.Pointer(&tm.trans[0])),
				C.int32_t(len(tm.trans)),
				(*C.uint64_t)(unsafe.Pointer(&outLo[0])),
				(*C.uint64_t)(unsafe.Pointer(&outHi[0])),
				C.int32_t(len(tm.output)),
			) != 0 {
				ok = false
				break
			}
		}
	}

	if !ok {
		C.ragel_http_plan_free(cp)
		p.native = nil
		return
	}

	hn := &httpPlanNative{cp: cp}
	runtime.SetFinalizer(hn, func(x *httpPlanNative) {
		if x.cp != nil {
			C.ragel_http_plan_free(x.cp)
			x.cp = nil
		}
	})
	p.native = hn
}

func (b *HTTPHeadBatch) resetNative() {
	b.native.idx = 0
	b.native.count = 0
	b.native.baseOff = 0
	b.native.filled = false
	b.native.reachedEnd = false
}

func (b *HTTPHeadBatch) fillNative(h *HTTPHead, off int, hash bool, maxUnknown int, cookies *CookieBatch) bool {
	if h == nil || h.plan == nil || h.plan.native == nil || h.plan.native.cp == nil {
		return false
	}
	if off < 0 || off >= len(b.data) || b.native.reachedEnd {
		return false
	}
	rem := b.data[off:]
	if len(rem) == 0 {
		return false
	}
	buf := b.native.buf
	if buf == nil {
		buf = new(C.ragel_c_http_batch_buf)
		b.native.buf = buf
	}

	var cg *C.ragel_c_cookie_grammar
	maxCookies := C.int32_t(0)
	var frameFlags C.uint8_t
	if hash {
		frameFlags |= C.RAGEL_HTTP_FLAG_WANT_HASH
	}
	if cookies != nil && cookies.canStartLine() {
		frameFlags |= C.RAGEL_HTTP_FLAG_STREAM_COOKIES
		if b.cookieLimit != 0 && cookies.grammar.native != nil && cookies.grammar.native.cg != nil {
			cg = cookies.grammar.native.cg
			limit := C.RAGEL_HTTP_BATCH_CKS
			if b.cookieLimit > 0 {
				if b.cookieLimit < limit {
					limit = b.cookieLimit
				}
				frameFlags |= C.RAGEL_HTTP_FLAG_STOP_COOKIE_ON_FALLBACK
			}
			maxCookies = C.int32_t(limit)
		}
	}

	if h.columns != nil && h.columns.plan != nil && h.columns.plan.owner == h.plan {
		if b.native.lastColPlan != h.columns.plan {
			buf.col_mask = [4]C.uint64_t{}
			for id, a := range h.columns.plan.actions {
				if a.Role != 0 && id > 0 && id < 256 {
					buf.col_mask[id>>6] |= C.uint64_t(1) << uint(id&63)
				}
			}
			b.native.lastColPlan = h.columns.plan
		}
		frameFlags |= C.RAGEL_HTTP_FLAG_HAS_COL_MASK
	}

	C.ragel_http_frame_headers(
		h.plan.native.cp,
		cg,
		(*C.uint8_t)(unsafe.Pointer(&rem[0])),
		C.int32_t(len(rem)),
		C.int64_t(h.maxLength),
		frameFlags,
		C.int32_t(maxUnknown),
		maxCookies,
		buf,
	)
	if buf.num_headers <= 0 {
		return false
	}
	b.hash = hash
	b.native.baseOff = off
	b.native.idx = 0
	b.native.count = int(buf.num_headers)
	b.native.filled = true
	b.native.reachedEnd = buf.reached_empty != 0
	if b.cookieLimit > 0 {
		b.cookieLimit -= int(buf.num_cookies)
		if b.cookieLimit < 0 {
			b.cookieLimit = 0
		}
	}
	return true
}

func (b *HTTPHeadBatch) openHeaderNative(h *HTTPHead, data, scratch []byte, hash bool, out *HeaderLine, control *HTTPControl, cookies *CookieBatch) (line, rest, lower []byte, handled bool) {
	if len(data) == 0 || len(data) > len(b.data) {
		return nil, nil, nil, false
	}
	off := len(b.data) - len(data)
	if &b.data[off] != &data[0] {
		return nil, nil, nil, false
	}

	if b.native.idx < b.native.count {
		rel := off - b.native.baseOff
		if b.hash != hash || int(b.native.buf.hdrs[b.native.idx].line_start) != rel {
			if b.hash != hash {
				b.resetNative()
			} else {
				hdrs := &b.native.buf.hdrs
				for b.native.idx < b.native.count && int(hdrs[b.native.idx].line_start) < rel {
					b.native.idx++
				}
				if b.native.idx < b.native.count && int(hdrs[b.native.idx].line_start) != rel {
					b.resetNative()
				}
			}
		}
	}

	if b.native.idx >= b.native.count {
		if !b.fillNative(h, off, hash, len(scratch), cookies) {
			return nil, nil, nil, false
		}
	}

	buf := b.native.buf
	ev := &buf.hdrs[b.native.idx]
	b.native.idx++

	flags := uint32(ev.flags)
	if flags&C.RAGEL_HTTP_EV_FALLBACK != 0 {
		return nil, nil, nil, false
	}

	if h.columns != nil {
		h.columns.clear()
	}

	lineStart := int(ev.line_start)
	lineLen := int(ev.line_end) - lineStart
	nextOff := int(ev.next_pos) - lineStart

	if flags&C.RAGEL_HTTP_EV_FAST_PLAIN != 0 {
		delim := int(ev.delimiter)
		id := uint16(ev.id)
		plan := h.plan
		if id != 0 {
			fe := &plan.headers.fields[id]
			out.HeaderIdentity = fe.HeaderIdentity
			if hash {
				out.Hash = fe.hash
			} else {
				out.Hash = 0
			}
		} else {
			out.HeaderIdentity = HeaderIdentity{}
			out.Hash = uint64(ev.aux0)
			if delim > 0 && delim <= len(scratch) {
				lower = scratch[:delim]
				for j := 0; j < delim; j++ {
					lower[j] = asciiLowerLUT[data[j]]
				}
			}
		}
		out.NameStart = 0
		out.NameEnd = delim
		out.Delimiter = delim
		out.ValueStart = int(ev.val_start)
		out.ValueEnd = int(ev.val_end)
		out.ValueTags = uint16(ev.value_tags)
		out.Valid = true
		out.HasNUL = false

		if b.dirtyControl || control.Kind != HTTPPlain {
			*control = HTTPControl{}
			b.dirtyControl = false
		}
		control.ExactID = uint16(ev.exact_id)
		control.ExactKnown = flags&C.RAGEL_HTTP_EV_EXACT_KNOWN != 0
		control.Status = 0

		h.Next = h.maxLength - len(data) + nextOff
		if plan.window == 0 || h.Next-h.Start <= plan.window {
			h.CRLF = true
			if h.BareLF {
				h.Status |= Invalid | Recovered
			}
		}
		return data[:lineLen], data[nextOff:], lower, true
	}

	terminated := flags&C.RAGEL_HTTP_EV_TERMINATED != 0

	if flags&C.RAGEL_HTTP_EV_EMPTY != 0 {
		if b.dirtyControl || control.Kind != HTTPPlain {
			*control = HTTPControl{}
			b.dirtyControl = false
		} else {
			control.ExactID = 0
			control.ExactKnown = false
			control.Status = 0
		}
		*out = HeaderLine{Delimiter: -1}
		if terminated {
			rest = data[nextOff:]
		}
		h.Next = h.maxLength - len(data) + nextOff
		h.end(terminated)
		return data[:0], rest, nil, true
	}

	delim := int(ev.delimiter)
	hasNUL := flags&C.RAGEL_HTTP_EV_HAS_NUL != 0
	id := uint16(ev.id)
	plan := h.plan

	var kind HTTPFieldKind
	if id != 0 {
		fe := &plan.headers.fields[id]
		out.HeaderIdentity = fe.HeaderIdentity
		if hash {
			out.Hash = fe.hash
		} else {
			out.Hash = 0
		}
		kind = plan.actions[id].kind
	} else {
		out.HeaderIdentity = HeaderIdentity{}
		out.Hash = uint64(ev.aux0)
		if delim > 0 && delim <= len(scratch) {
			lower = scratch[:delim]
			for j := 0; j < delim; j++ {
				lower[j] = asciiLowerLUT[data[j]]
			}
		}
	}
	out.NameStart = 0
	out.NameEnd = delim
	out.Delimiter = delim
	out.Valid = true

	if flags&C.RAGEL_HTTP_EV_INLINE_COOKIE != 0 && cookies != nil {
		if b.dirtyControl || control.Kind != HTTPPlain {
			*control = HTTPControl{}
			b.dirtyControl = false
		} else {
			control.ExactID = 0
			control.ExactKnown = false
			control.Status = 0
		}
		out.HasNUL = false
		out.ValueTags = 0
		out.ValueStart = delim + 1
		out.ValueEnd = delim + 1

		first := int(ev.cookie_first)
		cnt := int(ev.cookie_count)
		cn := &cookies.native
		cn.inline = buf.cookies[first : first+cnt]
		cn.inlineRaw = data[delim+1:]
		cn.idx = 0
		cn.count = cnt
		cn.inlineLineEnd = lineLen
		cn.inlineNextOff = nextOff
		cn.inlineValStart = int(ev.val_start)
		cn.inlineValEnd = int(ev.val_end)
		cn.inlineTerm = terminated
		cn.inlineNUL = hasNUL
		cn.inlineActive = true
		return nil, nil, lower, true
	}

	line = data[:lineLen]
	if terminated {
		rest = data[nextOff:]
	}
	out.ValueStart = int(ev.val_start)
	out.ValueEnd = int(ev.val_end)
	out.HasNUL = hasNUL
	out.ValueTags = uint16(ev.value_tags)

	base := h.maxLength - len(data)
	if kind == HTTPPlain {
		if b.dirtyControl || control.Kind != HTTPPlain {
			*control = HTTPControl{}
			b.dirtyControl = false
		}
		control.Kind = HTTPPlain
		control.ExactID = uint16(ev.exact_id)
		control.ExactKnown = flags&C.RAGEL_HTTP_EV_EXACT_KNOWN != 0
		control.Status = 0

		h.Next = base + nextOff
		if terminated {
			if plan.window == 0 || h.Next-h.Start <= plan.window {
				if nextOff-lineLen >= 2 {
					h.CRLF = true
				} else {
					h.BareLF = true
				}
				if h.CRLF && h.BareLF {
					h.Status |= Invalid | Recovered
				}
			}
		} else {
			h.Status |= Partial
		}
		if hasNUL {
			h.Status |= Invalid | Recovered
		}
		return line, rest, lower, true
	}

	*control = HTTPControl{
		ExactID:         uint16(ev.exact_id),
		ExactKnown:      flags&C.RAGEL_HTTP_EV_EXACT_KNOWN != 0,
		Kind:            kind,
		Status:          GrammarStatus(flags >> 16),
		Length:          int(int64(ev.aux0)),
		InvalidLength:   flags&C.RAGEL_HTTP_EV_INV_LENGTH != 0,
		TooLarge:        flags&C.RAGEL_HTTP_EV_TOO_LARGE != 0,
		LeadingZero:     flags&C.RAGEL_HTTP_EV_LEADING_ZERO != 0,
		ContainsChunked: flags&C.RAGEL_HTTP_EV_HAS_CHUNKED != 0,
		Chunked:         flags&C.RAGEL_HTTP_EV_CHUNKED != 0,
		Identity:        flags&C.RAGEL_HTTP_EV_IDENTITY != 0,
		ControlByte:     flags&C.RAGEL_HTTP_EV_CTRL_BYTE != 0,
		DoubleSpace:     flags&C.RAGEL_HTTP_EV_DOUBLE_SPACE != 0,
		TrailingSpace:   flags&C.RAGEL_HTTP_EV_TRAILING_SPACE != 0,
		Lo:              uint64(ev.aux0),
		Hi:              uint64(ev.aux1),
	}
	if kind == HTTPLength {
		control.Lo = 0
		control.Hi = 0
	} else {
		control.Length = 0
	}
	b.dirtyControl = true
	h.commitFramed(base, lineLen, nextOff, terminated, true, hasNUL, control)
	return line, rest, lower, true
}

func (b *CookieBatch) isInlineHeader() bool {
	return b.native.inlineActive
}

func (b *CookieBatch) closeInlineCookie(h *HTTPHead, data []byte, out *HeaderLine) (line, rest []byte) {
	cn := &b.native
	value := out.Delimiter + 1
	if value <= 0 || value > len(data) || len(data)-value != len(cn.inlineRaw) || (len(cn.inlineRaw) > 0 && &data[value] != &cn.inlineRaw[0]) {
		return nil, nil
	}
	lineLen := cn.inlineLineEnd
	nextOff := cn.inlineNextOff
	terminated := cn.inlineTerm
	hasNUL := out.HasNUL || cn.inlineNUL
	out.HasNUL = hasNUL
	out.ValueStart = cn.inlineValStart
	out.ValueEnd = cn.inlineValEnd

	line = data[:lineLen]
	if terminated {
		rest = data[nextOff:]
	}

	cn.inline = nil
	cn.inlineRaw = nil
	cn.idx = 0
	cn.count = 0
	cn.inlineActive = false

	h.commitFramed(h.maxLength-len(data), lineLen, nextOff, terminated, out.Valid, hasNUL, &zeroHTTPControl)
	return line, rest
}
