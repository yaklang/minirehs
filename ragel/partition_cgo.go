//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#include "partition_fast.h"
*/
import "C"
import (
	"runtime"
	"unsafe"
)

type partitionPlanNative struct {
	cp *C.ragel_c_part_plan
}

type partitionPartsBuf struct {
	parts []C.ragel_c_part
	st    *C.ragel_c_part_state
}

func (b partitionPartsBuf) reset() partitionPartsBuf {
	return partitionPartsBuf{parts: b.parts[:0], st: b.st}
}

func buildPartitionPlanNative(p *PartitionPlan) *partitionPlanNative {
	if p == nil || p.table == nil || len(p.Open) > 32 || len(p.Close) > 32 {
		return nil
	}
	cp := C.ragel_part_plan_new()
	if cp == nil {
		return nil
	}
	t := p.table
	for b := 0; b < 256; b++ {
		cp.flags[b] = C.uint16_t(p.flags[b])
		cp.tbl_flags[b] = C.uint16_t(t.Flags[b])
		var sf C.uint8_t
		if t.flags[b]&surfaceQuote != 0 {
			sf |= C.RAGEL_PSF_QUOTE
		}
		if t.flags[b]&surfacePrefix != 0 {
			sf |= C.RAGEL_PSF_PREFIX
		}
		cp.surf_flags[b] = sf
		cp.paren[b] = C.int8_t(t.paren[b])
	}
	cp.plain_stop = C.uint16_t(p.PlainStop)
	cp.line_end = C.uint8_t(t.LineEnd)
	cp.escape = C.uint8_t(t.Escape)
	cp.infix = C.uint8_t(t.Infix)
	cp.except_before_line = C.uint8_t(t.ExceptBeforeLine)
	if len(t.LineOpen) == 2 {
		cp.has_line_open = 1
		cp.line_open[0] = C.uint8_t(t.LineOpen[0])
		cp.line_open[1] = C.uint8_t(t.LineOpen[1])
	}
	if len(t.BlockOpen) == 2 {
		cp.has_block_open = 1
		cp.block_open[0] = C.uint8_t(t.BlockOpen[0])
		cp.block_open[1] = C.uint8_t(t.BlockOpen[1])
	}
	if len(t.BlockClose) == 2 {
		cp.has_block_close = 1
		cp.block_close[0] = C.uint8_t(t.BlockClose[0])
		cp.block_close[1] = C.uint8_t(t.BlockClose[1])
	}
	cp.open_len = C.int32_t(len(p.Open))
	for j := 0; j < len(p.Open); j++ {
		cp.open_lit[j] = C.uint8_t(p.Open[j])
	}
	cp.close_len = C.int32_t(len(p.Close))
	for j := 0; j < len(p.Close); j++ {
		cp.close_lit[j] = C.uint8_t(p.Close[j])
	}
	cp.statement = C.uint8_t(p.Statement)
	cp.separator = C.uint8_t(p.Separator)
	cp.relax_close = C.uint8_t(p.RelaxClose)
	cp.relax_space = C.uint8_t(p.RelaxSpace)
	cp.cr = C.uint8_t(p.CR)
	cp.inline_q = C.uint8_t(p.Inline)
	cp.safe_prefix = C.int32_t(p.SafePrefix)
	cp.max_parts = C.int32_t(p.MaxParts)
	cp.paragraph_min = C.int32_t(p.ParagraphMin)
	cp.backtrack = C.int32_t(p.Backtrack)
	cp.depth_limit = C.int32_t(p.DepthLimit)
	cp.max_indent = C.int32_t(p.MaxIndent)
	cp.min_run = C.int32_t(p.MinRun)
	C.ragel_part_plan_finalize(cp)

	np := &partitionPlanNative{cp: cp}
	runtime.SetFinalizer(np, func(x *partitionPlanNative) {
		if x.cp != nil {
			C.ragel_part_plan_free(x.cp)
			x.cp = nil
		}
	})
	return np
}

func b2u8(b bool) C.uint8_t {
	if b {
		return 1
	}
	return 0
}

func (c *boundaryState) advanceClosedNative(src []byte, i int, buf *partitionPartsBuf) bool {
	if c.plan == nil || c.plan.native == nil || len(src)-i < 64 {
		return false
	}
	if buf.st == nil {
		buf.st = new(C.ragel_c_part_state)
	}
	st := buf.st
	*st = C.ragel_c_part_state{}
	st.escape_cut = C.int32_t(c.escapeCut)
	st.safe = C.int32_t(c.safe)
	st.size = C.int32_t(c.size)
	st.skip = C.int32_t(c.skip)
	st.depth = C.int32_t(c.depth)
	st.deep = C.int32_t(c.deep)
	st.excess = C.int32_t(c.excess)
	for k := 0; k < 8; k++ {
		st.nest[k] = C.int32_t(c.nest[k])
	}
	st.count = C.int32_t(c.count)
	st.run_start = C.int32_t(c.runStart)
	st.cuts_target = C.int32_t(c.cuts.target)
	st.cuts_start = C.int32_t(c.cuts.start)
	st.cuts_len = C.int32_t(len(c.cuts.parts))
	st.cuts_explicit = b2u8(c.cuts.explicit)
	st.cuts_overflow = b2u8(c.cuts.overflow)
	st.ckpt_target = C.int32_t(c.checkpoint.target)
	st.ckpt_start = C.int32_t(c.checkpoint.start)
	st.ckpt_len = C.int32_t(len(c.checkpoint.parts))
	st.ckpt_explicit = b2u8(c.checkpoint.explicit)
	st.ckpt_overflow = b2u8(c.checkpoint.overflow)
	st.skipped = b2u8(c.skipped)
	st.plain = b2u8(c.plain)
	st.line_start = b2u8(c.lineStart)
	st.line = b2u8(c.line)
	st.block = b2u8(c.block)
	st.escaped = b2u8(c.escaped)
	st.enclosed = b2u8(c.enclosed)
	st.quote = C.uint8_t(c.quote)
	st.marker = C.uint8_t(c.marker)
	st.opening = b2u8(c.opening)
	st.closing = b2u8(c.closing)
	st.tail = b2u8(c.tail)

	needCap := c.plan.MaxParts
	if needCap > 128 && !c.cuts.explicit {
		est := len(c.cuts.parts) + (len(src)-i)/max(c.cuts.target/2, 1) + 16
		if est < needCap {
			needCap = est
		}
	}
	if needCap < len(c.cuts.parts)+16 {
		needCap = len(c.cuts.parts) + 16
	}
	parts := buf.parts
	if cap(parts) < needCap {
		parts = make([]C.ragel_c_part, needCap)
	} else {
		parts = parts[:needCap]
	}
	for k, pt := range c.cuts.parts {
		parts[k] = C.ragel_c_part{
			start:    C.int32_t(pt.Start),
			end:      C.int32_t(pt.End),
			kind:     C.uint8_t(pt.Kind),
			enclosed: b2u8(pt.Enclosed),
		}
	}

	srcPtr := (*C.uint8_t)(unsafe.Pointer(&src[0]))
	for i < len(src) {
		nextI := int(C.ragel_part_advance_closed(
			c.plan.native.cp, st, srcPtr, C.int32_t(i), C.int32_t(len(src)),
			&parts[0], C.int32_t(len(parts)),
		))
		i = nextI
		if i < len(src) {
			grown := make([]C.ragel_c_part, len(parts)*2)
			copy(grown, parts[:int(st.cuts_len)])
			parts = grown
		}
	}
	buf.parts = parts

	c.escapeCut = int(st.escape_cut)
	c.safe = int(st.safe)
	c.size = int(st.size)
	c.skip = int(st.skip)
	c.depth = int(st.depth)
	c.deep = int(st.deep)
	c.excess = int(st.excess)
	for k := 0; k < 8; k++ {
		c.nest[k] = int(st.nest[k])
	}
	c.count = int(st.count)
	c.runStart = int(st.run_start)
	c.cuts.target = int(st.cuts_target)
	c.cuts.start = int(st.cuts_start)
	c.cuts.explicit = st.cuts_explicit != 0
	c.cuts.overflow = st.cuts_overflow != 0
	nParts := int(st.cuts_len)
	if cap(c.cuts.parts) < nParts {
		c.cuts.parts = make([]Partition, nParts)
	} else {
		c.cuts.parts = c.cuts.parts[:nParts]
	}
	for k := 0; k < nParts; k++ {
		c.cuts.parts[k] = Partition{
			Start:    int(parts[k].start),
			End:      int(parts[k].end),
			Kind:     PartitionKind(parts[k].kind),
			Enclosed: parts[k].enclosed != 0,
		}
	}
	c.checkpoint.target = int(st.ckpt_target)
	c.checkpoint.start = int(st.ckpt_start)
	c.checkpoint.explicit = st.ckpt_explicit != 0
	c.checkpoint.overflow = st.ckpt_overflow != 0
	ckptLen := int(st.ckpt_len)
	if ckptLen <= len(c.cuts.parts) {
		c.checkpoint.parts = c.cuts.parts[:ckptLen]
	}
	c.skipped = st.skipped != 0
	c.plain = st.plain != 0
	c.lineStart = st.line_start != 0
	c.line = st.line != 0
	c.block = st.block != 0
	c.escaped = st.escaped != 0
	c.enclosed = st.enclosed != 0
	c.quote = byte(st.quote)
	c.marker = byte(st.marker)
	c.opening = st.opening != 0
	c.closing = st.closing != 0
	c.tail = st.tail != 0
	return true
}
