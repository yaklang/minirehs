package ragel

// Small decoder lanes use a dense table. Large lanes store the two endpoints
// independently: output bytes can share a source span, and a decoder may
// consume input without emitting anything. Each stage consumes consecutive
// spans in order and emits zero or more copies of [first.from, last.to).
// Thus both endpoint sequences are nondecreasing, in [0, limit].
const denseNormLimit = 32 << 10

// Each block holds an absolute base and 16 one-byte deltas. A jump of 256
// or more from the base promotes that block to 16 absolute offsets. Its
// spill slot is the 256-byte source bucket where the jump landed. The next
// block starts at or after that endpoint, so no bucket can be reused. There
// are at most floor(limit / 256) spills, even when the last offset == limit.
// The complement of the spill index fits in a negative int32 for all int32
// offsets. See sd_put_endpoint in stream_decode_fast.c.
func normEndpointWords(limit int) int {
	if limit <= denseNormLimit {
		return limit
	}
	return 5*((limit-1)/16+1) + 16*(limit/256)
}

// Endpoints must be appended in order. Clear each packed word on its first
// write, so a reused lane needs no table reset.
func putNormEndpoint(table []int32, limit, i int, v int32) {
	block, j := 5*(i/16), i&15
	if j == 0 {
		table[block] = v
	}
	base := table[block]
	if base < 0 {
		table[int(^base)+j] = v
		return
	}
	if v-base >= 256 {
		spill := 5*((limit-1)/16+1) + 16*(int(v)/256-1)
		for k := 0; k < j; k++ {
			table[spill+k] = base + normDelta(table, block, k)
		}
		table[block] = ^int32(spill)
		table[spill+j] = v
		return
	}
	word := block + 1 + j/4
	if j&3 == 0 {
		table[word] = v - base
	} else {
		table[word] |= (v - base) << (8 * (j & 3))
	}
}

func normDelta(table []int32, block, j int) int32 {
	return (table[block+1+j/4] >> (8 * (j & 3))) & 255
}

func normEndpoint(table []int32, i int) int32 {
	block, j := 5*(i/16), i&15
	base := table[block]
	if base < 0 {
		return table[int(^base)+j]
	}
	return base + normDelta(table, block, j)
}
