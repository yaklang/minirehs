package ragel

import "math/bits"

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
	// Above the dense limit a block table uses at least 5/16 words
	// per byte and a bitmap at most 11/128 words per byte plus 11 words.
	if len(table) < limit/4 {
		putBitmapEndpoint(table, i, v)
		return
	}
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

// Store endpoint v[i] as a set bit at x = i + v[i]. Even repeated offsets
// give strictly increasing x. With i < limit and v[i] <= limit the bitmap
// needs at most 2*limit bits. x fits uint32 even at the int32 input limit.
//
// Word 0 is the last page. Each page holds a cumulative count and 256
// bits. Every 64th output records its page at the opposite end of the
// table. Use the same layout in sd_put_bitmap_endpoint in stream_decode_fast.c.
const endpointPage = 9

func bitmapEndpointWords(limit int) int {
	return 1 + endpointPage*((limit-1)/128+1) + (limit-1)/64 + 1
}

// Initialize pages on first use. A jump over dropped input needs only
// the cumulative counts for the empty pages, never a bitmap reset there.
func putBitmapEndpoint(table []int32, i int, v int32) {
	x := uint32(i) + uint32(v)
	page := int(x >> 8)
	start := 1 + page*endpointPage
	if i == 0 || int(table[0]) != page {
		prev := int(table[0])
		if i == 0 {
			prev = -1
		}
		for j := prev + 1; j < page; j++ {
			table[1+j*endpointPage] = int32(i)
		}
		clear(table[start+1 : start+endpointPage])
		table[0] = int32(page)
	}
	table[start] = int32(i + 1)
	table[start+1+int(x>>5&7)] |= int32(1) << (x & 31)
	if i&63 == 0 {
		table[len(table)-1-i/64] = int32(page)
	}
}

// The checkpoint typically selects the exact page. Large jumps use at
// most 24 bisections, even when a single byte follows a very long gap.
// All reads refer to committed bits, including during a decoder callback.
func bitmapEndpoint(table []int32, i int) int32 {
	page := int(table[len(table)-1-i/64])
	if int(table[1+page*endpointPage]) <= i {
		page++
		if int(table[1+page*endpointPage]) <= i {
			hi := int(table[0])
			for page < hi {
				mid := (page + hi) / 2
				if int(table[1+mid*endpointPage]) <= i {
					page = mid + 1
				} else {
					hi = mid
				}
			}
		}
	}
	start := 1 + page*endpointPage
	rank := i
	if page != 0 {
		rank -= int(table[start-endpointPage])
	}
	for j, w := range table[start+1 : start+endpointPage] {
		word := uint32(w)
		n := bits.OnesCount32(word)
		if rank < n {
			for ; rank > 0; rank-- {
				word &= word - 1
			}
			return int32((uint32(page) << 8) + uint32(32*j+bits.TrailingZeros32(word)) - uint32(i))
		}
		rank -= n
	}
	panic("ragel: inconsistent decoder endpoint")
}
