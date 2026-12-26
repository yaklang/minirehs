package ragel

// LetterMargins combines morphology statistics of consecutive raw chunks of
// one field. It recognizes a single interval of non-letters surrounded by
// two runs of the same repeated ASCII letter. It does not own input bytes,
// assign a meaning to the interval or join separate fields.
// Start a new zero value at each transport boundary.
type LetterMargins struct {
	total, width    int
	start, end      int
	fill            byte
	closed, invalid bool
}

// Add consumes the final statistics of the chunk starting at offset.
// CollectMorphology is required. EnableSyntaxWindow can further localize
// an interval with both margins in the same chunk. The result is false
// if no continuation can restore a valid interval.
func (m *LetterMargins) Add(offset int, st *StreamStats) bool {
	if m.invalid {
		return false
	}
	if st == nil || offset != m.total || st.BytesTotal <= 0 || st.BytesTotal > 65535 ||
		st.BytesTotal > int(^uint(0)>>1)-offset || st.ZeroSignalCertified || st.NullBytes != 0 || st.HighBytes != 0 ||
		st.Ctrls != 0 || uint32(st.RawByteMask[0]) != 0 || st.RawByteMask[1]>>63 != 0 || st.HasDecoded || st.HasFences || !st.ValidUTF8 {
		m.invalid = true
		return false
	}
	n := st.BytesTotal
	m.total += n
	if offset == 0 {
		m.fill = st.RawTrim.FirstByte
		if st.RawTrim.LeadWS != 0 || (m.fill|32)-'a' >= 26 {
			m.invalid = true
			return false
		}
	}
	// The histogram establishes identity. The number of letter runs is
	// the number of letters minus the count of adjacent letter pairs.
	if st.Alphas != int(st.Freq[m.fill]) || st.Alphas > n {
		m.invalid = true
		return false
	}
	if st.Alphas == n {
		if m.width > 0 {
			m.closed = true
		}
		return true
	}
	left := st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte == m.fill
	right := st.RawTrim.TrailWS == 0 && st.RawTrim.LastByte == m.fill
	runs := st.Alphas - st.AlphaAdj
	if left {
		runs--
	}
	if right {
		runs--
	}
	if runs != 0 || m.closed || left && m.width != 0 {
		m.invalid = true
		return false
	}
	lo, hi := offset, m.total
	switch {
	case left && right:
		// Counts alone cannot split two margins. Keep the already
		// observed window. The consumer must prove its exact width.
		win := st.SyntaxWindow
		if win.Start < 0 || win.End <= win.Start || win.End > n || win.Punctuation == 0 {
			m.invalid = true
			return false
		}
		lo, hi = offset+win.Start, offset+win.End
	case left:
		lo += st.Alphas
	case right:
		hi -= st.Alphas
	}
	if m.width == 0 {
		m.start = lo
	}
	m.end = hi
	m.width += n - st.Alphas
	m.closed = right
	return true
}

// Window returns a candidate raw span and the exact number of non-letter
// bytes. The span can contain extra fill. Only accept a non-letter parse
// of exactly width bytes inside it. A false result is inconclusive.
func (m *LetterMargins) Window(total int) (start, end, width int, ok bool) {
	if m.invalid || total != m.total || !m.closed || m.width == 0 || m.end-m.start < m.width {
		return 0, 0, 0, false
	}
	return m.start, m.end, m.width, true
}
