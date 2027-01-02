package ragel

// Source coordinates are independent of the decoded spelling. Keep the
// two compressed endpoint tables and the fixed transfer offsets, with no
// reference to input bytes, decoder state or program.
type normalizationMap struct {
	normRawFrom, normRawTo         []int32
	width, raw                     int
	compressed, bitmapNorm, active bool
}
type transferMap struct{ width, bestFrom, pfxStart, split int }
type sourceMap struct {
	norm     normalizationMap
	transfer transferMap
}

func (sc *Scratch) normMap() normalizationMap {
	return normalizationMap{sc.normRawFrom, sc.normRawTo, sc.Stats.NormLen, sc.Stats.BytesTotal, len(sc.normBuf) > denseNormLimit, sc.bitmapNorm, sc.Stats.HasDecoded}
}
func (sc *Scratch) transferMap() transferMap {
	t := &sc.b64State
	return transferMap{sc.Stats.B64Len, t.bestFrom, t.pfxStart, int(t.pfxBytes)}
}
func (sc *Scratch) sourceMap() sourceMap { return sourceMap{sc.normMap(), sc.transferMap()} }

func (sc normalizationMap) project(from, to int) (rawFrom, rawTo int) {
	if !sc.active || sc.width <= 0 {
		return 0, 0
	}
	if from < 0 {
		from = 0
	}
	if from >= sc.width {
		return sc.raw, sc.raw
	}
	if to <= from {
		to = from + 1
	}
	if to > sc.width {
		to = sc.width
	}
	var rf, rt int
	if sc.bitmapNorm {
		rf = int(bitmapEndpoint(sc.normRawFrom, from))
		rt = int(bitmapEndpoint(sc.normRawTo, to-1))
	} else if sc.compressed {
		rf = int(normEndpoint(sc.normRawFrom, from))
		rt = int(normEndpoint(sc.normRawTo, to-1))
	} else {
		rf = int(sc.normRawFrom[from])
		rt = int(sc.normRawTo[to-1])
	}
	if rt < rf {
		rt = rf
	}
	return rf, rt
}

func (sc transferMap) boundary() (offset int, repeated bool) {
	n := sc.split
	if n == 0 || n+1 >= sc.width {
		return 0, false
	}
	return n, sc.pfxStart == sc.bestFrom && n*2+1 == sc.width
}

// TrackRawRange projects a nonempty half-open interval from one completed
// track into the current input. Invalid ranges and ranges containing the
// synthetic space between two Base64 candidates have no single source.
// A successful projection says nothing about coverage outside the interval.
// Use FieldSyntax.RawRange for a context-specific field transformation.
func (sc sourceMap) TrackRawRange(track TrackKind, from, to int) (int, int, bool) {
	if from < 0 || from >= to {
		return 0, 0, false
	}
	switch track {
	case TrackRaw:
		// Already in source coordinates.
	case TrackDecoded:
		if to > sc.norm.width {
			return 0, 0, false
		}
		from, to = sc.norm.project(from, to)
	case TrackBase64:
		if to > sc.transfer.width {
			return 0, 0, false
		}
		bt := &sc.transfer
		start, split := bt.bestFrom, bt.split
		if split > 0 {
			switch {
			case to <= split:
				start = bt.pfxStart
			case from > split:
				from -= split + 1
				to -= split + 1
			default:
				return 0, 0, false
			}
		}
		// Each output byte depends on two consecutive input sextets.
		// Never include padding or round to an enclosing quartet.
		last := to - 1
		from = start + from + from/3
		to = start + last + last/3 + 2
	default:
		return 0, 0, false
	}
	if from < 0 || from >= to || to > sc.norm.raw {
		return 0, 0, false
	}
	return from, to, true
}
