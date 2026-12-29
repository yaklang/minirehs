package ragel

// ListSuffixSpan projects one contiguous raw subspan inside a suffix.
// Begin identifies its first byte, Mark the last admissible end (inclusive).
// Previous selects the penultimate mark for a terminal delimiter which can
// also occur inside the span. A Previous mark must be non-whitespace:
// the same checkpoint otherwise has to hold an uncommitted trailing mark.
// These masks select the suffix's local outputs. The span classifier sees
// original bytes, even on an opaque suffix.
type ListSuffixSpan struct {
	Begin, Mark uint64
	Previous    bool
	Forms       *ASCIIClassifier
}

// ListSpan is a half-open interval relative to ListEvent.Start. Zero
// means no span, including a fragment longer than 65535. A suffix always
// follows a nonempty primary prefix, so its first offset is positive.
type ListSpan struct {
	Start, End uint16
	Forms      uint16
}

// The last endpoint carries either the spelling classes or its paired start.
type listMark struct{ end, value uint16 }

// Capture only the DFA result and endpoint. The register previously
// used for a prefix limit is now the residual classifier state. No byte
// is retained or replayed when a later mark replaces the current one.
func (op listTailOp) observe(x *ListSpan, m *ASCIIClassifier, q listContinuation, offset int, b byte, space bool, prior *listMark) listContinuation {
	if offset >= 65535 {
		return 0
	}
	if x.Start == 0 {
		if !op.begin {
			return 0
		}
		x.Start = uint16(offset)
		q = 1
	}
	if q != 0 {
		q = listContinuation(m.next[q][b])
	}
	// A run of wire whitespace belongs to the span only if followed
	// by another content byte. EOF never commits a speculative mark.
	if !op.prior && !space && prior.end != 0 {
		x.End, x.Forms = prior.end, prior.value
		*prior = listMark{}
	}
	if op.mark {
		mark := listMark{uint16(offset + 1), uint16(m.output[q])}
		if space {
			*prior = mark
			return q
		}
		if op.prior {
			*prior, mark = mark, *prior
		}
		x.End, x.Forms = mark.end, mark.value
	}
	return q
}
