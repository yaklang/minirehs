package ragel

// A capture can be an excerpt rather than a JSON document. Each candidate
// uses the shared string decoder, but a following colon alone commits it.
// Neither failed recovery nor an output limit resets the physical cursor.
type responseKeyReader struct {
	text            JSONStringReader
	fold            jsonKeyProjection
	quoted, waiting bool
}

func (k *responseKeyReader) pending() bool { return k.quoted || k.waiting }

// Invalid UTF-8 is lower-cased with one replacement rune per malformed
// source byte, as in Go string iteration. Reconsider at most three bytes
// of an incomplete code point. No previous field or string is revisited.
func (k *responseKeyReader) replaceByte() {
	tail, n := k.fold.pending, k.fold.n
	k.fold.n, k.fold.invalid = 0, false
	k.fold.fold(0xef)
	k.fold.fold(0xbf)
	k.fold.fold(0xbd)
	for _, c := range tail[1:n] {
		k.fold.fold(c)
		if k.fold.invalid {
			k.replaceByte()
		}
	}
}

func (r *ResponseReader) observeKey(pos int, c byte, keys []ResponseKey) {
	k, f, p := &r.key, &r.f, r.p
	if f.Keys == len(keys) {
		if c == '"' {
			f.Status |= Overflow
		}
		return
	}
	if k.quoted {
		k.text.consume([]byte{c}, false)
		if !k.text.done {
			if pos-k.text.facts.Start < p.keyBytes {
				k.fold.fold(c)
				if k.fold.invalid {
					k.replaceByte()
				}
			}
			return
		}
		k.quoted, k.waiting = false, true
		f.Status |= k.text.facts.Status
		return
	}
	if k.waiting {
		if c <= ' ' {
			return
		}
		k.waiting = false
		v := &k.text.facts
		if c == ':' {
			if v.End-v.Start > p.keyBytes {
				f.Status |= Overflow
				return
			}
			for k.fold.n != 0 {
				k.replaceByte()
			}
			keys[f.Keys] = ResponseKey{JSONSpan: JSONSpan{Start: v.Start, End: v.End}, Hash: k.fold.hash, Status: v.Status}
			f.Keys++
			return
		}
		// The byte immediately after a quote was consumed as its
		// separator, even in an incomplete or concatenated excerpt.
		if pos == v.End+1 {
			return
		}
	}
	if c == '"' {
		_ = k.text.Reset(p.strings, pos+1, nil)
		k.fold = jsonKeyProjection{hash: p.seed}
		k.quoted = true
	}
}
