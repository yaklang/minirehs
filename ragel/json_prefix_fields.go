package ragel

import "math/bits"

// JSONPrefixFields selects the first value of each requested ASCII key in
// a possibly unfinished object. It is a lexical prefix projection, not a
// strict document parser. It accepts repeated commas, C0 padding and
// opaque non-string members. Keys match their transmitted spelling, with
// backslash protecting one byte. A partial member never supplies a string.
//
// One classifier output bit selects one slot. The caller supplies the same
// result slice throughout a field. The zero reader holds no input pointers.
type JSONPrefixFields struct {
	keys                  *ASCIIClassifier
	n, start, depth       int
	keyState              uint16
	phase                 byte
	escaped, slash, final bool
	hits, seen            uint64
	status                GrammarStatus
}

// JSONSelectedField contains offsets relative to the complete object. For
// a non-string the first byte alone establishes the kind. A complete
// string's span excludes its delimiters. Values are never implicitly decoded.
type JSONSelectedField struct {
	JSONSpan
	Present, String, Escaped bool
}

const (
	prefixOpen byte = iota
	prefixKey
	prefixName
	prefixColon
	prefixValue
	prefixText
	prefixOpaque
	prefixNestedText
	prefixEnd
)

// SelectJSONPrefix starts one field with the declared raw-key expressions.
func (keys *ASCIIClassifier) SelectJSONPrefix() JSONPrefixFields {
	return JSONPrefixFields{keys: keys}
}

func (p *JSONPrefixFields) commit(out []JSONSelectedField, v JSONSelectedField) {
	for mask := p.hits &^ p.seen; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros64(mask)
		if i >= len(out) {
			p.status |= Overflow
			continue
		}
		out[i] = v
	}
	p.seen |= p.hits
}

// Feed consumes a chunk of one root object. Each field starts with a
// fresh reader. Evidence committed before an invalid suffix remains valid.
// The opaque value depth uses a counter, never a recursive stack.
func (p *JSONPrefixFields) Feed(chunk []byte, final bool, out []JSONSelectedField) GrammarStatus {
	if p.final || p.keys == nil || len(p.keys.next) < 2 {
		return Invalid
	}
	if p.n == 0 {
		clear(out)
	}
	if len(chunk) > int(^uint(0)>>1)-p.n {
		p.final = true
		return p.status | Overflow
	}
	for _, c := range chunk {
		i := p.n
		p.n++
		switch p.phase {
		case prefixOpen:
			if c != '{' {
				p.status |= Invalid
				p.phase = prefixEnd
				continue
			}
			p.phase = prefixKey
		case prefixKey:
			switch {
			case c <= ' ' || c == ',':
			case c == '"':
				p.phase, p.keyState = prefixName, 1
			case c == '}':
				p.phase = prefixEnd
			default:
				p.status |= Invalid
				p.phase = prefixEnd
			}
		case prefixName, prefixText, prefixNestedText:
			if p.slash {
				p.slash = false
			} else if c == '\\' {
				p.slash, p.escaped = true, true
			} else if c == '"' {
				switch p.phase {
				case prefixName:
					p.hits = p.keys.output[p.keyState]
					p.phase = prefixColon
				case prefixText:
					p.commit(out, JSONSelectedField{JSONSpan{p.start, i}, true, true, p.escaped})
					p.phase = prefixKey
				default:
					p.phase = prefixOpaque
				}
				p.escaped = false
				continue
			}
			if p.phase == prefixName {
				p.keyState = p.keys.next[p.keyState][c]
			}
		case prefixColon:
			if c <= ' ' {
				continue
			}
			if c != ':' {
				p.status |= Invalid
				p.phase = prefixEnd
				continue
			}
			p.phase = prefixValue
		case prefixValue:
			if c <= ' ' {
				continue
			}
			if c == '"' {
				p.start, p.phase = i+1, prefixText
				continue
			}
			p.commit(out, JSONSelectedField{JSONSpan: JSONSpan{i, i + 1}, Present: true})
			p.phase = prefixOpaque
			fallthrough
		case prefixOpaque:
			switch c {
			case '"':
				p.phase = prefixNestedText
			case '{', '[':
				p.depth++
			case '}', ']':
				if p.depth > 0 {
					p.depth--
				} else {
					if c == ']' {
						p.status |= Invalid
					}
					p.phase = prefixEnd
				}
			case ',':
				if p.depth == 0 {
					p.phase = prefixKey
				}
			}
		case prefixEnd:
			if c > ' ' {
				p.status |= Invalid
			}
		}
	}
	p.final = final
	if !final {
		return p.status | Partial | Pending
	}
	if p.phase != prefixEnd {
		p.status |= Invalid | Partial
	}
	return p.status
}
