package ragel

// JSONRootPair describes the wire spelling of one top-level object
// member. Key excludes its quotes, Value includes any quotes or container
// delimiters but excludes surrounding ASCII whitespace.
type JSONRootPair struct{ Key, Value JSONSpan }

// JSONRootPairs is a lexical view for comparing object members in a
// contiguous message. It uses the primary quote boundaries and depth.
// It permits repeated separators and opaque unquoted values. A pair is
// not evidence that the enclosing document is valid. Use a fresh zero
// value for each cursor and observe each event once.
type JSONRootPairs struct {
	key   JSONSpan
	start int
	phase byte
}

const (
	pairOpen byte = iota
	pairKey
	pairColon
	pairValue
	pairRun
	pairDone
)

func pairSpace(c byte) bool { return jsonSpace(c) || c == '\v' || c == '\f' }

// Observe emits at most one committed pair. A quoted value ends at its
// own delimiter. Other values commit at an outer separator, after all
// enclosed subcontainers have finished. No value bytes are retained.
func (v *JSONRootPairs) Observe(c *JSONCursor, e JSONEvent, out *JSONRootPair) bool {
	if c == nil || out == nil || v.phase == pairDone || e.Kind == JSONPrefix || e.Start < 0 || e.End > len(c.data) || e.End <= e.Start {
		return false
	}
	b := c.data
	end := len(b) - 1
	if v.phase == pairOpen {
		v.phase = pairDone
		if end > 0 && e.Start == 0 && e.First == '{' && b[end] == '}' {
			v.phase = pairKey
		}
		return false
	}
	start := e.Start
	// A non-JSON ASCII separator can place a colon or the first atom
	// in a recovery run. Consume only this unclassified prefix.
	if v.phase != pairRun && e.Kind == JSONFragment {
		for start < e.End && pairSpace(b[start]) {
			start++
		}
		if start == e.End {
			return false
		}
	}
	switch v.phase {
	case pairKey:
		if e.Kind == JSONComma {
			return false
		}
		if e.First != '"' || !c.Text().Closed {
			v.phase = pairDone
			return false
		}
		v.key = JSONSpan{start + 1, e.End - 1}
		v.phase = pairColon
		return false
	case pairColon:
		if b[start] != ':' {
			v.phase = pairDone
			return false
		}
		v.phase = pairValue
		start++
		for start < e.End && pairSpace(b[start]) {
			start++
		}
		if start == e.End {
			return false
		}
		fallthrough
	case pairValue:
		if start >= end {
			v.phase = pairDone
			return false
		}
		if e.First == '"' {
			if !c.Text().Closed {
				v.phase = pairDone
				return false
			}
			*out = JSONRootPair{Key: v.key, Value: JSONSpan{start, e.End}}
			v.phase = pairKey
			return true
		}
		v.phase, v.start = pairRun, start
	}
	if e.Start == end || e.Depth == 1 && (e.Kind == JSONComma || e.Kind == JSONClose) {
		v.phase = pairDone
		if e.Kind == JSONComma {
			v.phase = pairKey
		}
		end = e.Start
	} else if e.End == len(b) {
		// A final unterminated inner quote owns all available bytes.
		v.phase, end = pairDone, e.End
	} else {
		return false
	}
	for end > v.start && pairSpace(b[end-1]) {
		end--
	}
	*out = JSONRootPair{Key: v.key, Value: JSONSpan{v.start, end}}
	return true
}
