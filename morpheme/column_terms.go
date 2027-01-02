package morpheme

import "math/bits"

// The original event stream already classified every glyph. Iterate
// just the marked positions and use the gaps as complete word runs.
type marks uint32

func (b *marks) next() int {
	i := bits.TrailingZeros32(uint32(*b))
	*b &= *b - 1
	return i
}

// BracedName accepts an entire sigil, brace pair and single word.
// The content is never decoded or evaluated here.
func (c *Column) BracedName(sigil byte) bool {
	n := int(c.size)
	return n > 3 && c.data[0] == sigil && c.data[1] == '{' && c.data[n-1] == '}' &&
		c.punctuation == 3|1<<(n-1) && (isASCIIAlpha(rune(c.data[2])) || c.data[2] == '_')
}

// BracedNamespace recognizes a nonempty qualified name, including its
// complete prefix. The column has already been folded during input.
func (c *Column) BracedNamespace(sigil byte, prefix string) bool {
	return len(prefix) > 0 && c.BracedName(sigil) && int(c.size)-3 > len(prefix) && eqFoldSlice(c.data[2:2+len(prefix)], prefix)
}

// MarkCount counts the given punctuation outside of any quoting grammar.
func (c *Column) MarkCount(mark byte) int {
	n := 0
	for b := marks(c.punctuation); b != 0; {
		if c.data[b.next()] == mark {
			n++
		}
	}
	return n
}

// PatternTerm records only a small balanced subset of pattern syntax.
// An anchor or a wildcard alone supplies no literal text. This is not a
// regular expression engine. Unrecognized constructs give no proof.
type PatternTerm struct {
	Groups          int
	Anchored, Named bool
}

func (c *Column) Pattern() (PatternTerm, bool) {
	var out PatternTerm
	n := int(c.size)
	if n == 0 {
		return out, false
	}
	out.Anchored = n > 2 && c.data[0] == '^' && c.data[n-1] == '$'
	out.Named = bits.OnesCount32(c.punctuation) < n
	group, bracket := -1, -1
	escape := -2
	for b := marks(c.punctuation); b != 0; {
		i := b.next()
		if i == escape+1 {
			continue
		}
		ch := c.data[i]
		if ch == '\\' {
			if i == n-1 {
				return PatternTerm{}, false
			}
			escape = i
			continue
		}
		if bracket != -1 {
			if ch == ']' {
				if i <= bracket+1 {
					return PatternTerm{}, false
				}
				bracket = -1
			} else if ch == '[' || ch == '%' {
				return PatternTerm{}, false
			}
			continue
		}
		switch ch {
		case '(':
			if group != -1 || i+1 >= n || c.data[i+1] == '?' {
				return PatternTerm{}, false
			}
			group = i
		case ')':
			if group == -1 || i == group+1 {
				return PatternTerm{}, false
			}
			out.Groups++
			group = -1
		case '[':
			bracket = i
		case '^':
			if i != 0 {
				return PatternTerm{}, false
			}
		case '$':
			if i != n-1 {
				return PatternTerm{}, false
			}
		case '|':
			if group < 0 || i == group+1 || i+1 >= n || c.data[i+1] == ')' || c.data[i+1] == '|' {
				return PatternTerm{}, false
			}
		case '*', '+', '?':
			if i == 0 || c.data[i-1] == '(' || c.data[i-1] == '^' || c.data[i-1] == '|' ||
				c.data[i-1] == '*' || c.data[i-1] == '+' || c.data[i-1] == '?' {
				return PatternTerm{}, false
			}
		case '/', '.', '-', '=', ':', ',':
		default:
			return PatternTerm{}, false
		}
	}
	if bracket >= 0 || group >= 0 || c.data[n-1] == '$' && escape == n-2 {
		return PatternTerm{}, false
	}
	return out, true
}

// PathTerm is a relative or rooted local path with a single suffix
// and at most one named reference to a numbered group. A remote
// authority, empty component or second decoding layer is not a path.
type PathTerm struct {
	suffix []byte
	Sigil  byte
	Group  int
}

func (p PathTerm) ExtensionIs(s string) bool { return len(p.suffix) > 0 && eqFoldSlice(p.suffix, s) }

func (c *Column) PathTerm() (PathTerm, bool) {
	n := int(c.size)
	if n == 0 {
		return PathTerm{}, false
	}
	b := marks(c.punctuation)
	start := 0
	if c.data[0] == '/' {
		start = 1
		b &^= 1
	}
	for b != 0 {
		i := b.next()
		if i <= start {
			return PathTerm{}, false
		}
		switch c.data[i] {
		case '/', '-':
			start = i + 1
		case '.':
			j := n
			if b != 0 {
				j = b.next()
			}
			if j <= i+1 {
				return PathTerm{}, false
			}
			out := PathTerm{suffix: c.data[i+1 : j]}
			if j == n {
				return out, true
			}
			if c.data[j] != '?' || b == 0 {
				return PathTerm{}, false
			}
			eq := b.next()
			if eq <= j+1 || c.data[eq] != '=' || eq+3 != n || b != 1<<(eq+1) {
				return PathTerm{}, false
			}
			out.Sigil = c.data[eq+1]
			if out.Sigil != '$' && out.Sigil != '%' || c.data[eq+2] < '1' || c.data[eq+2] > '9' {
				return PathTerm{}, false
			}
			out.Group = int(c.data[eq+2] - '0')
			return out, true
		default:
			return PathTerm{}, false
		}
	}
	return PathTerm{}, false
}

// QuotedPattern requires a complete double-quoted term immediately
// before the closing punctuation. It preserves the source column.
func (c Column) QuotedPattern(close byte) (PatternTerm, bool) {
	n := int(c.size)
	if n < 4 || c.data[0] != '"' || c.data[n-2] != '"' || c.data[n-1] != close {
		return PatternTerm{}, false
	}
	c.size -= 3
	c.punctuation = c.punctuation >> 1 & ((1 << c.size) - 1)
	copy(c.data[:], c.data[1:n-2])
	if c.MarkCount('"') != 0 {
		return PatternTerm{}, false
	}
	return c.Pattern()
}

// AbsoluteFile requires a contiguous path with at least one named
// directory and a final extension. A second root, ambiguous dot
// segments, a line break or any unconsumed suffix invalidates it.
func (r FieldLayout) AbsoluteFile(start int) bool {
	return r.rootedFile(start, "/")
}

func (r FieldLayout) rootedFile(start int, separator string) bool {
	if !r.Is(start, separator) {
		return false
	}
	i := start + 1
	for r.Word(i) && r.Joined(i) && r.Joined(i+1) {
		if r.Is(i+1, ".") {
			return i > start+1 && i+3 == r.Len() && r.Joined(i+2) && r.Word(i+2)
		}
		if !r.Is(i+1, separator) {
			return false
		}
		i += 2
	}
	return false
}

// TermSpan returns the wire interval for a half-open range of terms.
func (r FieldLayout) TermSpan(start, end int) (uint32, uint32, ViewKind) {
	if start < 0 || end <= start || end > r.Len() {
		return 0, 0, ViewRaw
	}
	return r.atoms[start].RawStart, r.atoms[end-1].RawEnd, r.atoms[end-1].View
}
