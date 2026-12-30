package ragel

import "errors"

// FormSpec defines application/x-www-form-urlencoded projections. The
// caller supplies action bits for each byte after form '+' translation.
// Percent decoding is deliberately not part of field separation.
type FormSpec struct {
	Names                  *NamePlan
	Objects                *EncodedObjectPlan
	ValueFlags             [256]uint16
	Root                   byte
	MaxDepth, MaxPartBytes int
}

// The low lanes retain translated and wire tags. Keys and values share
// framing, plus, fragment-start and padding actions. Key-only actions
// sit below the folded symbol and exact-match row. They never interrupt
// a run of value tags.
const (
	formActionPlus uint64 = 1 << (32 + iota)
	formActionEnd
	formActionWord
	formActionPadding
	formKeyEqual
	formKeyQuestion
	formKeyIndex

	formKeyBoundary = formActionEnd | formKeyEqual
	formKeyEvents   = formActionPlus | formKeyQuestion | formKeyIndex

	formActionMask   = formActionPlus | formActionEnd | formActionWord | formActionPadding
	formKeyFoldShift = 40
	formKeyRowShift  = 48
)

// FormPlan is immutable. Only the optional index projection needs state
// beyond a single pair. A nil FormIndex disables subscript projection.
type FormPlan struct {
	spelling            *SpellingPlan
	valueClass          *ASCIIClassifier
	valueWhen           uint64
	assignment          *AssignmentPlan
	names               *NamePlan
	objects             *EncodedObjectPlan
	value               [256]uint64
	root                byte
	literalPlus, padded bool
	maxDepth, maxPart   uint8
	native              *formPlanNative
}

func CompileFormPlan(s FormSpec) (*FormPlan, error) {
	return compileFormPlan(s, false)
}

func compileFormPlan(s FormSpec, literalPlus bool) (*FormPlan, error) {
	if s.MaxDepth < 0 || s.MaxDepth > len(FormIndex{}.Parts) || s.MaxPartBytes < 0 || s.MaxPartBytes > 255 ||
		(s.MaxDepth > 0) != (s.MaxPartBytes > 0) || s.Root == '&' || s.Root == '+' {
		return nil, errors.New("ragel: invalid form path bounds or root")
	}
	if s.Names == nil {
		s.Names, _ = CompileNamePlan(NameSpec{})
	}
	p := &FormPlan{names: s.Names, objects: s.Objects, root: s.Root,
		maxDepth: uint8(s.MaxDepth), maxPart: uint8(s.MaxPartBytes)}
	for c, v := range s.ValueFlags {
		p.value[c] = uint64(v)
	}
	p.literalPlus = literalPlus
	if literalPlus {
		p.value['+'] |= formActionPlus
	} else {
		p.value['+'] = p.value[' '] | formActionPlus
	}
	p.value['&'] |= formActionEnd
	p.value['='] |= formKeyEqual
	p.value['?'] |= formKeyQuestion
	p.value['-'] |= formKeyIndex
	p.value['['] |= formKeyIndex
	p.rebuildNative()
	return p, nil
}

// CompileQueryPlan keeps literal pluses in the raw name, projected value
// and Copy. Use CompileFormPlan when the query has form semantics.
func CompileQueryPlan(spec FormSpec) (*FormPlan, error) {
	return compileFormPlan(spec, true)
}

// FormPair holds offsets in the original input. End excludes '&'. Equal
// is -1 for a keyless fragment. A bare or empty fragment is observable.
// ValueFlags excludes a leading Root; it is valid only if Observed.
// Name uses form '+' semantics. RawBase64Alphabet describes only the
// alphabet (both letter cases and a digit must occur), not validity.
type FormPair struct {
	Spelling                                  SpellingFacts
	Start, Equal, End                         int
	Name                                      NameFacts
	ValueFlags                                uint16
	AssignmentDepth                           uint8
	Plus, Observed, Rooted, RawBase64Alphabet bool
}

// FormDetails distinguishes source spelling from the exact region being
// projected. PaddingOnly describes one or two trailing equals signs after
// a name, without deciding whether the whole fragment is encoded data.
// Introduced records a leading question mark in the raw name.
type FormDetails struct {
	// ValueForms is the final state of the conditional raw-value classifier.
	// ValueKnown distinguishes a committed rejection from no subscription.
	ValueForms                                  uint64
	ValueKnown                                  bool
	KeyPlus, ValuePlus, PaddingOnly, Introduced bool
}

// FormCursor borrows a single collection. A compact cursor never owns a
// lexer or an expression stack when no component grammar was requested.
type FormCursor struct {
	p          *FormPlan
	data       []byte
	native     formCursorNative
	projection *formComponents
	formScan
}

func (p *FormPlan) Read(raw []byte) FormCursor {
	return FormCursor{p: p, data: raw}
}

// ReadInto resets caller-owned cursor storage for raw while preserving
// any attached FormBatchBuf.
func (p *FormPlan) ReadInto(raw []byte, c *FormCursor) {
	if c == nil {
		return
	}
	ext := c.native.extBuf
	*c = FormCursor{p: p, data: raw}
	if ext != nil {
		c.UseBatchBuf(ext)
	}
}

// Details is valid after a successful Next, until the next successful Next.
func (c *FormCursor) Details() FormDetails { return c.details }

// Copy materializes a span of the last pair. The destination must not
// overlap the input. Invalid bounds leave dst untouched. When the inline
// ledger fills, translate the remaining bytes while copying them, without
// a second scan of the destination.
func (c *FormCursor) Copy(dst []byte, start, end int) (changed, ok bool) {
	return c.CopyWithEdits(dst, start, end, nil)
}

// CopyWithEdits records only actual substitutions during materialization.
// The optional patch can be composed with an earlier width projection.
// Positions are relative to this field. An invalid span does not emit edits.
func (c *FormCursor) CopyWithEdits(dst []byte, start, end int, patch *SpellingPatch) (changed, ok bool) {
	if patch != nil {
		patch.reset(end - start)
	}
	if start < c.start || end < start || end > c.end || end-start > len(dst) {
		return false, false
	}
	if c.p == nil || c.p.literalPlus || c.count == 0 && c.extraAt == 0 {
		copy(dst, c.data[start:end])
		return false, true
	}
	split := end
	if c.extraAt != 0 && c.extraAt < end {
		split = max(start, c.extraAt)
	}
	copy(dst, c.data[start:split])
	for _, pos := range c.plus[:c.count] {
		if pos >= start && pos < end {
			dst[pos-start] = ' '
			if patch != nil {
				patch.record(pos-start, '+')
			}
			changed = true
		}
	}
	for i := split; i < end; i++ {
		ch := c.data[i]
		if ch == '+' {
			if patch != nil {
				patch.record(i-start, ch)
			}
			ch = ' '
			changed = true
		}
		dst[i-start] = ch
	}
	return changed, true
}

// Next emits empty interior fragments but no extra field after a trailing
// delimiter. Only raw delimiters affect framing. An invalid index cannot
// invalidate the original field or a later projection.
func (c *FormCursor) Next(out *FormPair, index *FormIndex) bool {
	if x := c.projection; x != nil {
		if c.pos == len(c.data) {
			return false
		}
		start := c.pos
		_ = x.start(start)
		ok := c.read(c.p, c.data[start:], true, out, index, x, false)
		n := c.end - start
		if out.Equal >= 0 {
			n--
		}
		x.stream.stats.RawBytes += n
		return ok
	}
	if c.native.extBuf != nil && c.p.spelling == nil {
		if ok, handled := c.nextNative(out, index); handled {
			return ok
		}
	}
	return c.read(c.p, c.data[c.pos:], true, out, index, nil, false)
}

// FormIndex holds a bounded sequence of bracketed members, decimal
// indices or appends. Only Parts[:Depth] is valid after a successful
// projection. The structure borrows no input.
type FormIndex struct {
	Parts                   [16]FormPart
	Bytes                   uint16
	Depth, Joins            uint8
	Invalid                 bool
	open, closed, afterJoin bool
}

// FormPart is one subscript. A zero width denotes append. Member spans
// preserve the original octets and are never identified by hash alone.
type FormPart struct {
	Slot   uint32
	Width  uint8
	Member bool
}

func (s *FormIndex) reset(disabled bool) {
	s.Bytes, s.Depth, s.Joins = 0, 0, 0
	s.open, s.closed, s.afterJoin, s.Invalid = false, false, false, disabled
}

func (s *FormIndex) observe(c byte, plan *FormPlan, shape uint32) {
	if s.Invalid {
		return
	}
	if c == '-' {
		if shape == 0 || s.afterJoin || s.open || s.Joins == 255 {
			s.Invalid = true
			return
		}
		s.Joins++
		s.afterJoin = true
	} else if s.afterJoin {
		if !isAlphaASCII(c) && c != '_' {
			s.Invalid = true
			return
		}
		s.afterJoin = false
	}
	if !s.open && c != '[' {
		return
	}
	s.Bytes++
	if !s.open || s.closed {
		if c != '[' || s.Depth == plan.maxDepth {
			s.Invalid = true
			return
		}
		s.open, s.closed = true, false
		s.Parts[s.Depth] = FormPart{}
		s.Depth++
		return
	}
	part := &s.Parts[s.Depth-1]
	switch {
	case c == ']':
		s.closed = true
	case c == '[' || part.Width == plan.maxPart:
		s.Invalid = true
	case part.Member && !isAlphaASCII(c) && c != '_' && c-'0' > 9:
		s.Invalid = true
	case part.Member || part.Width == 0 && (isAlphaASCII(c) || c == '_'):
		part.Member = true
		part.Width++
	case c < '0' || c > '9' || part.Width != 0 && part.Slot == 0 || part.Slot > ((1<<31)-1-uint32(c-'0'))/10:
		s.Invalid = true
	default:
		part.Slot = part.Slot*10 + uint32(c-'0')
		part.Width++
	}
}

// WithValueForms subscribes to a raw value DFA only when at least one of
// the required spelling outputs was committed by the corresponding key.
// A bare key never activates it. The original plan remains unchanged.
func (p *FormPlan) WithValueForms(required uint64, value *ASCIIClassifier) (*FormPlan, error) {
	if p == nil || p.spelling == nil || p.spelling.text == nil || p.spelling.text.forms == nil || required == 0 || value == nil || len(value.next) < 2 {
		return nil, errors.New("ragel: value forms need a key classifier, output mask and value classifier")
	}
	n := *p
	n.valueWhen, n.valueClass = required, value
	return &n, nil
}
