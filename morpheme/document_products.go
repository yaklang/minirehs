package morpheme

import (
	"errors"
	"github.com/yaklang/minirehs/ragel"
)

// DocumentSpec selects independent products of the same unpartitioned
// spelling. Margin bounds both the minimum fill and the maximum window.
// A zero margin disables that recognizer.
type DocumentSpec struct {
	Products       FieldProducts
	Transfer, Rows bool
	Margin         int
}

type DocumentPlan struct {
	layout *ragel.PartitionLayout
	spec   DocumentSpec
}

const documentOptions = ProductLayout | ProductColumns | ProductPair | ProductOperand

func CompileDocumentPlan(layout *ragel.PartitionLayout, spec DocumentSpec) (*DocumentPlan, error) {
	if layout == nil || spec.Products&^documentOptions != 0 || spec.Margin < 0 || spec.Margin > MaxRetainedAtoms {
		return nil, errors.New("morpheme: invalid document subscription")
	}
	return &DocumentPlan{layout: layout, spec: spec}, nil
}

// DocumentFacts is worker-local. Only Append owns the input; consumers
// borrow sealed products until the next Append. Do not copy after use.
type DocumentFacts struct{ reduction *documentReduction }
type documentReduction struct {
	spec                   DocumentSpec
	primary                Workspace
	cursor                 fieldCursor
	pair                   operandObserver
	margin                 marginReduction
	marks                  rowMarks
	live, sealed, selected bool
}

// Append shares the physical cursor, including across paragraph and
// action boundaries. It does not splice the lexer states of fragments.
func (p *DocumentPlan) Append(src []byte, target int, dst []ragel.Partition, out *DocumentFacts) ragel.LayoutFacts {
	if out == nil {
		return p.layout.Append(src, target, dst)
	}
	if out.reduction == nil {
		out.reduction = new(documentReduction)
	}
	a := out.reduction
	a.spec = p.spec
	a.sealed = false
	return p.layout.AppendObserved(src, target, dst, a, 0)
}

func startDocument(w *Workspace, n int) {
	cfg := DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly, cfg.StopOnOverflow = ModePayload, false, true
	w.Reset(cfg)
	if n > 0 {
		w.Ledger.ChunksFed = 1
	}
}

func (a *documentReduction) BeginRegion(n int, _ uint64) {
	w := &a.primary
	a.selected, a.sealed, a.live = false, false, true
	startDocument(w, n)
	s := a.spec
	a.cursor = fieldCursor{}
	if s.Products&ProductLayout != 0 {
		w.ObserveLayout()
	}
	if s.Products&ProductColumns != 0 {
		w.ObserveColumns()
	}
	if s.Transfer && n <= 2*MaxTransferToken {
		w.ObserveTextTransfer()
	}
	if s.Products&ProductOperand != 0 {
		w.ObserveEscapedOperand()
	}
	if s.Products&ProductPair != 0 {
		a.pair = operandObserver{}
		a.pair.pair.active = true
		a.pair.decoder.reset(ModeQuery, false, w.cfg.Budget.MaxDecodeBytes)
		a.pair.decoder.declaredOnly = true
		a.cursor.pair = &a.pair
		w.cursor = &a.cursor
	}
	a.marks.reset()
	a.margin.begin(n, s.Margin)
}

func (w *Workspace) advanceDocument(b byte) bool {
	if w.Status.HasOverflow() {
		return false
	}
	if n := w.cfg.Budget.MaxInputBytes; n > 0 && w.rawPos >= n {
		w.Status |= StatusOverflowBytes | StatusPartial | StatusTruncated
		return false
	}
	// Payload admits independent percent, escape and entity spellings.
	// The plus interpretation belongs to declared form fields only.
	w.advanceSymbol(b, true, false, false, true, true, true, false)
	return !w.Status.HasOverflow()
}

func (a *documentReduction) ConsumeSymbol(s ragel.RegionSymbol) bool {
	if a.live {
		if a.spec.Rows {
			a.marks.observe(s)
		}
		a.live = a.primary.advanceDocument(s.Byte)
	}
	if a.margin.live {
		a.margin.observe(s)
	}
	return a.live || a.margin.live
}

func (a *documentReduction) EndRegion() {
	w := &a.primary
	if o := a.cursor.pair; o != nil && !o.bad && !o.closed {
		o.close()
		w.checkOperandBudget(o)
	}
	w.Finish()
	w.cursor = nil
	a.margin.finish()
	a.sealed = true
}

// Select commits one policy choice. The result is borrowed, so a second
// selection must not mutate observations already handed to a consumer.
// Unsupported spelling or missing subscriptions never return stale facts.
func (d *DocumentFacts) Select(s FieldSelection) *Workspace {
	a := d.reduction
	if a == nil || !a.sealed || a.selected || s.Hypothesis || s.PreForkDerived || s.ActiveGrammars != 0 || s.Compact ||
		s.Transfer && !a.spec.Transfer || s.Layout && a.spec.Products&ProductLayout == 0 ||
		s.Columns && a.spec.Products&ProductColumns == 0 || s.Operand && a.spec.Products&ProductOperand == 0 ||
		s.Pair && !s.Operand && a.spec.Products&ProductPair == 0 {
		return nil
	}
	a.selected = true
	w := &a.primary
	w.transfer = w.transfer && s.Transfer
	w.observeLayout = w.observeLayout && s.Layout
	w.observeColumns = w.observeColumns && s.Columns
	w.observeOperand = w.observeOperand && s.Operand
	if s.Pair && !s.Operand {
		w.operand = a.pair
		w.observeOperand = true
	}
	return w
}

// ScalarRows checks committed atoms and sparse boundary labels only.
func (d *DocumentFacts) ScalarRows() (ScalarRows, bool) {
	a := d.reduction
	if a == nil || !a.sealed || !a.spec.Rows || a.marks.full {
		return ScalarRows{}, false
	}
	return a.primary.scalarRows(int(a.primary.rawPos), a.marks.bom == 3, a.marks.at)
}

// Each admitted atom has at most two quotes and a two-byte
// separator. Any longer punctuation tape disproves the grammar.
// Store only the boundary class at its position, never a field.
type rowMarks struct {
	words      [4 * MaxRetainedAtoms]uint32
	count, bom int
	full       bool
}

func (m *rowMarks) reset() { m.count, m.bom, m.full = 0, 0, false }
func (m *rowMarks) observe(s ragel.RegionSymbol) {
	if s.Offset == m.bom && s.Offset < 3 && s.Byte == "\xef\xbb\xbf"[s.Offset] {
		m.bom++
		return
	}
	switch s.Byte {
	case ' ', '\n', '\r', '"', '[', ']', ',':
		if m.count == len(m.words) || s.Offset > 0xffffff {
			m.full = true
			return
		}
		m.words[m.count] = uint32(s.Offset)<<8 | uint32(s.Byte)
		m.count++
	}
}
func (m *rowMarks) at(pos uint32, label byte) bool {
	lo, hi := 0, m.count
	for lo < hi {
		mid := (lo + hi) >> 1
		if m.words[mid]>>8 < pos {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < m.count && m.words[lo] == pos<<8|uint32(label)
}

// A second bounded grammar runs only on the central non-letter span
// after a sufficiently long uniform prefix. It consumes live symbols,
// never a saved window at EOF. The suffix proves the right margin.
type marginReduction struct {
	local                    *Workspace
	start, end, width, limit int
	fill                     byte
	live, closed             bool
}

func (m *marginReduction) begin(n, limit int) {
	m.start, m.end, m.width, m.limit = 0, 0, n, limit
	m.live, m.closed = limit > 0 && n > 2*limit && uint64(n) <= uint64(^uint32(0)), false
	m.fill = 0
}
func (m *marginReduction) observe(s ragel.RegionSymbol) {
	b, i := s.Byte, s.Offset
	if (b|32)-'a' < 26 {
		if i == 0 {
			m.fill = b
		}
		if m.fill != b {
			m.live = false
		}
		if m.end != 0 {
			m.closed = true
		}
		return
	}
	if m.closed || i < m.limit || i >= m.width-m.limit || b < ' ' || b >= 127 {
		m.live = false
		return
	}
	if m.end == 0 {
		m.start = i
		if m.local == nil {
			m.local = new(Workspace)
		}
		startDocument(m.local, 1)
	}
	m.end = i + 1
	if m.end-m.start > m.limit || !m.local.advanceDocument(b) {
		m.live = false
	}
}
func (m *marginReduction) finish() {
	if m.live && m.closed {
		m.local.Finish()
	}
}

// Isolated returns absolute offsets. The independently committed window
// and width must contain and agree with the local interval.
func (d *DocumentFacts) Isolated(start, end, width int) (Interpolation, bool) {
	a := d.reduction
	if a == nil || !a.sealed {
		return Interpolation{}, false
	}
	m := &a.margin
	if !m.live || !m.closed || start < 0 || end > m.width || start > m.start || end < m.end || end-start > m.limit || width != m.end-m.start {
		return Interpolation{}, false
	}
	v, ok := m.local.IsolatedInterpolation(width)
	if !ok {
		return Interpolation{}, false
	}
	v.RawStart += uint32(m.start)
	v.RawEnd += uint32(m.start)
	return v, true
}
