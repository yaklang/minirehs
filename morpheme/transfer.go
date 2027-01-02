package morpheme

import "github.com/yaklang/minirehs/ragel"

// TextTransform describes a tentative spelling, never a declared
// transport. A complete field can have at most one such hypothesis.
type TextTransform uint8

const (
	Base64ThenROT13 TextTransform = TextTransform(ragel.Base64ThenROT13)
	ROT13ThenBase64 TextTransform = TextTransform(ragel.ROT13ThenBase64)
	Base64ThenHex   TextTransform = TextTransform(ragel.Base64ThenHex)
	HexThenBase64   TextTransform = TextTransform(ragel.HexThenBase64)
)

// Bound the additional work to one short, printable scalar. No prefix
// can be returned when the field exceeds the supported token size.
const MaxTransferToken = ragel.MaxPrintableToken

// ObserveTextTransfer opts in for the next complete field, immediately
// after Reset. Recognition consumes input events before quote replay.
// It cannot change the atoms, reducers or vectors of either lane.
func (w *Workspace) ObserveTextTransfer() {
	if w.rawPos == 0 && !w.finished && w.curFieldID == 0 {
		if w.cfg.Budget.MaxDerivedViews == 0 {
			w.Status |= StatusOverflowViews | StatusPartial
			return
		}
		if k := w.cfg.Budget.MaxParallelCandidates; k != 0 && k < 2 {
			w.Status |= StatusOverflowCandidates | StatusPartial
			return
		}
		w.transfer = true
		w.lanes[0].text = ragel.PrintableToken{}
	}
}

// TextTransfer exposes a borrowed hypothesis only after Finish. The
// caller must validate an independent complete structure. The result
// cannot be combined with symbols from the source or other fields.
func (w *Workspace) TextTransfer() ([]byte, TextTransform) {
	if !w.transfer || !w.finished || w.curFieldID > 1 || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 {
		return nil, 0
	}
	t := &w.lanes[0].text
	if w.DerivedChanged() {
		if !w.cfg.DeclaredOnly {
			return nil, 0
		}
		t = &w.lanes[1].text
	}
	b, kind := t.Spelling()
	return b, TextTransform(kind)
}

// MayHaveTextTransferASCII reports whether an unescaped raw ASCII slice could
// yield a non-empty TextTransfer() hypothesis. It fails fast on the first
// invalid 4-byte quantum without allocating or resetting a Workspace.
func MayHaveTextTransferASCII(raw []byte) bool {
	return ragel.MayHavePrintableToken(raw)
}

func (w *Workspace) feedInput(l *laneLexer, ev runeEvent) {
	if w.observeColumns || w.observeLayout {
		w.observeRecordInput(l, ev)
	}
	if w.observeOperand {
		w.collectOperand(&w.operand, l, ev)
	}
	if c := w.cursor; c != nil {
		if c.compact != nil {
			w.collectOperand(c.compact, l, ev)
		}
		if c.pair != nil {
			w.collectOperand(c.pair, l, ev)
		}
	}
	if w.transfer {
		if l.fieldID != 0 {
			w.transfer = false
		} else {
			t := &w.lanes[w.laneIndex(l.view)].text
			if !ev.validUTF8 || ev.r < 0 || ev.r > 127 || ev.transform & ^(TransformURLPercent|TransformJSONEscape) != 0 {
				t.Reject()
			} else {
				t.Push(byte(ev.r))
			}
			if k := w.cfg.Budget.MaxDecodeBytes; k != 0 && t.DecodedBytes() > k {
				w.transfer = false
				w.Status |= StatusOverflowViews | StatusPartial
			}
		}
	}
	if ev.r < ' ' {
		w.lanes[w.laneIndex(l.view)].recordLayout(ev.r, l.viewPos)
	}
	w.feedLaneRune(l, ev)
}

// ReduceTextTransfer consumes only the independent spelling selected by
// the completed transfer recognizer. The source view cannot be re-entered.
// An absent or non-shorter alternative leaves this workspace untouched.
func (w *Workspace) ReduceTextTransfer(sourceWidth uint32) bool {
	b, kind := w.TextTransfer()
	if kind == 0 || len(b) == 0 || uint32(len(b)) >= sourceWidth {
		return false
	}
	var buf [MaxTransferToken / 4 * 3]byte
	n := copy(buf[:], b)
	cfg := DefaultConfig()
	cfg.EnableDerivedView = false
	w.Scan(buf[:n], cfg)
	return !w.Status.IsIncomplete() && w.Status&StatusInvalidEncoding == 0
}
