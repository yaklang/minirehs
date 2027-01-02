package morpheme

import "github.com/yaklang/minirehs/ragel"

// TerminalToken recognizes a single printable transfer spelling while
// the terminal consumes its column. Only subscribe for forms in which
// escapes cannot produce token characters. The literal and space
// interpretations of '+' are distinct. A changed spelling must instead
// be subscribed at its own decoder. Instances are single-worker state.
type TerminalToken struct {
	token                 ragel.PrintableToken
	result                TerminalTokenFacts
	local                 *Workspace
	width, received       int
	form, observe, sealed bool
}

// TerminalTokenFacts borrows only a sealed, strictly shorter derived
// spelling's reduction. No physical spelling or decoder is retained.
type TerminalTokenFacts struct {
	First       byte
	Mask        [4]uint64
	Size        int
	Alternative *Workspace
}

// BeginRegion uses the mode to distinguish raw plus from encoded space.
func (t *TerminalToken) BeginRegion(n int, variant uint64) {
	t.width, t.received, t.sealed = n, 0, false
	t.form = variant == uint64(ModeQuery) || variant == uint64(ModeForm)
	t.observe = n >= 8 && n <= MaxTransferToken && n%4 == 0
	t.result = TerminalTokenFacts{}
	if t.observe {
		t.token = ragel.PrintableToken{}
	}
}
func (t *TerminalToken) ConsumeSymbol(s ragel.RegionSymbol) bool {
	if t.sealed || s.Offset != t.received || t.received >= t.width {
		t.width = -1
		t.result = TerminalTokenFacts{}
		return false
	}
	b := s.Byte
	if t.received == 0 {
		t.result.First = b
	}
	t.result.Mask[b>>6] |= uint64(1) << (b & 63)
	t.received++
	if t.observe {
		if t.form && b == '+' {
			t.observe = false
		} else {
			t.token.Push(b)
			t.observe = !t.token.Rejected()
		}
	}
	return true
}

func (t *TerminalToken) EndRegion() {
	if t.sealed || t.received != t.width {
		return
	}
	t.sealed = true
	t.result.Size = t.width
	if !t.observe {
		return
	}
	view, kind := t.token.Spelling()
	if kind == 0 || len(view) == 0 || len(view) >= t.width {
		return
	}
	if t.local == nil {
		t.local = new(Workspace)
	}
	cfg := DefaultConfig()
	cfg.EnableDerivedView = false
	t.local.Scan(view, cfg)
	t.result.Alternative = t.local
}
func (t *TerminalToken) Facts() TerminalTokenFacts {
	if t == nil || !t.sealed || t.width < 0 {
		return TerminalTokenFacts{}
	}
	return t.result
}
