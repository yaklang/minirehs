package ragel

import "unicode/utf8"

// ContinueTextBase64 validates the emitted spelling as a text view.
// An incomplete or ill-formed view never publishes a valid prefix.
func (p *TransferPlan) ContinueTextBase64(head *Base64Head, dst []byte) (int, GrammarStatus) {
	n, status := p.ContinueBase64(head, dst)
	if status != 0 {
		return 0, status
	}
	if !utf8.Valid(dst[:n]) {
		return 0, Invalid
	}
	return n, 0
}
