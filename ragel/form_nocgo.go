//go:build !cgo

package ragel

type formPlanNative struct{}
type FormBatchBuf struct{}
type formCursorNative struct {
	extBuf *FormBatchBuf
}

func (c *FormCursor) UseBatchBuf(b *FormBatchBuf) { c.native.extBuf = b }
func (p *FormPlan) rebuildNative()                {}

func (c *FormCursor) nextNative(*FormPair, *FormIndex) (ok, handled bool) {
	return false, false
}
