//go:build !cgo

package ragel

type httpPlanNative struct{}
type httpHeadBatchNative struct{}

func (p *HTTPPlan) rebuildNative()    {}
func (b *HTTPHeadBatch) resetNative() {}

func (b *HTTPHeadBatch) openHeaderNative(*HTTPHead, []byte, []byte, bool, *HeaderLine, *HTTPControl, *CookieBatch) ([]byte, []byte, []byte, bool) {
	return nil, nil, nil, false
}

func (b *CookieBatch) isInlineHeader() bool { return false }

func (b *CookieBatch) closeInlineCookie(*HTTPHead, []byte, *HeaderLine) ([]byte, []byte) {
	return nil, nil
}
