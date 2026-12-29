//go:build !cgo

package ragel

type cookieNative struct{}
type cookieBatchNative struct{}

func (g *CookieGrammar) rebuildNative() {}
func (c *CookieBatch) resetNative()     {}

func (c *CookieBatch) nextNative(*CookieEvent, *CookieNames) (bool, bool) {
	return false, false
}
