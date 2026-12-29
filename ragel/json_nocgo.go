//go:build !cgo

package ragel

type jsonPlanNative struct{}
type JSONBatchBuf struct{}
type jsonCursorNative struct{}

func (c *JSONCursor) UseBatchBuf(*JSONBatchBuf) {}
func (p *JSONContainerPlan) rebuildNative()     {}
func (c *JSONCursor) resetNative()              {}
func (c *JSONCursor) invalidateNative()         {}

func (c *JSONCursor) nextNative(*JSONEvent) (bool, bool) {
	return false, false
}
