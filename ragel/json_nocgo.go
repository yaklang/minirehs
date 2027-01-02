//go:build !cgo || !go1.24

package ragel

// The batched native reader borrows cursor-local event storage. Before
// Go 1.24 cgo cannot express that lifetime. Use the streaming Go reader
// on those toolchains so borrowed input and events stay on the stack.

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
