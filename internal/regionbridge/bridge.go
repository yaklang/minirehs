package regionbridge

import "unsafe"

// Access restricts direct RegionOutput view access to packages inside module minirehs.
type Access struct{}

// View borrows the active delivered region buffers for sibling internal
// Minirehs packages without exposing raw byte slices to external callers.
type View struct {
	Raw      []byte
	Norm     []byte
	RawStats unsafe.Pointer
	Lane     unsafe.Pointer
	OK       bool
}

// ExtractView inspects an opaque ragel.RegionOutput pointer. Populated by
// ragel init; returns OK=false outside an active delivery.
var ExtractView func(regionOutputPtr unsafe.Pointer) View
