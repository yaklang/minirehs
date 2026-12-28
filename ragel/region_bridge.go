package ragel

import (
	"unsafe"

	"github.com/yaklang/minirehs/internal/regionbridge"
)

func (o RegionOutput) activeRaw() []byte {
	d := o.delivery
	if d == nil || o.lane == nil || d.activeLane != o.lane || d.activeData == nil || o.width != len(d.activeData) {
		return nil
	}
	return d.activeData
}

// BorrowView exposes the active delivered lane buffers only to callers inside
// minirehs via internal/regionbridge.Access, passing RegionOutput by value
// without escaping to the heap.
func (o RegionOutput) BorrowView(_ regionbridge.Access) regionbridge.View {
	raw := o.activeRaw()
	if raw == nil {
		return regionbridge.View{}
	}
	var norm []byte
	if o.lane.Stats.HasDecoded && o.lane.Stats.NormLen > 0 && o.lane.Stats.NormLen <= len(o.lane.normBuf) {
		norm = o.lane.normBuf[:o.lane.Stats.NormLen]
	}
	return regionbridge.View{
		Raw:      raw,
		Norm:     norm,
		RawStats: unsafe.Pointer(&o.lane.Stats),
		Lane:     unsafe.Pointer(o.lane),
		OK:       true,
	}
}

func init() {
	regionbridge.ExtractView = func(regionOutputPtr unsafe.Pointer) regionbridge.View {
		if regionOutputPtr == nil {
			return regionbridge.View{}
		}
		return (*RegionOutput)(regionOutputPtr).BorrowView(regionbridge.Access{})
	}
}
