//go:build !cgo

package ragel

type pkPlanNative struct{}
type pkWorkerNative struct{}

func (w *pkWorkerNative) clearLastSrc() {}

func newPKWorkerNative(initialFields uint32) *pkWorkerNative {
	return nil
}

func buildPKPlanNative(k *PacketKernel, fp *FlowPlan, src *flowSource, mp *MachinePlan, opts PacketKernelOptions) *pkPlanNative {
	return nil
}

func (k *PacketKernel) lookupEdgeNative(state uint16, b byte) (uint16, bool) {
	return 0, false
}

func (r *FlowCursor) feedPacketKernel(k *PacketKernel, src []byte) (int, bool) {
	return 0, false
}

func sketchPackedBinsNative(keys []uint32, packed uint16, dst *[12]float32) bool {
	return false
}

func sketchBytesBinsNative(src []byte, dst *[12]float32) bool {
	return false
}

func (r *FlowCursor) ResolveDeferredSketch(off uint32, nwords uint16, packed uint16) DeferredSketch12 {
	return DeferredSketch12{}
}

func (r *FlowCursor) ResolveZeroTrans(zeroIdx int32) *[36]uint16 {
	return nil
}

func (r *FlowCursor) ResolveZeroAuxBytes(off uint32, length uint16) []byte {
	return nil
}
