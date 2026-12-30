//go:build !cgo

package ragel

type surfacePlanNative struct{}

func buildSurfacePlanNative(t *surfaceTable, laneOps *[256]laneByteOp) *surfacePlanNative {
	return nil
}

func (s *GrammarStream) runSurfaceOnlyNative(row *machineRow, id uint16, universal bool, src []byte) int {
	return 0
}

func (s *GrammarStream) runSurfaceOnlyNativeWithRun(row *machineRow, id uint16, universal bool, src []byte, sel *actionSelection) int {
	return 0
}

func (s *GrammarStream) runSurfaceOnlyNativeDeferred(row *machineRow, id uint16, universal bool, src []byte, x *flowField) int {
	return 0
}
