//go:build !cgo

package ragel

func (*GrammarStream) pendingSurface(*machineRow, uint16, bool, []byte, *actionSelection) int {
	return 0
}
