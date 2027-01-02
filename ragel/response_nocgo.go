//go:build !cgo

package ragel

func (*ResponseReader) nativeRun([]byte, []ResponseKey, *Program, *Scratch, *scanLoopVars) {
	// No native batch. The shared cursor remains at its current byte.
}
