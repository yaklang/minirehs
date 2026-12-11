//go:build cgo

package ragel

func runC99AndPureGoModes(prog *Program, fn func(mode string)) {
	savedCProg := prog.cProg
	savedMinBytes, savedMinChunk := c99MinBytes, c99MinChunk
	defer func() {
		prog.cProg = savedCProg
		c99MinBytes = savedMinBytes
		c99MinChunk = savedMinChunk
	}()

	// Mode 1: Default C99 fast-kernel thresholds
	prog.cProg = savedCProg
	c99MinBytes, c99MinChunk = savedMinBytes, savedMinChunk
	fn("c99_default")

	// Mode 2: Force C99 fast-kernel entry from 1-byte buffers & 1-byte chunks
	prog.cProg = savedCProg
	c99MinBytes, c99MinChunk = 1, 1
	fn("c99_aggressive_1b")

	// Mode 3: Pure-Go execution path
	prog.cProg = nil
	fn("pure_go")
}
