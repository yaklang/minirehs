//go:build !cgo

package ragel

func writeSketch12Fast(dst *[12]float32, src []byte) {
	var a sketchAccum
	a.pushSlice(src)
	a.finish(dst)
}
