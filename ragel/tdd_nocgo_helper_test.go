//go:build !cgo

package ragel

func runC99AndPureGoModes(_ *Program, fn func(mode string)) {
	fn("pure_go_nocgo")
}
