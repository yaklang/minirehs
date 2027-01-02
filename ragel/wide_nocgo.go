//go:build !cgo

package ragel

type widePlanNative struct{}
type wideNativeState struct{}

func buildWidePlanNative(w *wideProgram, a *spanProgram, k *GrammarPlan) *widePlanNative {
	return nil
}

func (n *widePlanNative) disableByte(b byte) {}

func runWideDelayedNative(
	np *widePlanNative,
	s *GrammarStream,
	src []byte,
	pos int,
	r *flowFold,
	hist *rollupState,
	state, fs uint16,
	prev, base int,
	at, first, match, follow, tags byte,
) (int, uint16, uint16, int, int, byte, byte, byte, byte, byte) {
	return 0, state, fs, prev, base, at, first, match, follow, tags
}
