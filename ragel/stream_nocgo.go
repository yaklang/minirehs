//go:build !cgo

package ragel

const c99RunnerCapacity = maxRunners

type cgoScratch struct{ normFreq [256]uint32 }

func (sc *Scratch) normHistogram() *[256]uint32 { return &sc.cgo.normFreq }

func (p *Program) hasC99Fast() bool                                     { return false }
func (p *Program) initC99Fast()                                         {}
func (p *Program) freeC99Fast()                                         {}
func (p *Program) initC99Decoder(_ *Scratch, _, _, _ int, _ regionMode) {}
func (p *Program) c99NormOut(_ *Scratch) int                            { return 0 }
func (p *Program) stepC99DecoderByte(_ *Scratch, _ []byte, _ int, _ bool, _ *int) int {
	return 0
}
func (p *Program) finishC99Decoder(_ *Scratch, _ bool, _ *int, _ *bool) {}

func (p *Program) marshalC99RawIn(_ *Scratch, _ int, _ *StreamOptions, _ *scanLoopVars, _ bool) c99AutoMasks {
	return c99AutoMasks{}
}

func (p *Program) prepareFusedDecC99(_ *Scratch, _ ContextFlag, _ *StreamOptions, _ bool) {}

func (p *Program) unmarshalC99RawOut(_ []byte, _ *Scratch, startI int, _ *StreamOptions, _ *scanLoopVars, _ c99AutoMasks) int {
	return startI
}

func (p *Program) runC99RawFast(_ []byte, i int, _ *StreamOptions, _ *Scratch, _ *scanLoopVars) int {
	return i
}

func (p *Program) runC99TrackFast(_ []byte, cur, _ int, _ *Scratch, _ *trackRuntime) (int, bool) {
	return cur, false
}

func (p *Program) prepareC99FastOnly(_ *Scratch, _ int, _ FastScalarPolicy, _ bool) {}

func (p *Program) setC99JobFlags(_ *Scratch, _ FastScalarPolicy, _, _ bool) {}

func (p *Program) checkC99FastCertified(_ *Scratch, _ bool) (ScalarClass, bool) {
	return ScalarNone, false
}

func (p *Program) finishArenaCleanC99(_ []byte, _ *StreamOptions, _ *Scratch, _ *scanLoopVars) bool {
	return false
}

func (p *Program) runC99ArenaFast(_ [][]byte, _ []*Scratch, _ []scanLoopVars, _ []bool, _ *StreamOptions) {
}

func (p *Program) runC99Batch8Fast(_ [][]byte, _ []*Scratch, _ []scanLoopVars, _ []c99AutoMasks, _ *StreamOptions) {
}

func (p *Program) runC99TracksBatchFast(_ []*Scratch, _ []scanLoopVars, _ []c99TrackJob) {
}

func (p *Program) rawPrefix(data []byte, sc *Scratch, lv *scanLoopVars) int { return 0 }

func (p *Program) ensureMorphemeC99(_ *Scratch, _ []byte) {}

func (p *Program) ensureSpectrumC99(_ *Scratch, _ []byte, _ uint8) {}

type nativeRegionStart struct{}

func (p *Program) compileNativeStart(_ *StreamOptions, _ *regionKernel) *nativeRegionStart {
	return nil
}
func (*nativeRegionStart) launch(_ *Scratch, _ *scanLoopVars) c99AutoMasks { return c99AutoMasks{} }
