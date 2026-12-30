package morpheme

import "github.com/yaklang/minirehs/ragel"

// LimitProofSpec provides a bounded capacity proof for a single declared
// transport. Set the role masks and decoder before compiling. A committed
// one proves the stack fits. Zero is inconclusive, never an overflow.
func LimitProofSpec() ragel.SymbolFoldSpec {
	return ragel.SymbolFoldSpec{MaxBytes: maxLimitProofBytes, New: func() ragel.SymbolReducer { return new(limitProof) }}
}

func (p *limitProof) Reset() { p.reset() }
func (p *limitProof) Fork(src ragel.SymbolReducer) {
	x := src.(*limitProof)
	p.proofCursor = x.proofCursor
	copy(p.frames[:p.depth], x.frames[:p.depth])
}
func (p *limitProof) Step(b byte, source ragel.UnitSource) bool {
	switch source {
	case ragel.UnitLiteral:
		return p.emit(b, 1, false)
	case ragel.UnitPercent:
		if b == '%' {
			p.failed = true
			return false
		}
	case ragel.UnitUnicode:
		if b < ' ' || b == '\\' {
			p.failed = true
			return false
		}
	case ragel.UnitInvalid:
		// The declared grammar also allows the apostrophe short escape.
		if b != '\'' {
			p.failed = true
			return false
		}
		source = ragel.UnitEscape
	}
	return p.emit(b, byte(source), true)
}
func (p *limitProof) Seal() uint64 {
	if p.finish() {
		return 1
	}
	return 0
}
