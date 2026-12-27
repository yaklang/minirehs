package ragel

import (
	"bytes"
	"errors"
)

// CookieFragmentComparison binds a terminal prefix to three local DFA
// outputs: the complete suffix, each byte of the left operand, and each
// byte of the right operand. Operands are contiguous, ordered, nonempty
// runs of non-OWS bytes. Quotes and other framing belong outside the runs.
// Opaque, when set, affects membership only, never the spelling compared.
//
// The three consecutive facts starting at First mean unknown, equal and
// different. No fact means the complete suffix did not match. A streaming
// reader does not retain chunks: different widths are conclusive, equal
// widths require the batch's borrowed raw view. MaxBytes bounds the whole
// fragment. Over-limit and malformed captures stay unknown.
type CookieFragmentComparison struct {
	After, First FactID
	Forms        *ASCIIClassifier
	MaxBytes     int
	Opaque       byte
}

type cookieComparison struct {
	stream  bool
	unknown uint64
	max     int
}

// WithComparedFragmentSuffixes shares the normal suffix table, cut and
// commit. The comparison owns one terminal prefix. Its checkpoints are
// mutually exclusive with the scalar span and count projections.
func (g *CookieGrammar) WithComparedFragmentSuffixes(c CookieFragmentComparison, other ...CookieFragmentSuffix) (*CookieGrammar, error) {
	if c.MaxBytes < 1 || c.MaxBytes > 65535 || c.First == 0 || c.First > 62 || c.After == 0 || c.Forms == nil || len(c.Forms.next) < 2 || c.Forms.output[1] != 0 {
		return nil, errors.New("ragel: invalid Cookie fragment comparison")
	}
	var all uint64
	for _, o := range c.Forms.output {
		if o&6 == 6 {
			return nil, errors.New("ragel: ambiguous Cookie comparison mark")
		}
		all |= o
	}
	if all != 7 {
		return nil, errors.New("ragel: expected complete, left and right Cookie outputs")
	}
	plans := make([]CookieFragmentSuffix, len(other)+1)
	copy(plans, other)
	plans[len(other)] = CookieFragmentSuffix{After: c.After, Opaque: c.Opaque, Plan: CookieFragmentPlan{First: c.First, Forms: c.Forms}}
	return g.compileCookieSuffixes(plans, c.MaxBytes)
}

// WithStreamingFragmentComparison performs exact equality as the right
// operand arrives. The left operand is held only in a bounded private
// register until the pair commits or is discarded. No borrowed input or
// hash is consulted, including in a contiguous batch. Two equal operands
// cannot each exceed half the declared whole-fragment budget.
func (g *CookieGrammar) WithStreamingFragmentComparison(c CookieFragmentComparison, other ...CookieFragmentSuffix) (*CookieGrammar, error) {
	if c.MaxBytes > 2*cookieReferenceLimit {
		return nil, errors.New("ragel: streaming comparison exceeds Cookie register")
	}
	plan, err := g.WithComparedFragmentSuffixes(c, other...)
	if err != nil {
		return nil, err
	}
	plan.compact.tail.comparison.stream = true
	return plan, nil
}

const cookieReferenceLimit = 256

type cookieCheckpoint struct {
	phrases   cookiePhrases
	mark      cookieMark
	reference [cookieReferenceLimit]byte
	used      uint16
	mismatch  bool
}

func (v *cookieCheckpoint) release() {
	if v.used != 0 {
		clear(v.reference[:v.used])
		v.used = 0
	}
	v.mismatch = false
	v.mark = cookieMark{}
	if v.phrases.whole.n != 0 {
		v.phrases = cookiePhrases{}
	}
}

// Marks are validated separately. A malformed capture stays unknown
// even if a mismatch was observed on an earlier transition.
func (v *cookieCheckpoint) compare(left bool, right *CookieSpan, at int, b byte) {
	if v.mark.end == 65535 {
		return
	}
	if left {
		if at-int(v.mark.value) == int(v.used) && v.used < cookieReferenceLimit {
			v.reference[v.used] = b
			v.used++
		}
	} else if i := at - int(right.Start); i >= 0 && i < int(v.used) && v.reference[i] != b {
		v.mismatch = true
	}
}

// Keep two half-open intervals in the existing checkpoint and span.
// Only the temporary right interval uses FragmentSpan and finishPrefix
// discards it even if a provisional comparison never commits.
func (op cookieTailOp) markComparison(left *cookieMark, right *CookieSpan, at int) {
	const invalid = 65535
	if left.end == invalid {
		return
	}
	if at <= 0 || at >= invalid {
		left.end = invalid
		return
	}
	i := uint16(at)
	if op.left {
		if right.Start != 0 || left.end != 0 && left.end != i {
			left.end = invalid
			return
		}
		if left.end == 0 {
			left.value = i
		}
		left.end = i + 1
		return
	}
	if left.end == 0 || right.End != 0 && right.End != i {
		left.end = invalid
		return
	}
	if right.End == 0 {
		right.Start = i
	}
	right.End = i + 1
}

// Only a complete, committed raw fragment can request spelling equality.
// A negative or positive answer consumes the provisional unknown bit.
func (c cookieComparison) finish(e *CookieEvent, v *cookieCheckpoint, raw []byte) {
	left := v.mark
	right := e.FragmentSpan
	n := e.End - e.Start
	if n > c.max || left.value == 0 || left.end <= left.value || right.Start < left.end || right.End <= right.Start || int(right.End) > n {
		return
	}
	equal := left.end-left.value == right.End-right.Start
	if equal && c.stream {
		if left.end-left.value != v.used {
			return
		}
		equal = !v.mismatch
	} else if equal {
		if e.Start < 0 || e.End > len(raw) {
			return
		}
		equal = bytes.Equal(raw[e.Start+int(left.value):e.Start+int(left.end)], raw[e.Start+int(right.Start):e.Start+int(right.End)])
	}
	e.FragmentFacts &^= c.unknown
	if equal {
		e.FragmentFacts |= c.unknown << 1
	} else {
		e.FragmentFacts |= c.unknown << 2
	}
}
