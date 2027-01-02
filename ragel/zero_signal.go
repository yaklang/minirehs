package ragel

import "math/bits"

const maxZeroSignalFastBytes = 4096

// A lane owns only counters and proof state. The normal stream owns the
// machines, decoder, byte mappings, rolling sketch and EOF. In particular
// a failed proof never rewinds either cursor.
type zeroSignalState struct {
	active, histogram, rawSketch, normSketch bool
	hasPctOrBS                               bool
	reject                                   [FlagWords]uint64
	prev, older, normPrev                    byte
	percent, hexEnd, run                     int
	upper, other, punct                      bool

	// When no morphology was requested there is no histogram from
	// which to project the public lightweight counts.
	mask                            [2]uint64
	classes                         uint64
	spaces, slashes, single, double int
	depth                           [3]int
	nest, extra                     int

	// Bounded aggregates for deferred reduction. No source or output
	// pointer survives the region. The largest counter is at most 4096.
	roles    [48]uint16
	windows  [41][12]uint8
	nwindows int
	pending  StreamStats
}

func (sc *Scratch) beginZeroSignal(p *Program, ctx ContextFlag, opts *StreamOptions, n int) bool {
	if ctx != 0 || n <= 0 || n > maxZeroSignalFastBytes || sc.rawTrack.lexer.limit != 0 ||
		opts.ContentMinBytes > 0 || opts.CollectRawLayout || opts.CollectDecodedLayout ||
		sc.rawTrack.subEnteredMask != 0 || opts.EnableInlineDecode && opts.MaxDecodeBytes > 0 && n > opts.MaxDecodeBytes {
		return false
	}
	cm := &p.machines[MachineMain]
	if cm.ac.use32 || cm.onAnyByte != nil || cm.onEOF != nil {
		return false
	}
	if sc.zero == nil {
		sc.zero = new(zeroSignalState)
	}
	z := sc.zero
	*z = zeroSignalState{active: true}
	if opts.ZeroSignalRejectFlags != nil {
		z.reject = *opts.ZeroSignalRejectFlags
	}
	return true
}

func (sc *Scratch) activeZero() *zeroSignalState {
	if z := sc.zero; z != nil && z.active {
		return z
	}
	return nil
}

func zeroPrintable(b byte) bool {
	return b >= ' ' && b < 0x7f && b != '\\' && b != 0x60
}

func zeroCompound(prev, b byte) bool {
	return prev == '&' && b == '#' || prev == '/' && b == '*' || prev == b && (b == '"' || b == '\'')
}

// Consume the byte already owned by the ordinary raw observer. URL
// validity comes from the decoder and is checked once it drains.
func (z *zeroSignalState) raw(b byte, i, n int, opts *StreamOptions) bool {
	a, c := z.older, z.prev
	z.older, z.prev = c, b
	if !zeroPrintable(b) || a == '~' && c == '~' && b == '~' {
		return false
	}
	if b == '%' {
		z.hasPctOrBS = true
	}
	if opts.EnableInlineDecode {
		if zeroCompound(c, b) || c == '0' && b|32 == 'x' && n-i >= 7 {
			return false
		}
		if b == '%' {
			z.percent++
		}
	}
	if opts.EnableBase64Peek {
		if a == 'e' && c == 'y' && b == 'J' {
			return false
		}
		if b64BodyLUT[b] || b == '=' && z.run != 0 {
			z.run++
			isUpper := b >= 'A' && b <= 'Z'
			z.upper = z.upper || isUpper
			z.other = z.other || !isUpper
			z.punct = z.punct || b == '+' || b == '/' || b == '-' || b == '_' || b == '='
			if z.upper && z.other && (z.run >= 24 || z.run >= 16 && z.punct) {
				return false
			}
		} else {
			z.run, z.upper, z.other, z.punct = 0, false, false, false
		}
	}
	if !opts.CollectMorphology {
		z.mask[b>>6] |= 1 << (b & 63)
		z.classes += histClass[b].first
		switch b {
		case ' ':
			z.spaces++
		case '/':
			z.slashes++
		case '\'':
			z.single++
		case '"':
			z.double++
		case '(', '[', '{', ')', ']', '}':
			tag := morphByteLUT[b] - 3
			d := &z.depth[tag/2]
			if tag&1 == 0 {
				(*d)++
				z.nest = max(z.nest, *d)
			} else if *d > 0 {
				(*d)--
			} else {
				z.extra++
			}
		}
	}
	return true
}

// The decoded cursor can run before its final length is known.
func (z *zeroSignalState) decoded(b byte, i int) bool {
	c := z.normPrev
	z.normPrev = b
	if c == '0' && b == 'x' && z.hexEnd == 0 {
		z.hexEnd = i + 7
	}
	return zeroPrintable(b) && b != '%' && !zeroCompound(c, b) && !(c == '~' && b == '~')
}

func (z *zeroSignalState) rejects(t *trackRuntime, id uint16) bool {
	return t.flags[id>>6]&z.reject[id>>6]&(uint64(1)<<(id&63)) != 0
}

func (z *zeroSignalState) cleanTrack(t *trackRuntime) bool {
	if t == nil {
		return false
	}
	var prm [2]uint64
	if t.prog != nil {
		prm = t.prog.passiveRegMask
	}
	if t.hasDirtyEffectExcept(^uint32(0), prm) || t.dirtyCatMask != 0 || t.dirtyBigramRow != 0 ||
		t.ctx != 0 || t.totalFenceToggles != 0 || t.subEnteredMask != 0 || t.curMachine != MachineMain || t.callTop != 0 {
		return false
	}
	for m := t.dirtyFlagWords; m != 0; m &= m - 1 {
		i := bits.TrailingZeros32(m)
		if t.flags[i]&z.reject[i] != 0 {
			return false
		}
	}
	return true
}

// Role bins stay narrow until requested. Preserve the live predecessor
// and switch count if a callback needs to resume ordinary accumulation.
func (z *zeroSignalState) role(lv *scanLoopVars, i, role int) {
	if i < lv.half {
		z.roles[role]++
	} else {
		z.roles[6+role]++
	}
	if lv.prevRole >= 0 {
		z.roles[12+lv.prevRole*6+role]++
		if lv.prevRole != role {
			lv.tokenSwitches++
		}
	}
	lv.prevRole = role
}

// The 24-byte window already selected by the engine needs only the
// multiplicities over one, in first-occurrence order. At most 12 such
// counts fit, and at most 41 windows occur (step 12 through 512 bytes,
// then floor(n/32)). No logarithm or entropy reduction is needed here.
func (z *zeroSignalState) window(b *[24]byte, bins *[256]uint8) {
	var order [24]byte
	n := 0
	for _, c := range b {
		if bins[c] == 0 {
			order[n] = c
			n++
		}
		bins[c]++
	}
	row := &z.windows[z.nwindows]
	z.nwindows++
	j := 0
	for _, c := range order[:n] {
		if bins[c] > 1 {
			row[j] = bins[c]
			j++
		}
		bins[c] = 0
	}
}

// Only expose the summary needed by the raw EOF and Base64 selector.
// Leave the public histogram and its entropy reduction for materialization.
func (z *zeroSignalState) rawSummary(sc *Scratch) {
	st, freq := &sc.Stats, &sc.rawFreq
	z.mask = [2]uint64{st.RawByteMask[0], st.RawByteMask[1]}
	for i, m := range z.mask {
		for ; m != 0; m &= m - 1 {
			c := 64*i + bits.TrailingZeros64(m)
			z.classes += histClass[c].first * uint64(freq[c])
		}
	}
	z.spaces, z.slashes, z.single, z.double = int(freq[' ']), int(freq['/']), int(freq['\'']), int(freq['"'])
	z.summary(st)
	st.B64Chars = st.Alphas + st.Digits + int(freq['+']+freq['=']+freq['-']+freq['_']+freq['/'])
	for _, b := range [...]byte{'+', '=', '-', '_', '/'} {
		st.Freq[b] = uint16(freq[b])
	}
}

func (z *zeroSignalState) summary(st *StreamStats) {
	st.Digits = int(uint16(z.classes))
	st.Uppers, st.Lowers = int(uint16(z.classes>>16)), int(uint16(z.classes>>32))
	st.Alphas = st.Uppers + st.Lowers
	st.Spaces, st.Slashes, st.QuotesSingle, st.QuotesDouble = z.spaces, z.slashes, z.single, z.double
	st.Symbols = st.BytesTotal - st.Digits - st.Alphas - st.Spaces
	st.DistinctSyms = bits.OnesCount64(z.mask[0]&histSymbols[0]) + bits.OnesCount64(z.mask[1]&histSymbols[1])
	st.RawByteMask = [4]uint64{z.mask[0], z.mask[1]}
	st.LexUnclosedQuote = (z.single|z.double)&1 != 0
}

func (z *zeroSignalState) complete(sc *Scratch, opts *StreamOptions) {
	st := &sc.Stats
	if st.B64Len != 0 || st.HasFences || !z.cleanTrack(&sc.rawTrack) ||
		st.HasDecoded != (z.percent != 0) ||
		st.HasDecoded && (!st.SingleLayerURL || st.URLEncBytes != 3*z.percent || st.NormLen == 0 ||
			z.hexEnd != 0 && st.NormLen >= z.hexEnd || !z.cleanTrack(sc.decTrack.trackRuntime)) {
		sc.cancelZeroSignal()
		return
	}
	z.active = false
	z.pending = *st
	st.ZeroSignalCertified = true
	if !opts.CollectMorphology {
		z.summary(st)
		st.RawMaxBracketNest = z.nest
		st.RawBracketImb = z.extra + z.depth[0] + z.depth[1] + z.depth[2]
		st.LexBracketImb = st.RawBracketImb
	}
	st.Freq = [256]uint16{}
	st.Freq['%'] = uint16(z.percent)
	st.B64Chars, st.NormVowels = 0, 0
	st.CaseFlips, st.AlphaAdj, st.RepeatAdj, st.PeriodicAdj, st.TokenSwitches = 0, 0, 0, 0, 0
	st.MinWinEntropy, st.MaxWinEntropy = 0, 0
	st.SyntaxWindow = SyntaxWindow{}
}

// User actions may inspect the current prefix. Resolve pending reductions
// before a callback or loss of eligibility, then continue the same cursor.
func (sc *Scratch) cancelZeroSignal() {
	if z := sc.activeZero(); z != nil {
		z.active = false
		z.reduce(sc)
	}
}

func (sc *Scratch) publishZeroSignal() {
	z := sc.zero
	witness := sc.Stats.BehaviorWitness
	sc.Stats = z.pending
	sc.Stats.BehaviorWitness = witness
	z.reduce(sc)
}

func (z *zeroSignalState) reduce(sc *Scratch) {
	st := &sc.Stats
	if z.histogram {
		sc.finishHistogram(st.BytesTotal)
	}
	for i := range st.HeadRoles {
		st.HeadRoles[i] = int(z.roles[i])
		st.TailRoles[i] = int(z.roles[6+i])
	}
	for i := range st.Trans {
		st.Trans[i] = int(z.roles[12+i])
	}
	for i := 0; i < z.nwindows; i++ {
		var sum float64
		for _, n := range z.windows[i] {
			if n == 0 {
				break
			}
			sum += winEntropyCLog2CLUT[n]
		}
		st.observeWindowEntropy(max(0, winEntropyLog2_24-float64(sum*(1.0/24.0))))
	}
	if z.rawSketch {
		sc.rawSketch.finish(&st.RawSketch12)
	}
	if z.normSketch {
		sc.decSketch.finish(&st.NormSketch12)
	}
}
