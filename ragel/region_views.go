package ragel

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/klauspost/compress/gzip"
)

// ViewKind selects a committed or derived byte view inside an active delivery
// without exposing the underlying slice outside package ragel.
type ViewKind uint8

const (
	ViewRaw ViewKind = iota
	ViewDecoded
	ViewPercent
	ViewJSON
)

// ViewSpec parameterizes a compiled plan evaluation over a RegionOutput.
type ViewSpec struct {
	Kind       ViewKind
	Percent    *PercentPlan
	JSONStrict bool
	MaxBytes   int
}

const (
	viewCacheSlots = 4
	viewScratchCap = 49152
)

type cachedViewEntry struct {
	kind    ViewKind
	percent *PercentPlan
	strict  bool
	maxCap  int
	valid   bool
	changed bool
	tags    uint16
	mask    [4]uint64
	data    []byte
}

type textViewMemo struct {
	plan  *TextPlan
	facts TextViewFacts
}

type regionViewCache struct {
	text       [2]textViewMemo
	entries    [viewCacheSlots]cachedViewEntry
	count      int
	bufs       [viewCacheSlots][]byte
	wire       wireFormatMemo
	hexBuf     [4096]byte
	b64Buf     [8192]byte
	decompBuf  [16384]byte
	scalarBuf1 [8192]byte
	scalarBuf2 [8192]byte
	foldBuf    [2048]byte
	br         bytes.Reader
	gzipR      gzip.Reader
	flateR     io.ReadCloser
}

func (c *regionViewCache) reset() {
	for i := 0; i < c.count; i++ {
		c.entries[i] = cachedViewEntry{}
	}
	c.count = 0
	c.wire.reset()
	c.text[0].plan, c.text[1].plan = nil, nil
}

func computeFoldedViewMask(b []byte) (m [4]uint64) {
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		m[c>>6] |= uint64(1) << (c & 63)
	}
	return m
}

// decodeJSONStringBody unescapes a JSON string interior (without outer quotes)
// into dst, tracking whether any \n/\r escape or invalid unicode unit occurred.
const (
	ViewJSONTagEscapedLF   uint16 = 1 << 0
	ViewJSONTagInvalidUnit uint16 = 1 << 1
)

func decodeJSONStringBody(src, dst []byte, strictUTF8 bool) ([]byte, uint16, bool) {
	if len(src) == 0 {
		return dst, 0, true
	}
	var tags uint16
	out := dst[:cap(dst)]
	n := len(dst)
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c != '\\' {
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = c
			n++
			continue
		}
		if i+1 >= len(src) {
			return out[:n], tags | ViewJSONTagInvalidUnit, false
		}
		i++
		switch src[i] {
		case '"', '\\', '/':
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = src[i]
			n++
		case 'b':
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = '\b'
			n++
		case 'f':
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = '\f'
			n++
		case 'n':
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = '\n'
			tags |= ViewJSONTagEscapedLF
			n++
		case 'r':
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = '\r'
			tags |= ViewJSONTagEscapedLF
			n++
		case 't':
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = '\t'
			n++
		case 'u':
			if i+4 >= len(src) {
				return out[:n], tags | ViewJSONTagInvalidUnit, false
			}
			a, b, d, e := ASCIIHexValue(src[i+1]), ASCIIHexValue(src[i+2]), ASCIIHexValue(src[i+3]), ASCIIHexValue(src[i+4])
			if (a | b | d | e) < 0 {
				return out[:n], tags | ViewJSONTagInvalidUnit, false
			}
			u1 := rune((a << 12) | (b << 8) | (d << 4) | e)
			i += 4
			if u1 == '\n' || u1 == '\r' {
				tags |= ViewJSONTagEscapedLF
			}
			if u1 >= 0xd800 && u1 <= 0xdbff {
				if i+6 < len(src) && src[i+1] == '\\' && src[i+2] == 'u' {
					a2, b2, d2, e2 := ASCIIHexValue(src[i+3]), ASCIIHexValue(src[i+4]), ASCIIHexValue(src[i+5]), ASCIIHexValue(src[i+6])
					if (a2 | b2 | d2 | e2) >= 0 {
						u2 := rune((a2 << 12) | (b2 << 8) | (d2 << 4) | e2)
						if u2 >= 0xdc00 && u2 <= 0xdfff {
							u1 = 0x10000 + ((u1 - 0xd800) << 10) + (u2 - 0xdc00)
							i += 6
						} else {
							tags |= ViewJSONTagInvalidUnit
							if strictUTF8 {
								return out[:n], tags, false
							}
							u1 = utf8.RuneError
						}
					} else {
						tags |= ViewJSONTagInvalidUnit
						if strictUTF8 {
							return out[:n], tags, false
						}
						u1 = utf8.RuneError
					}
				} else {
					tags |= ViewJSONTagInvalidUnit
					if strictUTF8 {
						return out[:n], tags, false
					}
					u1 = utf8.RuneError
				}
			} else if u1 >= 0xdc00 && u1 <= 0xdfff {
				tags |= ViewJSONTagInvalidUnit
				if strictUTF8 {
					return out[:n], tags, false
				}
				u1 = utf8.RuneError
			}
			if n+4 > len(out) {
				return out[:n], tags, false
			}
			n += utf8.EncodeRune(out[n:], u1)
		default:
			if strictUTF8 {
				return out[:n], tags | ViewJSONTagInvalidUnit, false
			}
			if n >= len(out) {
				return out[:n], tags, false
			}
			out[n] = src[i]
			tags |= ViewJSONTagInvalidUnit
			n++
		}
	}
	res := out[:n]
	if strictUTF8 && !utf8.Valid(res) {
		return res, tags | ViewJSONTagInvalidUnit, false
	}
	return res, tags, true
}

func (o RegionOutput) resolveView(spec ViewSpec) (data []byte, mask [4]uint64, tags uint16, changed bool, ok bool) {
	return resolveRegionView(o.delivery, o.lane, spec)
}

func (o RegionRescanViews) resolveView(spec ViewSpec) (data []byte, mask [4]uint64, tags uint16, changed bool, ok bool) {
	return resolveRegionView(o.delivery, o.lane, spec)
}

func resolveRegionView(d *regionDelivery, sc *Scratch, spec ViewSpec) (data []byte, mask [4]uint64, tags uint16, changed bool, ok bool) {
	if WorkEnabled && d != nil && d.work != nil {
		defer func() {
			if ok {
				d.record(WorkResolved, spec, len(data))
			} else {
				d.record(WorkRejected, spec, 0)
			}
		}()
	}
	if d == nil || sc == nil || d.activeLane != sc || sc.Stats.ZeroSignalCertified {
		return nil, [4]uint64{}, 0, false, false
	}
	if (spec.Kind == ViewJSON || spec.Kind == ViewPercent) && sc.rawTrack.prog != nil {
		n := len(d.activeData)
		if n > 0 && n == sc.Stats.BytesTotal && (spec.MaxBytes <= 0 || n <= spec.MaxBytes) {
			if lane, tags, ok := sc.rawTrack.prog.viewTerms.materialized(sc, spec, n); lane != nil && cap(lane.data) != 0 {
				if WorkEnabled {
					d.record(WorkViewShared, spec, len(lane.data))
				}
				if !ok {
					return nil, [4]uint64{}, tags, false, false
				}
				return lane.data, lane.folded(), tags, true, true
			}
		}
	}
	switch spec.Kind {
	case ViewRaw:
		if len(d.activeData) == 0 || len(d.activeData) != sc.Stats.BytesTotal {
			return nil, [4]uint64{}, 0, false, false
		}
		if spec.MaxBytes > 0 && len(d.activeData) > spec.MaxBytes {
			return nil, [4]uint64{}, 0, false, false
		}
		return d.activeData, sc.Stats.RawByteMask, 0, false, true
	case ViewDecoded:
		if !sc.Stats.HasDecoded || sc.Stats.NormLen == 0 {
			return nil, [4]uint64{}, 0, false, false
		}
		b := sc.NormBytes()
		if len(b) != sc.Stats.NormLen {
			return nil, [4]uint64{}, 0, false, false
		}
		if spec.MaxBytes > 0 && len(b) > spec.MaxBytes {
			return nil, [4]uint64{}, 0, false, false
		}
		return b, sc.Stats.NormByteMask, 0, true, true
	case ViewPercent:
		if spec.Percent == nil || len(d.activeData) == 0 || len(d.activeData) != sc.Stats.BytesTotal {
			return nil, [4]uint64{}, 0, false, false
		}
		limit := spec.MaxBytes
		if limit <= 0 || limit > viewScratchCap {
			limit = viewScratchCap
		}
		if len(d.activeData) > limit {
			return nil, [4]uint64{}, 0, false, false
		}
		if b, borrowed := spec.Percent.Borrow(sc); borrowed {
			return b, sc.Stats.NormByteMask, 0, true, true
		}
		if rm := sc.Stats.RawByteMask; rm != [4]uint64{} && !sc.Stats.FastScalarCertified {
			po := &spec.Percent.options
			if rm[0]&(1<<'%') == 0 && (!po.PlusAsSpace || rm[0]&(1<<'+') == 0) &&
				(rm[0]&po.Reject[0]|rm[1]&po.Reject[1]|rm[2]&po.Reject[2]|rm[3]&po.Reject[3]) == 0 &&
				(!po.RequireUTF8 || rm[2]|rm[3] == 0 || sc.Stats.ValidUTF8) {
				const upper uint64 = (1<<26 - 1) << ('A' - 64)
				rm[1] = rm[1]&^upper | (rm[1]&upper)<<32
				return d.activeData, rm, 0, false, true
			}
		}
		if d.views == nil {
			d.views = new(regionViewCache)
		}
		for i := 0; i < d.views.count; i++ {
			e := &d.views.entries[i]
			if e.kind == ViewPercent && e.percent == spec.Percent && e.maxCap >= len(d.activeData) {
				if WorkEnabled {
					d.record(WorkViewShared, spec, len(e.data))
				}
				return e.data, e.mask, e.tags, e.changed, e.valid
			}
		}
		slot := d.views.count
		if slot >= viewCacheSlots {
			slot = viewCacheSlots - 1
		}
		if cap(d.views.bufs[slot]) < limit {
			d.views.bufs[slot] = make([]byte, 0, limit)
		}
		var exactMask [4]uint64
		if WorkEnabled {
			d.record(WorkViewBuilt, spec, len(d.activeData))
		}
		dec, decOK := spec.Percent.Decode(d.views.bufs[slot][:0:limit], d.activeData, &exactMask)
		var fmask [4]uint64
		if decOK {
			fmask = exactMask
			const upper uint64 = (1<<26 - 1) << ('A' - 64)
			fmask[1] = fmask[1]&^upper | (fmask[1]&upper)<<32
		}
		e := cachedViewEntry{
			kind:    ViewPercent,
			percent: spec.Percent,
			maxCap:  limit,
			valid:   decOK,
			changed: decOK && (len(dec) != len(d.activeData) || !bytes.Equal(dec, d.activeData)),
			mask:    fmask,
			data:    dec,
		}
		d.views.entries[slot] = e
		if d.views.count < viewCacheSlots {
			d.views.count++
		}
		return e.data, e.mask, e.tags, e.changed, e.valid
	case ViewJSON:
		if len(d.activeData) == 0 || len(d.activeData) != sc.Stats.BytesTotal {
			return nil, [4]uint64{}, 0, false, false
		}
		limit := spec.MaxBytes
		if limit <= 0 || limit > viewScratchCap {
			limit = viewScratchCap
		}
		if len(d.activeData) > limit {
			return nil, [4]uint64{}, 0, false, false
		}
		// An unescaped body is already the requested spelling. Preserve
		// the folded mask contract, even on a case-sensitive raw track.
		raw := sc.Stats.RawByteMask
		if raw != [4]uint64{} && raw[1]&(1<<('\\'-64)) == 0 && !sc.Stats.FastScalarCertified {
			if spec.JSONStrict && raw[2]|raw[3] != 0 && !utf8.Valid(d.activeData) {
				return d.activeData, [4]uint64{}, ViewJSONTagInvalidUnit, false, false
			}
			const upper = (uint64(1)<<26 - 1) << ('A' - 64)
			raw[1] = raw[1]&^upper | (raw[1]&upper)<<32
			return d.activeData, raw, 0, false, true
		}
		if d.views == nil {
			d.views = new(regionViewCache)
		}
		for i := 0; i < d.views.count; i++ {
			e := &d.views.entries[i]
			if e.kind == ViewJSON && e.strict == spec.JSONStrict && e.maxCap >= len(d.activeData) {
				if WorkEnabled {
					d.record(WorkViewShared, spec, len(e.data))
				}
				return e.data, e.mask, e.tags, e.changed, e.valid
			}
		}
		slot := d.views.count
		if slot >= viewCacheSlots {
			slot = viewCacheSlots - 1
		}
		if cap(d.views.bufs[slot]) < limit {
			d.views.bufs[slot] = make([]byte, 0, limit)
		}
		if WorkEnabled {
			d.record(WorkViewBuilt, spec, len(d.activeData))
		}
		dec, jtags, decOK := decodeJSONStringBody(d.activeData, d.views.bufs[slot][:0:limit], spec.JSONStrict)
		var fmask [4]uint64
		if decOK {
			fmask = computeFoldedViewMask(dec)
		}
		e := cachedViewEntry{
			kind:    ViewJSON,
			strict:  spec.JSONStrict,
			maxCap:  limit,
			valid:   decOK,
			changed: decOK && len(dec) != len(d.activeData),
			tags:    jtags,
			mask:    fmask,
			data:    dec,
		}
		d.views.entries[slot] = e
		if d.views.count < viewCacheSlots {
			d.views.count++
		}
		return e.data, e.mask, e.tags, e.changed, e.valid
	}
	return nil, [4]uint64{}, 0, false, false
}

// ClassifyView runs a compiled whole-view ASCIIClassifier on the selected view.
// HOT-RESCAN-BYTES: promote TrackRaw/TrackDecoded whole-field classifiers to single-pass observation.
func (o RegionRescanViews) ClassifyView(v ViewSpec, p *ASCIIClassifier) (uint64, bool) {
	if p == nil {
		return 0, false
	}
	data, _, _, _, ok := o.resolveView(v)
	if !ok {
		return 0, false
	}
	return p.Classify(data), true
}

// PrefixView runs PrefixClasses on the selected view and returns the accepted
// prefix bits, end offset, and next byte (if end < len(data)).
// HOT-RESCAN-BYTES: promote TrackRaw/TrackDecoded prefix classifiers to single-pass anchor observation.
func (o RegionRescanViews) PrefixView(v ViewSpec, p *ASCIIClassifier) (bits uint64, end int, next byte, ok bool) {
	if p == nil {
		return 0, 0, 0, false
	}
	data, _, _, _, ok := o.resolveView(v)
	if !ok {
		return 0, 0, 0, false
	}
	bits, end = p.PrefixClasses(data)
	if end >= 0 && end < len(data) {
		next = data[end]
	}
	return bits, end, next, true
}

// MatchViewMask runs a compiled LiteralMask over the selected view.
// HOT-RESCAN-BYTES: promote TrackRaw/TrackDecoded masks to Program.ObserveMasks.
func (o RegionRescanViews) MatchViewMask(v ViewSpec, m *LiteralMask) ([2]uint64, bool) {
	if m == nil {
		return [2]uint64{}, false
	}
	data, mask, _, _, ok := o.resolveView(v)
	if !ok {
		return [2]uint64{}, false
	}
	var lo, hi uint64
	if (mask[0] | mask[1] | mask[2] | mask[3]) != 0 {
		lo, hi = m.MatchesMasked(data, &mask)
	} else {
		lo, hi = m.Matches(data)
	}
	return [2]uint64{lo, hi}, true
}

// TextViewFacts captures the typed summary emitted by TextPlan over a view.
type TextViewFacts struct {
	Bytes      int
	Words      uint64
	Forms      uint64
	Classes    Class
	Status     GrammarStatus
	WordReject bool
	Mask       [4]uint64
}

// ClassifyFoldedScriptOn folds Unicode Han script runs to 'H' and fullwidth
// CJK punctuation to ASCII into the reusable view scratch buffer, then matches
// c with zero heap allocations (cold <1% gated evaluator).
func (c *ASCIIClassifier) ClassifyFoldedScriptOn(o RegionOutput, v ViewSpec, maxBytes int) (uint64, bool) {
	if c == nil {
		return 0, false
	}
	data, _, _, _, ok := o.resolveView(v)
	if !ok || len(data) == 0 || (maxBytes > 0 && len(data) > maxBytes) {
		return 0, false
	}
	d := o.delivery
	if d == nil {
		return 0, false
	}
	if d.views == nil {
		d.views = new(regionViewCache)
	}
	buf := d.views.foldBuf[:]
	n := 0
	for rest := data; len(rest) > 0; {
		if rest[0] < utf8.RuneSelf {
			if n >= len(buf) {
				return 0, false
			}
			buf[n] = rest[0]
			n++
			rest = rest[1:]
			continue
		}
		r, sz := utf8.DecodeRune(rest)
		rest = rest[sz:]
		switch {
		case unicode.Is(unicode.Han, r):
			if n >= len(buf) {
				return 0, false
			}
			buf[n] = 'H'
			n++
		case r == '：':
			if n >= len(buf) {
				return 0, false
			}
			buf[n] = ':'
			n++
		case r == '。' || r == '！' || r == '？':
			if n >= len(buf) {
				return 0, false
			}
			buf[n] = '.'
			n++
		default:
			return 0, false
		}
	}
	return c.Classify(buf[:n]), true
}

// EvalOn evaluates a compiled TextPlan (optionally with WordPlan prefix
// admission) over the selected view without exposing input bytes (cold <1% gated evaluator).
func (p *TextPlan) EvalOn(o RegionOutput, v ViewSpec, words *WordPlan, prefixForms *ASCIIClassifier, accept func(WordFacts) bool) (TextViewFacts, bool) {
	if p == nil {
		return TextViewFacts{}, false
	}
	data, _, _, _, ok := o.resolveView(v)
	if !ok {
		return TextViewFacts{}, false
	}
	// Only complete, callback-free projections have no consumer state.
	// Check the view limit before reuse and never allocate a scratch cache
	// just for a text projection.
	if words == nil && prefixForms == nil && p.forms == nil && p.fields == nil && p.contains == nil &&
		p.lex.ids == p.lex.modes[WordPrefix]|p.lex.modes[WordContains] {
		if cache := o.delivery.views; cache != nil && v.Kind <= ViewDecoded {
			m := &cache.text[v.Kind]
			if m.plan != p {
				m.facts = p.lex.prefixContainsView(data)
				m.plan = p
			}
			return m.facts, true
		}
		return p.lex.prefixContainsView(data), true
	}
	r := p.Start(words)
	var rej bool
	var status GrammarStatus
	if prefixForms != nil {
		rej, status = r.FeedWordPrefixes(data, true, prefixForms, accept)
	} else {
		status = r.Feed(data, true, nil)
	}
	return TextViewFacts{
		Bytes:      r.Bytes,
		Words:      r.Words,
		Forms:      r.Forms,
		Classes:    r.Classes,
		Status:     status,
		WordReject: rej,
		Mask:       r.Mask,
	}, true
}

// FormViewOptions parameterizes generic key=value assignment analysis over a view.
type FormViewOptions struct {
	MaxDistinct  int
	NonLabelTags uint16
	BadKeyClass  Class
	SpaceTag     uint16
	EqualTag     uint16
	LabelWords   *WordPlan
	PublicRef    *ReferencePlan
	PublicMask   uint64
	CheckLabels  bool
	UnwrapQuotes bool
}

// FormViewFacts reports structural properties of a key=value sequence.
type FormViewFacts struct {
	Count       int
	Observed    bool
	Plain       bool
	Simple      bool
	Distinct    bool
	ValidLabels bool
	Unquoted    bool
	HasInvalid  bool
	HasExtraEq  bool
	KeyClasses  Class
	KeyTags     uint16
	ValueTags   uint16
}

func isWeekdayPrefixASCIIBytes(b []byte) bool {
	if len(b) < 3 {
		return false
	}
	a, c, d := asciiLowerLUT[b[0]], asciiLowerLUT[b[1]], asciiLowerLUT[b[2]]
	switch a {
	case 'm':
		return c == 'o' && d == 'n'
	case 't':
		return (c == 'u' && d == 'e') || (c == 'h' && d == 'u')
	case 'w':
		return c == 'e' && d == 'd'
	case 'f':
		return c == 'r' && d == 'i'
	case 's':
		return (c == 'a' && d == 't') || (c == 'u' && d == 'n')
	}
	return false
}

func allWordRunsPassWordPlan(b []byte, wp *WordPlan) bool {
	if wp == nil {
		return false
	}
	i := 0
	for i < len(b) {
		for i < len(b) && !(isAlphaASCII(b[i]) || (b[i] >= '0' && b[i] <= '9') || b[i] == '_') {
			i++
		}
		if i >= len(b) {
			break
		}
		j := i
		for j < len(b) && (isAlphaASCII(b[j]) || (b[j] >= '0' && b[j] <= '9') || b[j] == '_') {
			j++
		}
		if j-i >= 3 {
			_, hits, ok := wp.MatchWord(b[i:j])
			if !ok || hits != 0 {
				return false
			}
		}
		i = j
	}
	return true
}

// EvalOn evaluates a compiled FormPlan over the selected view (cold <1% gated evaluator).
func (p *FormPlan) EvalOn(o RegionOutput, v ViewSpec, opts FormViewOptions) (FormViewFacts, bool) {
	if p == nil {
		return FormViewFacts{}, false
	}
	data, _, _, _, ok := o.resolveView(v)
	if !ok || len(data) == 0 {
		return FormViewFacts{}, false
	}
	var out FormViewFacts
	if opts.UnwrapQuotes && len(data) >= 2 && data[0] == '"' && data[len(data)-1] == '"' {
		inner := data[1 : len(data)-1]
		if bytes.IndexByte(inner, '"') >= 0 {
			return out, true
		}
		data = inner
		out.Unquoted = true
	}
	cur := p.Read(data)
	var field FormPair
	var hashes [48]uint32
	limit := opts.MaxDistinct
	if limit <= 0 || limit > len(hashes) {
		limit = len(hashes)
	}
	distinct, valid := true, true
	count := 0
	for cur.Next(&field, nil) {
		a := cur.Assignment()
		out.Observed = true
		out.KeyClasses |= a.KeyClass
		out.KeyTags |= a.KeyTags
		out.ValueTags |= a.ValueTags
		width := field.Equal - field.Start
		if width <= 0 {
			out.HasInvalid = true
		}
		if opts.EqualTag != 0 && a.ValueTags&opts.EqualTag != 0 {
			out.HasExtraEq = true
		}
		if opts.CheckLabels && valid {
			if width <= 0 {
				valid = false
			} else if opts.SpaceTag != 0 && a.ValueTags&opts.SpaceTag != 0 {
				val := data[field.Equal+1 : field.End]
				valid = isWeekdayPrefixASCIIBytes(val) || allWordRunsPassWordPlan(val, opts.LabelWords)
			}
		}
		if !distinct {
			continue
		}
		if width <= 0 || width > 48 || count == limit || a.KeyTags&opts.NonLabelTags != 0 || a.KeyClass&opts.BadKeyClass != 0 {
			distinct = false
			continue
		}
		if opts.EqualTag != 0 && a.ValueTags&opts.EqualTag != 0 {
			val := data[field.Equal+1 : field.End]
			if !(hasPrefixFoldASCII(val, "https://") || hasPrefixFoldASCII(val, "http://")) {
				distinct = false
				continue
			}
			if opts.PublicRef != nil {
				rf := opts.PublicRef.Read(val)
				if rf.Status != 0 || rf.Dirty || rf.Scheme&opts.PublicMask == 0 || rf.Count != 2 || rf.At >= 0 {
					distinct = false
					continue
				}
			}
		}
		for _, h := range hashes[:count] {
			if h == a.MappedHash {
				distinct = false
				break
			}
		}
		if distinct {
			hashes[count] = a.MappedHash
			count++
		}
	}
	out.Count = count
	out.Plain = out.Observed && !out.HasInvalid
	out.Simple = out.Plain && !out.HasExtraEq
	out.Distinct = distinct && count > 0
	out.ValidLabels = valid && opts.CheckLabels
	return out, true
}

// RecordViewFacts reports accepted profiles of a compiled RecordPlan.
type RecordViewFacts struct {
	Checked          bool
	AcceptedProfiles uint64
	RootArray        bool
	HasRootScalar    bool
	SubspanCount     int
	SuspiciousSpan   bool
}

// RecordSpanRule lets a caller reject RecordPlan strings whose exact subspan
// matches a compiled Terminal or LiteralMask without leaking bytes.
type RecordSpanRule struct {
	TriggerMask     [4]uint64
	RejectTerminals *LiteralMask
	RejectMask      *LiteralMask
}

// EvalOn evaluates a compiled RecordPlan over the selected view (cold <1% gated evaluator).
func (p *RecordPlan) EvalOn(o RegionOutput, v ViewSpec, spanRule *RecordSpanRule) (RecordViewFacts, bool) {
	if p == nil {
		return RecordViewFacts{}, false
	}
	data, _, _, _, ok := o.resolveView(v)
	if !ok || len(data) < 2 {
		return RecordViewFacts{}, false
	}
	if data[0] != '{' && data[0] != '[' {
		return RecordViewFacts{}, true
	}
	r := p.Read(data)
	var sv RecordString
	out := RecordViewFacts{Checked: true}
	// Span rules consume only the bounds and mask produced by Next.
	// Do not drive optional per-string text reductions for this view.
	for r.Next(&sv) {
		out.SubspanCount++
		if spanRule != nil {
			if (sv.Mask[0]&spanRule.TriggerMask[0])|(sv.Mask[1]&spanRule.TriggerMask[1]) != 0 {
				sub := data[sv.Start:sv.End]
				if spanRule.RejectTerminals != nil && len(sub) >= 3 {
					if lo, hi := spanRule.RejectTerminals.Terminal(sub[1:]); (lo | hi) != 0 {
						out.SuspiciousSpan = true
						return out, true
					}
				}
				if spanRule.RejectMask != nil {
					if lo, hi := spanRule.RejectMask.Matches(sub); (lo | hi) != 0 {
						out.SuspiciousSpan = true
						return out, true
					}
				}
			}
		}
	}
	out.AcceptedProfiles = r.AcceptedProfiles()
	out.RootArray = r.RootArray()
	out.HasRootScalar = r.HasRootScalar()
	return out, true
}

// IPScope classifies a parsed IPv4/IPv6 authority address per RFC 1918/3927/4291/6598.
type IPScope uint8

const (
	IPScopeNone IPScope = iota
	IPScopePublic
	IPScopeLoopback
	IPScopePrivate
	IPScopeMetadata
	IPScopeCGNAT
)

// IPAuthorityFacts captures domain-agnostic parsed IP/port/host traits.
type IPAuthorityFacts struct {
	Valid           bool
	Scope           IPScope
	Obfuscated      bool
	LiteralLoopback bool
	HasPort         bool
	Port            uint16
}

func fnv1a64LowerBytes(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for _, c := range b {
		h ^= uint64(asciiLowerLUT[c])
		h *= prime64
	}
	if h == 0 {
		h = 1
	}
	return h
}

func stripDefaultPortBytes(auth []byte) []byte {
	if len(auth) == 0 || auth[0] == '[' {
		return auth
	}
	i := bytes.LastIndexByte(auth, ':')
	if i <= 0 {
		return auth
	}
	port := auth[i+1:]
	if string(port) == "80" || string(port) == "443" {
		return auth[:i]
	}
	return auth
}

func registrableDomainSuffix(authority []byte) []byte {
	if len(authority) == 0 || authority[0] == '[' {
		return authority
	}
	host := authority
	if c := bytes.IndexByte(host, ':'); c >= 0 {
		host = host[:c]
	}
	if len(host) > 1 && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}
	i := bytes.LastIndexByte(host, '.')
	if i <= 0 || (host[len(host)-1] >= '0' && host[len(host)-1] <= '9') {
		return host
	}
	j := bytes.LastIndexByte(host[:i], '.')
	if len(host)-i == 3 && i-j <= 4 && j > 0 {
		j = bytes.LastIndexByte(host[:j], '.')
	}
	return host[j+1:]
}

func fnv1aHostDomainHashes(authority []byte) (hostHash, domainHash uint64) {
	a := trimASCIISpace(authority)
	if len(a) == 0 {
		return 0, 0
	}
	h := stripDefaultPortBytes(a)
	d := stripDefaultPortBytes(trimASCIISpace(registrableDomainSuffix(a)))
	return fnv1a64LowerBytes(h), fnv1a64LowerBytes(d)
}

func parseObfuscatedIPv4(host []byte) (addr netip.Addr, obfuscated, ok bool) {
	if len(host) == 0 || len(host) > 64 {
		return netip.Addr{}, false, false
	}
	// Strip single trailing dot on numeric IPv4 (e.g. "127.0.0.1.")
	if len(host) > 4 && host[len(host)-1] == '.' && host[len(host)-2] != '.' {
		host = host[:len(host)-1]
	}
	var parts [4]uint64
	nParts := 0
	i := 0
	for i < len(host) {
		if nParts >= 4 {
			return netip.Addr{}, false, false
		}
		j := i
		for j < len(host) && host[j] != '.' {
			j++
		}
		seg := host[i:j]
		if len(seg) == 0 {
			return netip.Addr{}, false, false
		}
		var val uint64
		if len(seg) >= 2 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X') {
			if len(seg) == 2 || len(seg) > 10 {
				return netip.Addr{}, false, false
			}
			obfuscated = true
			for _, c := range seg[2:] {
				d := ASCIIHexValue(c)
				if d < 0 {
					return netip.Addr{}, false, false
				}
				val = (val << 4) | uint64(d)
			}
		} else if len(seg) >= 2 && seg[0] == '0' {
			if len(seg) > 12 {
				return netip.Addr{}, false, false
			}
			obfuscated = true
			for _, c := range seg[1:] {
				if c < '0' || c > '7' {
					return netip.Addr{}, false, false
				}
				val = (val << 3) | uint64(c-'0')
			}
		} else {
			if len(seg) > 10 {
				return netip.Addr{}, false, false
			}
			for _, c := range seg {
				if c < '0' || c > '9' {
					return netip.Addr{}, false, false
				}
				val = val*10 + uint64(c-'0')
			}
		}
		parts[nParts] = val
		nParts++
		if j == len(host) {
			break
		}
		i = j + 1
	}
	if nParts == 0 {
		return netip.Addr{}, false, false
	}
	var ip uint32
	switch nParts {
	case 1:
		if parts[0] > 0xffffffff {
			return netip.Addr{}, false, false
		}
		obfuscated = true
		ip = uint32(parts[0])
	case 2:
		if parts[0] > 0xff || parts[1] > 0xffffff {
			return netip.Addr{}, false, false
		}
		obfuscated = true
		ip = uint32(parts[0]<<24) | uint32(parts[1])
	case 3:
		if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xffff {
			return netip.Addr{}, false, false
		}
		obfuscated = true
		ip = uint32(parts[0]<<24) | uint32(parts[1]<<16) | uint32(parts[2])
	case 4:
		if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xff || parts[3] > 0xff {
			return netip.Addr{}, false, false
		}
		ip = uint32(parts[0]<<24) | uint32(parts[1]<<16) | uint32(parts[2]<<8) | uint32(parts[3])
	}
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], ip)
	return netip.AddrFrom4(b4), obfuscated, true
}

func classifyAddrScope(addr netip.Addr) IPScope {
	if !addr.IsValid() {
		return IPScopeNone
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return IPScopeLoopback
	}
	if addr.Is4() {
		b4 := addr.As4()
		if b4[0] == 169 && b4[1] == 254 {
			return IPScopeMetadata
		}
		if b4[0] == 100 && b4[1] >= 64 && b4[1] <= 127 {
			return IPScopeCGNAT
		}
		if b4[0] == 10 || (b4[0] == 172 && b4[1] >= 16 && b4[1] <= 31) || (b4[0] == 192 && b4[1] == 168) {
			return IPScopePrivate
		}
		return IPScopePublic
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return IPScopePrivate
	}
	return IPScopePublic
}

func classifyIPAuthorityBytes(auth []byte) IPAuthorityFacts {
	var out IPAuthorityFacts
	if len(auth) == 0 || len(auth) > 128 {
		return out
	}
	host := auth
	if auth[0] == '[' {
		closeIdx := bytes.IndexByte(auth, ']')
		if closeIdx < 2 {
			return out
		}
		host = auth[1:closeIdx]
		if closeIdx+1 < len(auth) && auth[closeIdx+1] == ':' {
			if p, ok := parsePortBytes(auth[closeIdx+2:]); ok {
				out.HasPort, out.Port = true, p
			} else {
				return out
			}
		} else if closeIdx+1 < len(auth) {
			return out
		}
		if pct := bytes.IndexByte(host, '%'); pct >= 0 {
			host = host[:pct]
		}
		if len(host) == 0 {
			return out
		}
		addr, err := netip.ParseAddr(unsafe.String(&host[0], len(host)))
		if err != nil {
			return out
		}
		out.Valid = true
		out.Scope = classifyAddrScope(addr)
		out.LiteralLoopback = out.Scope == IPScopeLoopback
		return out
	}
	if colon := bytes.LastIndexByte(auth, ':'); colon > 0 && bytes.IndexByte(auth[:colon], ':') < 0 {
		if p, ok := parsePortBytes(auth[colon+1:]); ok {
			out.HasPort, out.Port = true, p
			host = auth[:colon]
		}
	}
	if len(host) == 0 {
		return out
	}
	c0 := host[0]
	if (c0 < '0' || c0 > '9') && (c0|0x20) != 'l' {
		return out
	}
	if len(host) > 4 && host[len(host)-1] == '.' && host[len(host)-2] != '.' && c0 >= '0' && c0 <= '9' {
		host = host[:len(host)-1]
	}
	if (c0 | 0x20) == 'l' {
		if eqFoldASCIIBytes(host, "localhost") || eqFoldASCIIBytes(host, "localhost.") ||
			eqFoldASCIIBytes(host, "localhost.localdomain") || eqFoldASCIIBytes(host, "localhost.localdomain.") {
			out.Valid = true
			out.Scope = IPScopeLoopback
			out.LiteralLoopback = true
		}
		return out
	}
	if addr, obf, ok := parseObfuscatedIPv4(host); ok {
		out.Valid = true
		out.Obfuscated = obf
		out.Scope = classifyAddrScope(addr)
		out.LiteralLoopback = !obf && out.Scope == IPScopeLoopback
		return out
	}
	return out
}

func parsePortBytes(b []byte) (uint16, bool) {
	if len(b) == 0 || len(b) > 5 {
		return 0, false
	}
	var v uint32
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint32(c-'0')
	}
	if v > 65535 {
		return 0, false
	}
	return uint16(v), true
}

func eqFoldASCIIBytes(b []byte, lit string) bool {
	if len(b) != len(lit) {
		return false
	}
	for i := 0; i < len(lit); i++ {
		if asciiLowerLUT[b[i]] != asciiLowerLUT[lit[i]] {
			return false
		}
	}
	return true
}

// A compatibility format reader may own an independent reference. The
// subscribed region pipeline obtains its authority from the committed lane.
type referenceViewMemo struct {
	plan  *ReferencePlan
	facts ReferenceFacts
}

func (m *referenceViewMemo) read(ref *ReferencePlan, data []byte) ReferenceFacts {
	if m == nil {
		return ref.Read(data)
	}
	if m.plan != ref {
		m.plan, m.facts = ref, ref.Read(data)
	}
	return m.facts
}

func hasLeadingHexNonPublicLabel(host []byte) bool {
	if len(host) < 13 || host[8] != '.' {
		return false
	}
	if bytes.IndexByte(host[:8], '.') >= 0 {
		return false
	}
	rest := host[9:]
	dot2 := bytes.IndexByte(rest, '.')
	if dot2 < 2 || dot2+2 >= len(rest) || bytes.IndexByte(rest[dot2+1:], '.') >= 0 {
		return false
	}
	return hexLocalPrefix(host[:8])
}

func hexLocalPrefix(host []byte) bool {
	var oct [4]byte
	for i := 0; i < 4; i++ {
		hi, lo := ASCIIHexValue(host[i*2]), ASCIIHexValue(host[i*2+1])
		if (hi | lo) < 0 {
			return false
		}
		oct[i] = byte((hi << 4) | lo)
	}
	addr := netip.AddrFrom4(oct)
	sc := classifyAddrScope(addr)
	return sc == IPScopeLoopback || sc == IPScopeMetadata
}

// KVFieldKind selects a generic value validator for a declarative KVSchemaPlan entry.
type KVFieldKind uint8

const (
	KVFieldExact KVFieldKind = iota + 1
	KVFieldHashDNS
	KVFieldHexUUID
	KVFieldBase36Range
	KVFieldRootBeaconDNS
)

// KVFieldRule declares one accepted key and its value constraint inside KVSchemaSpec.
type KVFieldRule struct {
	Key         string
	Kind        KVFieldKind
	Exact       string
	MinLen      int
	MaxLen      int
	Required    bool
	MustBeFirst bool
}

// KVSchemaSpec defines a generic wrapped key=value wire/decoded schema.
type KVSchemaSpec struct {
	MinRawBytes  int
	MaxRawBytes  int
	RawPrefix    string
	RawSuffix    string
	RawSep       string
	DecodedOpen  byte
	DecodedClose byte
	DecodedSep   byte
	AssignByte   byte
	Fields       []KVFieldRule
}

// KVSchemaPlan is an immutable compiled schema for verifying wrapped KV records.
type KVSchemaPlan struct {
	spec         KVSchemaSpec
	requiredMask uint32
}

func CompileKVSchemaPlan(spec KVSchemaSpec) *KVSchemaPlan {
	var req uint32
	for i := range spec.Fields {
		if i < 32 && spec.Fields[i].Required {
			req |= 1 << uint(i)
		}
	}
	return &KVSchemaPlan{spec: spec, requiredMask: req}
}

// EvalOn validates the active raw/decoded pair against p without exposing
// raw or decoded slices outside package ragel (cold <1% gated evaluator).
func (p *KVSchemaPlan) EvalOn(o RegionOutput, expectedHash uint64) bool {
	if p == nil || expectedHash == 0 {
		return false
	}
	d := o.delivery
	if d == nil || o.lane == nil || d.activeLane != o.lane || o.lane.Stats.ZeroSignalCertified {
		return false
	}
	raw := d.activeData
	sp := &p.spec
	if len(raw) < sp.MinRawBytes || (sp.MaxRawBytes > 0 && len(raw) > sp.MaxRawBytes) {
		return false
	}
	if len(sp.RawPrefix) > 0 && !bytes.HasPrefix(raw, []byte(sp.RawPrefix)) {
		return false
	}
	if len(sp.RawSuffix) > 0 && !bytes.HasSuffix(raw, []byte(sp.RawSuffix)) {
		return false
	}
	sc := o.lane
	if !sc.Stats.HasDecoded || sc.Stats.NormLen < 4 {
		return false
	}
	b := sc.NormBytes()
	if sp.DecodedOpen != 0 {
		if len(b) < 2 || b[0] != sp.DecodedOpen || b[len(b)-1] != sp.DecodedClose {
			return false
		}
		b = b[1 : len(b)-1]
	}
	wire := len(sp.RawPrefix)
	var seen uint32
	sepB := [1]byte{sp.DecodedSep}
	eqB := [1]byte{sp.AssignByte}
	for {
		pair, rest, more := bytes.Cut(b, sepB[:])
		k, val, ok := bytes.Cut(pair, eqB[:])
		if !ok || len(val) == 0 {
			return false
		}
		matchedIdx := -1
		for idx := range sp.Fields {
			if len(k) == len(sp.Fields[idx].Key) && string(k) == sp.Fields[idx].Key {
				matchedIdx = idx
				break
			}
		}
		if matchedIdx < 0 || matchedIdx >= 32 {
			return false
		}
		rule := &sp.Fields[matchedIdx]
		bit := uint32(1) << uint(matchedIdx)
		if seen&bit != 0 {
			return false
		}
		if rule.MustBeFirst && seen != 0 {
			return false
		}
		switch rule.Kind {
		case KVFieldExact:
			if len(val) != len(rule.Exact) || string(val) != rule.Exact {
				return false
			}
		case KVFieldHashDNS:
			if fnv1a64ExactBytes(val) != expectedHash || !simpleStrictDNS(val) {
				return false
			}
		case KVFieldHexUUID:
			if !simpleHexUUID(val, rule.MinLen, rule.MaxLen) {
				return false
			}
		case KVFieldBase36Range:
			if !simpleBase36Range(val, rule.MinLen, rule.MaxLen) {
				return false
			}
		case KVFieldRootBeaconDNS:
			if len(val) < 7 || val[0] != '/' || val[1] != '/' || val[len(val)-1] != '/' ||
				!simpleStrictDNS(val[2:len(val)-1]) {
				return false
			}
		default:
			return false
		}
		seen |= bit
		wire += len(pair)
		if more {
			if len(sp.RawSep) > 0 {
				if wire+len(sp.RawSep) > len(raw) || string(raw[wire:wire+len(sp.RawSep)]) != sp.RawSep {
					return false
				}
				wire += len(sp.RawSep)
			}
			b = rest
			continue
		}
		break
	}
	return seen&p.requiredMask == p.requiredMask && wire+len(sp.RawSuffix) == len(raw)
}

func fnv1a64ExactBytes(b []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for _, c := range b {
		h ^= uint64(c)
		h *= prime64
	}
	return h
}

func simpleStrictDNS(b []byte) bool {
	if len(b) < 3 || len(b) > 128 || b[0] == '.' || b[len(b)-1] == '.' {
		return false
	}
	hasDot := false
	prevDot := false
	allDigits := true
	for _, c := range b {
		if c == '.' {
			if prevDot {
				return false
			}
			hasDot = true
			prevDot = true
			continue
		}
		prevDot = false
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
		if c < '0' || c > '9' {
			allDigits = false
		}
	}
	return hasDot && !allDigits
}

func simpleHexUUID(b []byte, minLen, maxLen int) bool {
	if len(b) < minLen || (maxLen > 0 && len(b) > maxLen) {
		return false
	}
	for _, c := range b {
		if !((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func simpleBase36Range(b []byte, minLen, maxLen int) bool {
	if len(b) < minLen || (maxLen > 0 && len(b) > maxLen) {
		return false
	}
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}

// QueryURLSchemaSpec configures a generic URL-query / plain-prose structural
// check with caller-owned route words, parameter keys, and reject literals.
type QueryURLSchemaSpec struct {
	MinBytes       int
	MaxBytes       int
	RouteWords     *ASCIIClassifier
	ParamKeys      *ASCIIClassifier
	RejectLiterals *LiteralMask
	MinHighBytes   int
	LeadPrefix     string
	MinLeadWords   int
	MinProseBytes  int
	MinProseSpaces int
}

// QueryURLSchemaPlan is immutable and evaluates URL/prose conformity with zero allocations.
type QueryURLSchemaPlan struct {
	spec QueryURLSchemaSpec
}

func CompileQueryURLSchemaPlan(spec QueryURLSchemaSpec) *QueryURLSchemaPlan {
	return &QueryURLSchemaPlan{spec: spec}
}

// EvalOn checks whether TrackRaw or TrackDecoded matches the caller-declared
// URL query schema or plain prose sentence shape (cold <1% gated evaluator).
func (p *QueryURLSchemaPlan) EvalOn(o RegionOutput, t TrackKind) bool {
	if p == nil {
		return false
	}
	d := o.delivery
	if d == nil || o.lane == nil || d.activeLane != o.lane || o.lane.Stats.ZeroSignalCertified {
		return false
	}
	var b []byte
	if t == TrackRaw {
		b = d.activeData
	} else {
		if !o.lane.Stats.HasDecoded || o.lane.Stats.NormLen == 0 {
			return false
		}
		b = o.lane.NormBytes()
	}
	sp := &p.spec
	if len(b) < sp.MinBytes || (sp.MaxBytes > 0 && len(b) > sp.MaxBytes) {
		return false
	}
	if len(b) >= 8 && eqFoldASCIIBytes(b[:8], "https://") {
		return utf8.Valid(b) && p.matchQueryURL(b[8:])
	}
	if len(b) >= 7 && eqFoldASCIIBytes(b[:7], "http://") {
		return utf8.Valid(b) && p.matchQueryURL(b[7:])
	}
	if len(sp.LeadPrefix) > 0 && len(b) >= len(sp.LeadPrefix)+4 && hasPrefixFoldASCII(b, sp.LeadPrefix) {
		rest := trimASCIISpace(b[len(sp.LeadPrefix):])
		words := 1
		if len(rest) < 8 {
			return false
		}
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			if isAlphaASCII(c) {
				continue
			}
			if c == ' ' && i > 0 && rest[i-1] != ' ' {
				words++
				continue
			}
			return false
		}
		return words >= sp.MinLeadWords
	}
	if len(b) < sp.MinProseBytes {
		return false
	}
	spaces, apostrophes, semicolons := 0, 0, 0
	hasSentencePunct := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= '0' && c <= '9' {
			return false
		}
		if isAlphaASCII(c) {
			continue
		}
		switch c {
		case ' ':
			spaces++
		case ';':
			semicolons++
			if semicolons > 1 || i == 0 || i+2 >= len(b) || !isAlphaASCII(b[i-1]) || b[i+1] != ' ' || !isAlphaASCII(b[i+2]) {
				return false
			}
			hasSentencePunct = true
		case ',', ':', '.':
			if i+1 == len(b) && c == '.' && i >= 3 {
				hasSentencePunct = true
			} else if i+2 < len(b) && b[i+1] == ' ' && isAlphaASCII(b[i+2]) {
				hasSentencePunct = true
			}
		case '-':
			if i == 0 || i+1 >= len(b) || !isAlphaASCII(b[i-1]) || !isAlphaASCII(b[i+1]) {
				return false
			}
		case '\'':
			apostrophes++
			if apostrophes > 1 || i == 0 || i+1 >= len(b) || !isAlphaASCII(b[i-1]) || !isAlphaASCII(b[i+1]) {
				return false
			}
		default:
			return false
		}
	}
	return spaces >= sp.MinProseSpaces && hasSentencePunct
}

func (p *QueryURLSchemaPlan) matchQueryURL(rest []byte) bool {
	sp := &p.spec
	host, path, ok := bytes.Cut(rest, []byte("/"))
	if !ok || len(host) == 0 || len(host) >= 96 {
		return false
	}
	for _, c := range host {
		if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':') {
			return false
		}
	}
	route, args, ok := bytes.Cut(path, []byte("?"))
	if !ok || sp.RouteWords == nil || sp.RouteWords.Classify(route) == 0 {
		return false
	}
	found := false
	for len(args) > 0 {
		arg, next, _ := bytes.Cut(args, []byte("&"))
		args = next
		key, value, ok := bytes.Cut(arg, []byte("="))
		if !ok || len(key) == 0 || len(value) == 0 {
			return false
		}
		for _, c := range key {
			if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				return false
			}
		}
		if sp.ParamKeys == nil || sp.ParamKeys.Classify(key) == 0 {
			for _, c := range value {
				if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
					return false
				}
			}
			continue
		}
		if found {
			return false
		}
		found = true
		highBytes := 0
		for _, c := range value {
			if c >= 128 {
				highBytes++
				continue
			}
			if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '_' || c == ' ' || c == '+' || c == '-' || c == '.' || c == ':') {
				return false
			}
		}
		if highBytes < sp.MinHighBytes {
			return false
		}
		if sp.RejectLiterals != nil {
			if lo, hi := sp.RejectLiterals.Matches(value); (lo | hi) != 0 {
				return false
			}
		}
	}
	return found
}

// LineEnclosureSpec declares fence prefixes, target tokens, and reject literals
// for zero-alloc line-oriented enclosure verification.
type LineEnclosureSpec struct {
	Tokens       []string
	RejectMask   *LiteralMask
	InlineDelim  byte
	TablePrefix  byte
	CommentStart string
}

// LineEnclosurePlan is immutable and checks token enclosure with zero heap allocations.
type LineEnclosurePlan struct {
	spec LineEnclosureSpec
}

func CompileLineEnclosurePlan(spec LineEnclosureSpec) *LineEnclosurePlan {
	return &LineEnclosurePlan{spec: spec}
}

// EvalOn verifies that every occurrence of spec.Tokens outside fenced blocks
// appears enclosed within inline delimiters, table rows, comments, or quotes
// (cold <1% gated evaluator).
func (p *LineEnclosurePlan) EvalOn(o RegionOutput, t TrackKind, allowDoc, allowCode bool) bool {
	if p == nil || (!allowDoc && !allowCode) || len(p.spec.Tokens) == 0 {
		return false
	}
	d := o.delivery
	if d == nil || o.lane == nil || d.activeLane != o.lane || o.lane.Stats.ZeroSignalCertified {
		return false
	}
	var view []byte
	if t == TrackRaw {
		view = d.activeData
	} else {
		if !o.lane.Stats.HasDecoded || o.lane.Stats.NormLen == 0 {
			return false
		}
		view = o.lane.NormBytes()
	}
	if len(view) == 0 {
		return false
	}
	sp := &p.spec
	found := false
	inFence := false
	lineStart := 0
	for lineStart < len(view) {
		lineEnd := bytes.IndexByte(view[lineStart:], '\n')
		if lineEnd < 0 {
			lineEnd = len(view)
		} else {
			lineEnd += lineStart
		}
		line := view[lineStart:lineEnd]
		trimmed := trimASCIISpace(line)
		if len(trimmed) >= 3 && ((trimmed[0] == '`' && trimmed[1] == '`' && trimmed[2] == '`') ||
			(trimmed[0] == '~' && trimmed[1] == '~' && trimmed[2] == '~')) {
			inFence = !inFence
			lineStart = lineEnd + 1
			continue
		}
		if !inFence {
			if sp.RejectMask != nil && len(trimmed) > 0 {
				if lo, hi := sp.RejectMask.Matches(trimmed); (lo | hi) != 0 {
					return false
				}
			}
			for _, tok := range sp.Tokens {
				tl := len(tok)
				if tl == 0 || len(line) < tl {
					continue
				}
				off := 0
				for off+tl <= len(line) {
					idx := indexFoldASCIIBytes(line[off:], tok)
					if idx < 0 {
						break
					}
					found = true
					pos := off + idx
					end := pos + tl
					if !isLineSpanEnclosed(line, pos, end, sp, allowDoc, allowCode) {
						return false
					}
					off = end
				}
			}
		}
		lineStart = lineEnd + 1
	}
	return found
}

func indexFoldASCIIBytes(b []byte, needle string) int {
	n := len(needle)
	if n == 0 || len(b) < n {
		return -1
	}
	first := asciiLowerLUT[needle[0]]
	for i := 0; i <= len(b)-n; i++ {
		if asciiLowerLUT[b[i]] != first {
			continue
		}
		ok := true
		for j := 1; j < n; j++ {
			if asciiLowerLUT[b[i+j]] != asciiLowerLUT[needle[j]] {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

func isLineSpanEnclosed(line []byte, pos, end int, sp *LineEnclosureSpec, allowDoc, allowCode bool) bool {
	if allowDoc {
		t := trimASCIISpace(line)
		if sp.TablePrefix != 0 && len(t) > 0 && t[0] == sp.TablePrefix {
			return true
		}
		if sp.InlineDelim != 0 {
			if bytes.LastIndexByte(line[:pos], sp.InlineDelim) >= 0 && bytes.IndexByte(line[end:], sp.InlineDelim) >= 0 {
				return true
			}
		}
	}
	if allowCode {
		if len(sp.CommentStart) > 0 && indexFoldASCIIBytes(line[:pos], sp.CommentStart) >= 0 {
			return true
		}
		for _, q := range [2]byte{'"', '\''} {
			if bytes.LastIndexByte(line[:pos], q) >= 0 && bytes.IndexByte(line[end:], q) >= 0 {
				return true
			}
		}
	}
	return false
}

// SpanRelationKind selects a bounded span-boundary geometry check inside ragel.
type SpanRelationKind uint8

const (
	SpanRelScriptTail SpanRelationKind = iota + 1
	SpanRelDigitEqBound
	SpanRelDelimitedExact
	SpanRelLinkedCall
	SpanRelLinkCallEnd
	SpanRelReportKeyTail
	SpanRelOperandPlacement
)

// SpanRelationQuery parameterizes a bounded span-boundary query on RegionOutput.
type SpanRelationQuery struct {
	Kind           SpanRelationKind
	ChainA         ChainID
	ChainB         ChainID
	Offset         int
	MaxWidth       int
	KeyLen         int
	LeadByte       byte
	SepByte        byte
	OptTailByte    byte
	AllowQuoteWrap bool
	ExpectedSpan   string
	OptionalSuffix string
	RejectRawMask  *LiteralMask
}

// SpanRelationResult reports bounded geometry outcomes with zero borrowed slices.
type SpanRelationResult struct {
	Matched bool
	End     int
}

// EvalOn executes a bounded span-boundary check over TrackRaw or TrackDecoded
// inside package ragel without exposing raw or normalized byte slices (cold <1% gated evaluator).
func (q SpanRelationQuery) EvalOn(o RegionOutput, t TrackKind) SpanRelationResult {
	d := o.delivery
	if d == nil || o.lane == nil || d.activeLane != o.lane || o.lane.Stats.ZeroSignalCertified {
		return SpanRelationResult{}
	}
	sc := o.lane
	raw := d.activeData
	var view []byte
	if t == TrackRaw {
		view = raw
	} else {
		if !sc.Stats.HasDecoded || sc.Stats.NormLen == 0 {
			return SpanRelationResult{}
		}
		view = sc.NormBytes()
	}
	if len(view) == 0 {
		return SpanRelationResult{}
	}
	acts := o.Actions()
	switch q.Kind {
	case SpanRelScriptTail:
		n := q.Offset
		if n <= 0 || n > len(view) || (q.MaxWidth > 0 && len(view) > q.MaxWidth) {
			return SpanRelationResult{}
		}
		tail := view[n:]
		for len(tail) > 0 {
			c := tail[0]
			if c < utf8.RuneSelf {
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ||
					c == ' ' || c == '\t' || c == '.' || c == ',' || c == '!' || c == '?' || c == '-') {
					return SpanRelationResult{}
				}
				tail = tail[1:]
			} else {
				r, size := utf8.DecodeRune(tail)
				if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
					return SpanRelationResult{}
				}
				tail = tail[size:]
			}
		}
		return SpanRelationResult{Matched: true, End: n}

	case SpanRelDigitEqBound:
		_, end := acts.UnfencedSpan(t, q.ChainA)
		pos := int(end)
		if pos < 3 || pos > len(view) {
			return SpanRelationResult{Matched: true}
		}
		if view[pos-2] == '=' && view[pos-3] >= '0' && view[pos-3] <= '9' && view[pos-1] >= '0' && view[pos-1] <= '9' {
			leftOK := pos == 3 || !(view[pos-4] >= '0' && view[pos-4] <= '9')
			rightOK := pos == len(view) || !(view[pos] >= '0' && view[pos] <= '9')
			return SpanRelationResult{Matched: leftOK && rightOK}
		}
		return SpanRelationResult{Matched: true}

	case SpanRelDelimitedExact:
		if t != TrackDecoded || sc.Stats.B64Len != 0 || len(view) < 4 || len(q.ExpectedSpan) == 0 {
			return SpanRelationResult{}
		}
		if q.RejectRawMask != nil {
			if lo, hi := q.RejectRawMask.Matches(raw); (lo | hi) != 0 {
				return SpanRelationResult{}
			}
		}
		a, z := acts.UnfencedSpan(TrackDecoded, q.ChainA)
		if a < 1 || z <= a || int(z) > len(view) || (q.LeadByte != 0 && view[a-1] != q.LeadByte) ||
			int(z-a) != len(q.ExpectedSpan) || string(view[a:z]) != q.ExpectedSpan {
			return SpanRelationResult{}
		}
		tail := view[z:]
		if q.AllowQuoteWrap && len(tail) > 0 && tail[len(tail)-1] == '"' && len(raw) >= 2 &&
			raw[0] == '"' && raw[len(raw)-1] == '"' && view[0] == '"' && sc.Stats.Freq['"'] == 2 {
			body := tail[:len(tail)-1]
			okTail := len(body) == len(q.OptionalSuffix) && string(body) == q.OptionalSuffix
			if !okTail && q.OptTailByte != 0 && len(body) == len(q.OptionalSuffix)+1 &&
				body[len(body)-1] == q.OptTailByte && string(body[:len(q.OptionalSuffix)]) == q.OptionalSuffix {
				okTail = true
			}
			if okTail {
				start, end := sc.NormRawRange(len(view)-1, len(view))
				return SpanRelationResult{Matched: start == len(raw)-1 && end == len(raw)}
			}
			return SpanRelationResult{}
		}
		if len(q.OptionalSuffix) > 0 && len(tail) >= len(q.OptionalSuffix) && string(tail[:len(q.OptionalSuffix)]) == q.OptionalSuffix {
			tail = tail[len(q.OptionalSuffix):]
		}
		if q.OptTailByte != 0 && len(tail) > 0 && tail[0] == q.OptTailByte {
			tail = tail[1:]
		}
		return SpanRelationResult{Matched: len(tail) == 0 || (q.SepByte != 0 && tail[0] == q.SepByte)}

	case SpanRelLinkedCall:
		lf, lt := acts.UnfencedSpan(t, q.ChainA)
		cf, ct := acts.UnfencedSpan(t, q.ChainB)
		if lf < 0 || cf < 0 || lt != ct || lf >= cf || int(lt) > len(view) {
			return SpanRelationResult{}
		}
		trim := sc.Stats.RawTrim
		if t == TrackDecoded {
			trim = sc.Stats.NormTrim
		}
		if int(lf) != trim.LeadWS || int(lt) != len(view)-trim.TrailWS {
			return SpanRelationResult{}
		}
		return SpanRelationResult{Matched: true}

	case SpanRelLinkCallEnd:
		a, z := acts.UnfencedSpan(t, q.ChainA)
		if a != 0 || z <= 0 || int(z) >= len(view) {
			return SpanRelationResult{}
		}
		// Match balanced call suffix after scheme: ident(arg) optional ;
		i := int(z)
		for i < len(view) && (view[i] == ' ' || view[i] == '\t') {
			i++
		}
		if i >= len(view) || !(isAlphaASCII(view[i]) || view[i] == '_' || view[i] == '$') {
			return SpanRelationResult{}
		}
		for i < len(view) && (isAlphaASCII(view[i]) || (view[i] >= '0' && view[i] <= '9') || view[i] == '_' || view[i] == '$' || view[i] == '.') {
			i++
		}
		if i >= len(view) || view[i] != '(' {
			return SpanRelationResult{}
		}
		depth := 0
		var quote byte
		for ; i < len(view); i++ {
			c := view[i]
			if quote != 0 {
				if c == '\\' && i+1 < len(view) {
					i++
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '\'' || c == '"' || c == '`' {
				quote = c
				continue
			}
			if c == '(' {
				depth++
			} else if c == ')' {
				depth--
				if depth == 0 {
					i++
					break
				}
			}
		}
		if depth != 0 {
			return SpanRelationResult{}
		}
		for i < len(view) && (view[i] == ';' || view[i] == ' ' || view[i] == '\t') {
			i++
		}
		return SpanRelationResult{Matched: i == len(view), End: i}

	case SpanRelReportKeyTail:
		if t != TrackDecoded || q.KeyLen < 1 || q.KeyLen > 5 || len(view) <= q.KeyLen+1 || len(raw) <= q.KeyLen+1 {
			return SpanRelationResult{}
		}
		start := len(view) - q.KeyLen - 1
		if view[start] != '=' {
			return SpanRelationResult{}
		}
		a, z := sc.NormRawRange(start, start+1)
		matched := a == len(raw)-q.KeyLen-1 && z == a+1 && bytes.Equal(view[start+1:], raw[z:])
		return SpanRelationResult{Matched: matched}

	case SpanRelOperandPlacement:
		// Generic bounded neighbor-layout placement verification for a single
		// separator-bounded chain span (`wordList`=1, `tagList`=2, `caption`=3).
		s := &sc.Stats
		allowTimer := q.Offset != 0
		mask, letters, spaces, symbols := s.RawByteMask, s.Alphas, s.Spaces, s.Symbols
		if t == TrackDecoded {
			mask, letters, spaces, symbols = s.NormByteMask, s.NormAlphas, s.NormSpaces, s.NormSymbols
			if s.QueryPlusDecoded && (acts.ActiveChains(TrackRaw) != 0 || view[0] != '{' || view[len(view)-1] != '}' ||
				s.BytesTotal-s.NormLen != 2*(s.URLEncBytes/3) || s.NormSpaces < int(s.Freq['+'])) {
				return SpanRelationResult{}
			}
		}
		const latinMask uint64 = (0x3ffffff << 1) | (0x3ffffff << 33)
		plainCapMask := func(m [4]uint64) bool {
			return m[0]&^(uint64(1)<<' '|1<<'&') == 0 && m[1]&^(latinMask|1<<('|'&63)) == 0 && m[2]|m[3] == 0
		}
		onlyWordSeps := func(m [4]uint64, sep byte) bool {
			m[sep>>6] &^= uint64(1) << (sep & 63)
			return m[0] == 0 && m[1]&^latinMask == 0 && m[2]|m[3] == 0
		}
		threeAlpha := func(b []byte, i int) bool {
			return i >= 0 && i+3 <= len(b) && isAlphaASCII(b[i]) && isAlphaASCII(b[i+1]) && isAlphaASCII(b[i+2])
		}
		allowed := uint64(1) << q.ChainA
		if allowTimer {
			if !plainCapMask(mask) {
				return SpanRelationResult{}
			}
			allowed |= uint64(1) << q.ChainB
		}
		spanOK := func(tr TrackKind) (int, int, bool) {
			if acts.ActiveChains(tr)&^allowed != 0 || acts.Chain(tr, q.ChainA).Hits != 1 ||
				acts.Chain(tr, q.ChainA).Unfenced != 1 || (allowTimer && acts.Chain(tr, q.ChainB).Hits != 0) {
				return 0, 0, false
			}
			p, ok := sc.TrackChainPositions(tr)
			a, z := acts.UnfencedSpan(tr, q.ChainA)
			return int(a), int(z), ok && !p.Incomplete && p.Count == 1 && p.FirstFrom == a && p.FirstTo == z
		}
		a, z, ok := spanOK(t)
		if !ok || z > len(view) || a < 3 || z <= a+4 {
			return SpanRelationResult{}
		}
		if t == TrackDecoded && acts.ActiveChains(TrackRaw) != 0 {
			left, right := sc.NormRawRange(a, z)
			i, j, okR := spanOK(TrackRaw)
			if !okR || i != left || j != right || j > s.BytesTotal {
				return SpanRelationResult{}
			}
		}
		switch sep := view[a]; sep {
		case '|', ';':
			if allowTimer || view[z-1] != sep || !isAlphaASCII(view[a+1]) || z+3 > len(view) || !threeAlpha(view, a-3) || !threeAlpha(view, z) {
				return SpanRelationResult{}
			}
			if t == TrackDecoded {
				l, start := sc.NormRawRange(a, a+1)
				end, r := sc.NormRawRange(z-1, z)
				if start-l != r-end || end-start != z-a-2 {
					return SpanRelationResult{}
				}
			}
			if symbols >= 2 && symbols <= 3 && letters+symbols == len(view) &&
				onlyWordSeps(mask, sep) && threeAlpha(view, 0) && threeAlpha(view, len(view)-3) {
				return SpanRelationResult{Matched: true, End: 1}
			}
			if view[0] == '{' && view[len(view)-1] == '}' {
				left := a - 3
				for left > 0 && a-left < 24 && isAlphaASCII(view[left-1]) {
					left--
				}
				if left >= 4 && view[left-1] == '"' && view[left-2] == ':' && view[left-3] == '"' && isAlphaASCII(view[left-4]) {
					right := z + 3
					for right < len(view) && right-z < 24 && isAlphaASCII(view[right]) {
						right++
					}
					if right+4 <= len(view) && view[right] == sep && threeAlpha(view, right+1) {
						return SpanRelationResult{Matched: true, End: 2}
					}
				}
			}
		case '&':
			if view[a-1] != ' ' || view[a+1] != ' ' || !isAlphaASCII(view[a+2]) || spaces < 4 || letters < 16 {
				return SpanRelationResult{}
			}
			// Check two adjacent words immediately before a-1.
			endPos := a - 1
			serial := endPos > 0 && view[endPos-1] == ','
			if serial {
				endPos--
			}
			prefixOK := false
			for k := 0; k < 2; k++ {
				stPos := endPos
				for stPos > 0 && endPos-stPos < 32 && isAlphaASCII(view[stPos-1]) {
					stPos--
				}
				if endPos-stPos < 2 || (stPos > 0 && view[stPos-1] != ' ' && view[stPos-1] != '"') {
					break
				}
				if k == 1 {
					prefixOK = true
					break
				}
				if stPos == 0 || view[stPos-1] != ' ' {
					break
				}
				endPos = stPos - 1
				if endPos > 0 && view[endPos-1] == ',' {
					endPos--
				} else if serial {
					break
				}
			}
			if !prefixOK {
				return SpanRelationResult{}
			}
			object := (view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')
			if view[z-1] == '"' && object && z < len(view) && (view[z] == ',' || view[z] == '}') {
				return SpanRelationResult{Matched: true, End: 3}
			}
			if view[z-1] == ' ' && z+2 < len(view) && view[z] == '|' && view[z+1] == ' ' &&
				(object || plainCapMask(mask) && symbols <= 4) {
				run := 0
				sufOK := false
				limit := len(view)
				if z+2+48 < limit {
					limit = z + 2 + 48
				}
				for i := z + 2; i < limit; i++ {
					x := view[i]
					if isAlphaASCII(x) {
						run++
					} else if x == ' ' && run >= 2 {
						run = 0
					} else if object && run >= 2 {
						if x == '\\' && i+1 < len(view) && view[i+1] == 'n' {
							i += 2
						}
						sufOK = i+1 < len(view) && view[i] == '"' && (view[i+1] == ',' || view[i+1] == '}')
						break
					} else {
						run = -1
						break
					}
				}
				if !sufOK && !object && run >= 2 && len(view)-(z+2) <= 48 {
					sufOK = true
				}
				if sufOK {
					return SpanRelationResult{Matched: true, End: 3}
				}
			}
		}
		return SpanRelationResult{}
	}
	return SpanRelationResult{}
}
