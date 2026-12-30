package ragel

import (
	"errors"
	"math/bits"
)

// TextSubscription requests only class and whole-form outputs on complete
// tracks. Offset lists, callbacks and individual word IDs are not retained.
// A common class shared by several words uses one output bit.
type TextSubscription struct {
	tracks  TrackMask
	head    *AnchorPlan
	terms   *LiteralMask
	form    *TrackClassifier
	classes []Class
}

type TextSummary struct {
	Classes Class
	Forms   uint64
	Bytes   int
}

// Subscribe compiles a text declaration into the stream's anchored trie,
// folded dictionary and passive automata. Reject unsupported match modes
// at build time instead of deferring the match to a consumer.
func (p *TextPlan) Subscribe(tracks TrackMask) (*TextSubscription, error) {
	if p == nil || tracks == 0 || tracks & ^TrackMaskAll != 0 || p.wordStats || p.open != 0 {
		return nil, errors.New("ragel: expected a complete-track text declaration")
	}
	q := &TextSubscription{tracks: tracks}
	var anchors []Anchor
	var terms []LiteralBit
	ids := make(map[Class]uint8)
	for _, w := range p.declarations {
		if w.Class == 0 {
			continue
		}
		id, ok := ids[w.Class]
		if !ok {
			id = uint8(len(q.classes))
			ids[w.Class] = id
			q.classes = append(q.classes, w.Class)
		}
		switch w.Match {
		case WordPrefix:
			anchors = append(anchors, Anchor{Text: w.Text, Bit: id, Mode: PrefixSOI, FoldASCII: w.FoldASCII})
		case WordContains:
			if !w.FoldASCII {
				for i := range len(w.Text) {
					if isAlphaASCII(w.Text[i]) {
						return nil, errors.New("ragel: exact substring needs a case-sensitive track")
					}
				}
			}
			terms = append(terms, LiteralBit{Bit: int(id), Text: w.Text})
		default:
			return nil, errors.New("ragel: unsupported text boundary subscription")
		}
	}
	var err error
	if len(anchors) > 0 {
		if q.head, err = CompileAnchors(tracks, anchors...); err != nil {
			return nil, err
		}
	}
	if len(terms) > 0 {
		if q.terms, err = CompileLiteralMask(terms); err != nil {
			return nil, err
		}
	}
	if p.forms != nil {
		if q.form, err = CompileTrackClassifier(p.forms, tracks, 0); err != nil {
			return nil, err
		}
	}
	if q.form == nil && len(q.classes) == 0 {
		return nil, errors.New("ragel: no requested text outputs")
	}
	return q, nil
}

func (b *Builder) ObserveText(q *TextSubscription) error {
	if q == nil || q.tracks == 0 {
		return errors.New("ragel: missing text subscription")
	}
	if q.head != nil {
		if err := b.ObserveAnchors(q.head); err != nil {
			return err
		}
	}
	if q.form != nil {
		if err := b.ObserveClassifier(q.form); err != nil {
			return err
		}
	}
	if q.terms != nil {
		b.ObserveMasks(q.terms)
	}
	return nil
}

// Capture is a projection over committed flags. A missing or folded-only
// subscription cannot certify that an exact classification is absent.
func (q *TextSubscription) Capture(v LiteralProjection) (TextSummary, bool) {
	if q == nil || v.track == nil || v.track.prog == nil || v.width == 0 || v.foldedOnly || q.tracks&(1<<v.track.trackKind) == 0 {
		return TextSummary{}, false
	}
	var m uint64
	if q.terms != nil {
		hits, ok := v.Mask(q.terms)
		if !ok {
			return TextSummary{}, false
		}
		m = hits[0]
	}
	if q.head != nil {
		hits, ok := v.Anchors(q.head)
		if !ok {
			return TextSummary{}, false
		}
		m |= hits
	}
	r := TextSummary{Bytes: int(v.width)}
	if q.form != nil {
		forms, ok := v.Classes(q.form)
		if !ok {
			return TextSummary{}, false
		}
		r.Forms = forms
	}
	for ; m != 0; m &= m - 1 {
		r.Classes |= q.classes[bits.TrailingZeros64(m)]
	}
	return r, true
}
