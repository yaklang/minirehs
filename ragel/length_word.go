package ragel

import "errors"

// LengthWord validates a decimal byte count and a delimited identifier
// following a literal subscription. Trigger must identify terms of the
// same width. Boundary rejects a trigger preceded by a continuation byte.
// The most recent eligible trigger owns a pending record.
type LengthWord struct {
	// Body attaches a bounded sequence of size-prefixed byte strings
	// after the closing delimiter of a committed word.
	Body *LengthSequence
	// Labels classifies each valid word, independently of its delimiters.
	// Pass any accompanying marker bits to distinguish tagged fields.
	Labels                    *ASCIIClassifier
	Trigger                   uint64
	Width, Digits, Min, Max   int
	Boundary, Start, Continue [4]uint64
	Plus                      bool
	Open, Close               string
}

func compileLengthWord(s *LengthWord, terms *LiteralMask) (*LengthWord, error) {
	if s == nil {
		return nil, nil
	}
	if s.Labels != nil && len(s.Labels.next) < 2 || terms == nil || s.Trigger == 0 || s.Width < 1 || s.Width > 63 || s.Digits < 1 || s.Digits > 9 || s.Min < 1 || s.Max < s.Min || s.Max > 1<<20 ||
		s.Start == [4]uint64{} || s.Continue == [4]uint64{} || len(s.Open) == 0 || len(s.Open) > 64 || s.Open[0] >= '0' && s.Open[0] <= '9' || len(s.Close) == 0 || len(s.Close) > 64 {
		return nil, errors.New("ragel: invalid length word")
	}
	p := *s
	if p.Body != nil {
		body := *p.Body
		if !body.valid() {
			return nil, errors.New("ragel: invalid length sequence")
		}
		p.Body = &body
	}
	return &p, nil
}

type CountedFacts struct {
	BodyStatus GrammarStatus
	LiteralRange
	Triggered, Classes   uint64
	Signed, Unclassified bool
}

type lengthWordState struct {
	body                   lengthSequenceState
	hits                   uint64
	label                  uint16
	started                bool
	preceding              uint64
	begin, value           int
	digits, opened, closed uint8
	signed                 bool
}

func (w *lengthWordState) put(p *LengthWord, b byte, hit uint64, end int, out *CountedFacts) {
	if w.body.phase != 0 {
		w.body.put(p.Body, b, &out.BodyStatus)
	}
	// The trigger ends at end-1. Its predecessor is Width bytes before it.
	eligible := hit&p.Trigger != 0 && end >= p.Width && w.preceding&(uint64(1)<<(p.Width-1)) == 0
	w.preceding <<= 1
	bit := uint64(1) << (b & 63)
	if p.Boundary[b>>6]&bit != 0 {
		w.preceding |= 1
	}
	if w.begin != 0 {
		switch {
		case w.opened == 0 && p.Plus && !w.signed && w.digits == 0 && b == '+':
			w.signed = true
		case w.opened == 0 && b >= '0' && b <= '9':
			if int(w.digits) == p.Digits {
				w.begin = 0
				break
			}
			w.value = 10*w.value + int(b-'0')
			w.digits++
			if w.value > p.Max {
				w.begin = 0
			}
		case int(w.opened) < len(p.Open):
			if w.value < p.Min || b != p.Open[w.opened] {
				w.begin = 0
				break
			}
			w.opened++
		case w.value > 0:
			valid := p.Continue[b>>6]
			if !w.started {
				valid = p.Start[b>>6]
				w.started = true
			}
			if valid&bit == 0 {
				w.begin = 0
				break
			}
			if p.Labels != nil {
				if b < 128 {
					w.label = p.Labels.next[w.label][b]
				} else {
					w.label = 0
				}
			}
			w.value--
		default:
			if b != p.Close[w.closed] {
				w.begin = 0
				break
			}
			w.closed++
			if int(w.closed) == len(p.Close) {
				out.add(w.begin-p.Width, end)
				if p.Body != nil {
					if out.BodyStatus&Partial != 0 && !(p.Body.ShareOpaqueEnd && w.body.phase == sequenceOther) {
						out.BodyStatus |= Truncated
					}
					out.BodyStatus |= Partial
					w.body = lengthSequenceState{phase: sequenceHeader}
				}
				out.Signed = out.Signed || w.signed
				out.Triggered |= w.hits
				if p.Labels != nil {
					bits := p.Labels.output[w.label]
					out.Classes |= bits
					out.Unclassified = out.Unclassified || bits == 0
				}
				w.begin = 0
			}
		}
	}
	if eligible {
		*w = lengthWordState{body: w.body, preceding: w.preceding, begin: end, hits: hit, label: 1}
	}
}
