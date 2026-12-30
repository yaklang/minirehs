package ragel

type flowPhrase struct {
	PhraseReader
	stopped bool
}

func (r *flowPhrase) start(p *PhrasePlan) *flowPhrase {
	r.plan = p
	r.done = false
	r.stopped = false
	r.cursor.reset(0)
	return r
}

func (f *flowField) accountPhrases(a *FlowStats) {
	one := int(f.raw.phrase.cursor.n)
	a.PhraseStarts++
	a.PhraseBytes += one
	if f.alias != RawView {
		a.PhraseShared += one
		return
	}
	if f.forkAt < 0 {
		return
	}
	two := int(f.decoded.phrase.cursor.n)
	shared := min(f.forkAt, two)
	if f.stream.field.Derived.View == JSONView {
		a.PhraseStarts++
	} else {
		a.PhraseForks++
	}
	a.PhraseBytes += two - shared
	a.PhraseShared += shared
}

// Phrase exposes only the committed facts for the requested spelling.
// No subscription and an unfinished decoder are both distinct from
// an activated grammar with zero successful alternatives.
func (o FlowOutput) Phrase(view GrammarView) (PhraseFacts, bool) {
	l := o.track(view)
	if l == nil || l.phrase == nil {
		return PhraseFacts{}, false
	}
	return l.phrase.Facts(), true
}
