package ragel

import "errors"

// OctetSeries subscribes to the first independent run of paired hex
// digits with the selected prefix. Gaps occur only between complete
// pairs. The compiled prefix is already reduced when a run activates.
type OctetSeries struct {
	Prefix        string
	Spaces        [4]uint64
	Search, Limit int
	Views         uint16
	Lexicon       *BinaryLexicon
	Tail          *ASCIIClassifier
}
type octetSeriesPlan struct {
	OctetSeries
	seed binaryObserver
}

func compileOctetSeries(x *OctetSeries, views []LanguageView) (*octetSeriesPlan, error) {
	if x == nil {
		return nil, nil
	}
	n := len(x.Prefix)
	if n == 0 || n > 32 || x.Search < 2*n || x.Limit < n || x.Limit > 8192 || x.Views&1 == 0 || x.Views>>(len(views)+1) != 0 || x.Lexicon == nil || x.Tail != nil && (len(x.Tail.next) < 2 || x.Tail.output[1] != 0) {
		return nil, errors.New("ragel: invalid octet series")
	}
	for j, f := range views {
		if x.Views&(2<<j) != 0 && (f.Parent < 0 || f.Parent > j || x.Views&(1<<f.Parent) == 0) {
			return nil, errors.New("ragel: incomplete octet path")
		}
	}
	p := &octetSeriesPlan{OctetSeries: *x}
	for j := 0; j < n; j++ {
		p.seed.put(x.Lexicon, x.Prefix[j])
	}
	return p, nil
}

type OctetSeriesFacts struct {
	Start, End int
	Gaps       bool
	Status     GrammarStatus
	Tail       uint64
	Decoded    BinaryFacts
}
type octetPrefix struct {
	start              int
	count              uint8
	high, prev, spaced bool
	matched            *octetBody
}
type octetBody struct {
	cur           binaryObserver
	end           int
	high          byte
	carry, closed bool
	tail          uint16
	classes       uint64
	status        GrammarStatus
}

func (r *languageCursor) octetLane(i int) *octetBody {
	if r.octets[i] == nil {
		r.octets[i] = new(octetBody)
	}
	return r.octets[i]
}
func (r *languageCursor) octet(i int, w *octetPrefix, at int, b byte) {
	p := r.plan.octets
	if q := w.matched; q != nil {
		if q.closed {
			if q.tail != 0 && p.Tail != nil {
				if b >= 128 {
					q.tail = 0
					return
				}
				q.tail = p.Tail.next[q.tail][b]
				q.classes |= p.Tail.output[q.tail]
			}
			return
		}
		if !q.carry && p.Spaces[b>>6]&(1<<(b&63)) != 0 {
			w.spaced = true
			return
		}
		v := ASCIIHexValue(b)
		if v < 0 {
			q.closed = true
			if q.carry {
				q.status |= Partial
			}
			if p.Tail != nil && !q.carry && b < 128 {
				q.tail = p.Tail.next[1][b]
				q.classes = p.Tail.output[q.tail]
			}
			return
		}
		if q.cur.facts.Bytes == p.Limit {
			q.status |= Truncated
			q.closed = true
			return
		}
		if !q.carry {
			q.high, q.carry = byte(v<<4), true
			return
		}
		q.cur.put(p.Lexicon, q.high|byte(v))
		q.carry = false
		q.end = at + 1
		return
	}
	if at >= p.Search {
		return
	}
	v := ASCIIHexValue(b)
	prev := w.prev
	w.prev = v >= 0
	if w.count != 0 && !w.high && p.Spaces[b>>6]&(1<<(b&63)) != 0 {
		w.spaced = true
		return
	}
	want := p.Prefix[w.count]
	if !w.high {
		if w.count == 0 {
			if prev || v != int(want>>4) {
				return
			}
			w.start = at
			w.spaced = false
		}
		if v == int(want>>4) {
			w.high = true
			return
		}
		w.count = 0
		if !prev && v == int(p.Prefix[0]>>4) {
			w.start = at
			w.high = true
			w.spaced = false
		}
		return
	}
	w.high = false
	if v != int(want&15) {
		w.count = 0
		return
	}
	w.count++
	if int(w.count) == len(p.Prefix) {
		w.matched = r.octetLane(i)
		*w.matched = octetBody{cur: p.seed, end: at + 1}
	}
}

func (a FlowActions) Octets(tr TrackKind, view int) (OctetSeriesFacts, bool) {
	if a.Status() != 0 || a.state.partitioned || tr > TrackDecoded || view < 0 {
		return OctetSeriesFacts{}, false
	}
	a.state.ensureLanguage(tr, view)
	r := a.state.lang[tr]
	if r == nil || !r.closed || view >= len(r.cells) || r.plan.octets == nil || r.plan.octets.Views&(1<<view) == 0 {
		return OctetSeriesFacts{}, false
	}
	for r.active&(1<<view) == 0 {
		view = r.plan.nodes[view].Parent
	}
	z := &r.cells[view].octet
	q := z.matched
	if q == nil {
		return OctetSeriesFacts{}, true
	}
	st := q.status
	if q.carry {
		st |= Partial
	}
	return OctetSeriesFacts{Start: z.start, End: q.end, Gaps: z.spaced, Status: st, Tail: q.classes, Decoded: q.cur.facts}, true
}
