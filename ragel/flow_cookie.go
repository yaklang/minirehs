package ragel

import "errors"

// FlowCookies subscribes to the request Cookie productions. The optional
// exact-name ledger is request-local across physical Cookie lines. Its
// bounded storage is never used for values or returned to a consumer.
type FlowCookies struct {
	Grammar      *CookieGrammar
	MaxNameBytes int
	ExtraForms   bool
}

const flowCookieStorage = 4096

func (s FlowCookies) validate() error {
	if s.Grammar == nil {
		if s != (FlowCookies{}) {
			return errors.New("ragel: Cookie options require a grammar")
		}
		return nil
	}
	if s.Grammar.fields == nil || s.MaxNameBytes < 0 || s.MaxNameBytes > flowCookieStorage || s.ExtraForms && s.Grammar.extra == nil {
		return errors.New("ragel: invalid Cookie field subscription")
	}
	return nil
}

// Cookie returns one detached pair event on the final component only.
// Start, Equal and End are absolute, except that Equal is -1 for bare
// fragments. Subspans remain relative to the beginning of the pair.
func (o FlowOutput) Cookie() (CookieEvent, bool) {
	if o.field == nil || o.field.cookie == nil {
		return CookieEvent{}, false
	}
	return *o.field.cookie, true
}

type cookieFlow struct {
	reader     CookieReader
	names      CookieNameStore
	arena      [flowCookieStorage]byte
	base, high int
	output     CookieEvent
}

func (s *cookieFlow) release() {
	if s.high != 0 {
		clear(s.arena[:s.high])
		s.high = 0
	}
	s.names.Reset(nil)
	s.reader.names = nil
}

func (s *cookieFlow) reset(c FlowCookies) {
	if s.names.space != nil {
		s.release()
	}
	s.reader.grammar = c.Grammar
	if c.Grammar == nil {
		return
	}
	n := c.MaxNameBytes
	if n == 0 {
		n = flowCookieStorage
	}
	s.names.Reset(s.arena[:n])
	s.reader.names = &s.names
	s.reader.headStart = 0
	if c.Grammar.compact == nil {
		s.reader.headStart = 1
	}
}

func (s *cookieFlow) begin(pos int, afterSeparator, extra bool) {
	s.base = pos
	s.reader.afterSeparator = afterSeparator
	s.reader.beginPair(0, extra)
}

func (s *cookieFlow) accept(c byte, pos int) {
	i := pos - s.base
	r := &s.reader
	if r.pair.event.Equal < 0 && c != '=' && i < len(s.names.space)-s.names.used {
		s.high = max(s.high, s.names.used+i+1)
	}
	r.acceptPairByte(c, i, cookieSpace(c), nil, nil)
}

func (s *cookieFlow) end(untrimmed bool) *CookieEvent {
	e := &s.output
	r := &s.reader
	stop := r.pair.event.End
	if untrimmed {
		stop++
	}
	var spelling []byte
	if r.pair.event.Equal < 0 && stop <= len(s.names.space)-s.names.used {
		spelling = s.names.space[s.names.used : s.names.used+stop]
	}
	r.complete(stop, e, spelling)
	e.Start += s.base
	if e.Equal >= 0 {
		e.Equal += s.base
	}
	e.End += s.base
	return e
}
