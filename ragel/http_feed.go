package ragel

// httpFeed observes the consumed wire bytes of one physical HTTP head,
// including OWS, malformed lines and terminators. Positions are absolute.
// Body bytes, chunk framing and trailers belong to later HTTPReader events.
//
// The HeaderEvent is borrowed read-only until headerByte returns. Start is
// the line origin. Delimiter is -1 before the first colon. On that colon
// HeaderIdentity and Delimiter are final for the line (ID zero is unknown).
// All other facts, including trimming, validity and recovery, are provisional
// until Next publishes the event. A subscriber must not re-enter the reader.
type httpFeed interface {
	startByte(pos int, c byte)
	headerByte(pos int, c byte, e *HeaderEvent)
}

// Bind the borrowed address here, not inside HeaderReader.next. Passing
// the cursor's own &field directly to an interface there would heap-escape
// even ordinary, unsubscribed stack readers.
type httpFeedBinding struct {
	fields bool // field consumers already own the baseline vocabulary
	sink   httpFeed
	event  *HeaderEvent
}

// bindFeed is called after a successful Reset and before the first Next.
// The reader must stay at the same address while bound. Reset drops the
// binding. No line or value is retained or replayed for this subscription.
func (r *HTTPReader) bindFeed(w httpFeed) {
	r.feed = httpFeedBinding{sink: w}
	if w != nil {
		r.feed.event = &r.fields.line.field.HeaderEvent
	}
}
