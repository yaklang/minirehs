package ragel

import "errors"

const (
	// A wider limit than the usual 70-byte MIME boundary permits
	// deployments to describe their own import grammar.
	MaxMultipartBoundary = 1024
	MaxMultipartFold     = 512
)

// MultipartField selects a projection by the role of a valid part
// header. Tokens are complete ASCII-insensitive values (one-based).
// No projection is activated for undeclared names.
type MultipartField struct {
	Role       Role
	Parameters *MIMEPlan
	Media      *MediaPlan
	Tokens     []string
}

type MultipartSpec struct {
	// Bindings optionally observes physical lines on the same input cursor,
	// independent of delimiter recovery, view count, and part selection.
	Bindings                                        *LineBindingPlan
	Headers                                         *PropertyPlan
	Fields                                          []MultipartField
	MaxBoundary, MaxParts, MaxHeaders, MaxFoldBytes int
	// RecoverOpening allows the first physical line to supply a missing
	// or mismatched delimiter only when the following field has a known
	// name. Inspection is bounded by the first 1024 wire bytes.
	RecoverOpening bool
	// RecordSeparators selects the import grammar: prefer CRLF CRLF
	// over LF LF, requiring a line before the blank line. Fields past
	// a tentative LF separator have Pending status. Use them only when
	// the final MultipartPart commits them with AcceptPending. Data
	// offsets in this mode may be delayed to part end.
	RecordSeparators bool
}

type multipartFieldPlan struct {
	params *MIMEPlan
	media  *MediaPlan
	tokens *FieldKeyPlan
}

type MultipartPlan struct {
	bindings                                   *LineBindingPlan
	headers                                    *PropertyPlan
	fields                                     []multipartFieldPlan
	maxBoundary, maxParts, maxHeaders, maxFold int
	recordSeparators                           bool
	recoverOpening                             bool
}

// CompileMultipartPlan compiles a reusable plan, not a message-specific
// boundary. Zero limits select 1024 boundary bytes, 256 parts, 256
// logical headers per part and 512 bytes per unfolded header. Nil
// Headers selects boundary-only framing.
func CompileMultipartPlan(s MultipartSpec) (*MultipartPlan, error) {
	if s.Bindings != nil && s.Bindings.literals == nil {
		return nil, errors.New("ragel: uninitialized line subscription")
	}
	if s.MaxBoundary < 0 || s.MaxBoundary > MaxMultipartBoundary || s.MaxParts < 0 || s.MaxHeaders < 0 || s.MaxFoldBytes < 0 || s.MaxFoldBytes > MaxMultipartFold {
		return nil, errors.New("ragel: invalid multipart budget")
	}
	if s.MaxBoundary == 0 {
		s.MaxBoundary = MaxMultipartBoundary
	}
	if s.MaxParts == 0 {
		s.MaxParts = 256
	}
	if s.MaxHeaders == 0 {
		s.MaxHeaders = 256
	}
	if s.MaxFoldBytes == 0 {
		s.MaxFoldBytes = MaxMultipartFold
	}
	p := &MultipartPlan{
		bindings: s.Bindings, headers: s.Headers, maxBoundary: s.MaxBoundary, maxParts: s.MaxParts,
		maxHeaders: s.MaxHeaders, maxFold: s.MaxFoldBytes,
		recoverOpening: s.RecoverOpening, recordSeparators: s.RecordSeparators,
	}
	if s.Headers == nil {
		if s.RecoverOpening || s.RecordSeparators || len(s.Fields) != 0 {
			return nil, errors.New("ragel: missing multipart header plan")
		}
		return p, nil
	}
	p.fields = make([]multipartFieldPlan, len(s.Headers.fields))
	for _, field := range s.Fields {
		item := multipartFieldPlan{params: field.Parameters, media: field.Media}
		if len(field.Tokens) > 0 {
			var err error
			item.tokens, err = CompileFieldKeyPlan(0, field.Tokens)
			if err != nil {
				return nil, err
			}
		}
		if item == (multipartFieldPlan{}) {
			return nil, errors.New("ragel: empty multipart projection")
		}
		found := false
		for i := 1; i < len(p.fields); i++ {
			if s.Headers.fields[i].Role != field.Role {
				continue
			}
			if p.fields[i] != (multipartFieldPlan{}) {
				return nil, errors.New("ragel: duplicate multipart role")
			}
			found = true
			p.fields[i] = item
		}
		if !found {
			return nil, errors.New("ragel: unknown multipart role")
		}
	}
	return p, nil
}

// MultipartScope distinguishes declared boundary views and sibling
// parts. View zero is primary. Part is zero-based in that view.
type MultipartScope struct {
	View, Part int
}

// MultipartHeader describes a logical field. PropertyEvent positions
// address the original wire. Value also supplies the logical offsets
// from the start of the field (including its name). Unfolded is nonnil
// only for a derived value and is borrowed until the callback returns.
// Media and Parameters, when selected, also use absolute wire positions.
type MultipartHeader struct {
	MultipartScope
	PropertyEvent
	Value      GrammarSpan
	Unfolded   []byte
	Folded     bool
	Parameters MIMEFacts
	Media      MediaFacts
	Token      uint16
}

// MultipartParameter is emitted before its parent MultipartHeader.
// All MIMEParameter positions address the original wire. Value.Start/End
// address the logical header from its first byte. If Unfolded is nonnil
// it supplies this value only and must be consumed within the callback.
type MultipartParameter struct {
	MultipartScope
	MIMEParameter
	HeaderStart int
	HeaderID    uint16
	Value       GrammarSpan
	Unfolded    []byte
}

// MultipartPart excludes both boundary lines and their preceding CRLF.
// BodyStart equals End for missing and empty bodies. Check HasBody to
// distinguish them. BoundaryStart:Next is the following delimiter line,
// or an empty interval at EOF. Closed denotes a closing delimiter.
type MultipartPart struct {
	// A noncanonical blank line occurred before the chosen separator.
	// AcceptPending commits tentative header and parameter events.
	RecoveredSeparator, AcceptPending bool
	MultipartScope
	Start, End, BodyStart, BoundaryStart, Next int
	Headers                                    int
	HasBody, Closed, Truncated                 bool
	Status                                     GrammarStatus
}

// MultipartFacts summarizes one view. End includes any epilogue.
// First and CloseEnd are meaningful only when Opened and Closed hold.
type MultipartFacts struct {
	Start, End, First, CloseEnd      int
	Parts, Headers                   int
	Opened, Closed, RecoveredOpening bool
	PartsLimited, HeadersLimited     bool
	Status                           GrammarStatus
}

// MultipartSink selects synchronous events. A nil callback suppresses
// that event. Data commits absolute wire spans as delimiters are ruled
// out, subject to RecordSeparators. Its Start/End are relative to the part body. The reader
// retains no source slices. Do not reenter the reader from a callback.
type MultipartSink struct {
	Binding func(LineBinding)
	// Admit optionally applies a caller's remaining part budget. A
	// rejected part is framed without activating any field projections.
	// Its presence counts toward Parts and sets PartsLimited/Overflow.
	Admit     func(MultipartScope) bool
	Parameter func(MultipartParameter)
	Header    func(MultipartHeader)
	Data      func(MultipartScope, GrammarSpan)
	Part      func(MultipartPart)
}
