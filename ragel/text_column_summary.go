package ragel

// TextColumnSummary is the detached result of a text subscription.
// Completion, source alphabet, and optional sketch have separate validity.
type TextColumnSummary struct {
	RawBytes, Bytes         int
	Mask, Source            [4]uint64
	Words, Forms, WireForms uint64
	Classes                 Class
	Pairs                   byte
	Status                  GrammarStatus
	Complete, SourceKnown   bool
}

func (r *TextReader) Summary() TextColumnSummary {
	if r == nil {
		return TextColumnSummary{Status: Invalid}
	}
	if !r.done {
		return TextColumnSummary{Status: r.status | Pending}
	}
	x := TextColumnSummary{RawBytes: r.RawBytes, Bytes: r.Bytes, Mask: r.Mask, Words: r.Words,
		Forms: r.Forms, WireForms: r.WireForms, Classes: r.Classes, Pairs: r.Pairs, Status: r.status, Complete: r.status == 0}
	if r.wire.view.plan == nil {
		x.Source, x.SourceKnown = r.Mask, r.status&Overflow == 0
	} else {
		x.Source, x.SourceKnown = r.SourceAlphabet()
	}
	return x
}

// TextColumnResult retains the measured scalar and emitted view, with
// no handle capable of advancing the reader or obtaining its spelling.
type TextColumnResult struct {
	TextColumnSummary
	Raw                  ColumnFacts
	Sketch               [12]int16
	HasColumn, HasSketch bool
}

func (r *TextReader) ColumnResult() TextColumnResult {
	v := TextColumnResult{TextColumnSummary: r.Summary()}
	if v.Complete {
		v.Raw, v.HasColumn = r.Column()
		v.Sketch, v.HasSketch = r.ViewSketch()
	}
	return v
}

// Reset drops both the raw and any forked sketch state before this
// workspace is bound to another text reader.
func (c *ColumnReader) Reset() { *c = ColumnReader{} }
