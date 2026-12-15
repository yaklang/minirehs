package ragel

// Runs 0..63 stay inline. Additional pages have the same size, and
// retain the accumulated raw offset before their first substitution.
// A RawRange lookup never needs to walk more than one page of runs.
type fieldEditPages [MaxFieldEditRuns/MaxSyntaxEdits - 1]*fieldEditPage

type fieldEditPage struct {
	delta uint32
	runs  [MaxSyntaxEdits]syntaxEdit
}

func (p *FieldSyntax) writablePage(j int) *fieldEditPage {
	if p.extra == nil {
		p.extra = new(fieldEditPages)
	}
	if p.extra[j] == nil {
		p.extra[j] = new(fieldEditPage)
	}
	return p.extra[j]
}

// A shared percent prefix may fork even after filling multiple pages.
// The last run on either branch is still mutable. Never copy ownership
// of borrowed pages into a second decoder that can reset independently.
func (p *FieldSyntax) copyFrom(src *FieldSyntax) {
	p.Summary, p.Encoding, p.ErrorAt = src.Summary, src.Encoding, src.ErrorAt
	p.Changes, p.Mapped, p.MapLimited = src.Changes, src.Mapped, src.MapLimited
	p.count, p.limit = src.count, src.limit
	// The common case needs only a few edits. Stale entries remain
	// unreachable until initialized by the destination decoder.
	copy(p.edits[:], src.edits[:min(int(src.count), MaxSyntaxEdits)])
	for i := 0; (i+1)*MaxSyntaxEdits < int(src.count); i++ {
		*p.writablePage(i) = *src.extra[i]
	}
}

func (p *FieldSyntax) appendMapped(e syntaxEdit) {
	j := int(p.count)/MaxSyntaxEdits - 1
	k := int(p.count) % MaxSyntaxEdits
	page := p.writablePage(j)
	if k == 0 {
		// The preceding page can no longer extend a run. Cache its
		// contribution now, once per page and only on overflow.
		before := p.edits[:]
		page.delta = 0
		if j > 0 {
			prev := p.extra[j-1]
			before = prev.runs[:]
			page.delta = prev.delta
		}
		for _, run := range before {
			page.delta += run.count * (uint32(run.in) - uint32(run.out))
		}
	}
	page.runs[k] = e
}

func (p *FieldSyntax) mappingPage(pos uint32) ([]syntaxEdit, uint32) {
	// Find the last page whose first edit starts no later than pos.
	// In a gap, the preceding page accounts for exactly the right delta.
	lo, hi := 0, (int(p.count)-1)/MaxSyntaxEdits
	for lo < hi {
		mid := (lo + hi) / 2
		if p.extra[mid].runs[0].start <= pos {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return p.edits[:], 0
	}
	page := p.extra[lo-1]
	n := min(MaxSyntaxEdits, int(p.count)-lo*MaxSyntaxEdits)
	return page.runs[:n], page.delta
}
