package ragel

import "errors"

// RunSpec describes an optional projection of repeated bytes. A run of
// Trigger or more enables the projection for *all* eligible runs, including
// ones already seen. Excluded bytes still contribute to the distribution.
// Zero Keep selects a presence-only plan.
type RunSpec struct {
	Trigger, Keep    int
	Exclude          string
	MaxGaps, MaxView int
}

type RunPlan struct {
	threshold, keep, maxGaps, maxView int
	skip                              [256]bool
}

func CompileRuns(s RunSpec) (*RunPlan, error) {
	if s.Trigger < 2 || s.Keep < 0 || s.Keep >= s.Trigger || (s.Keep != 0 && (s.MaxGaps < 1 || s.MaxView < s.Keep)) {
		return nil, errors.New("ragel: invalid repeat bounds")
	}
	p := &RunPlan{threshold: s.Trigger, keep: s.Keep, maxGaps: s.MaxGaps, maxView: s.MaxView}
	for i := 0; i < len(s.Exclude); i++ {
		p.skip[s.Exclude[i]] = true
	}
	return p, nil
}

// RunCursor counts the source alphabet and tentatively records only
// deleted intervals. Feed does not retain input or revisit previous chunks.
type RunCursor struct {
	plan                  *RunPlan
	counts                frequencyTable
	at, start, deleted    int
	last                  byte
	hit, overflow, closed bool
	gaps                  []runGap
}

type runGap struct {
	end  int // first view boundary after the retained portion
	skip int // cumulative number of omitted source bytes at end
}

func (c *RunCursor) Reset(p *RunPlan) {
	*c = RunCursor{plan: p, gaps: c.gaps[:0]}
}

func (c *RunCursor) Feed(src []byte) {
	if len(src) == 0 || c.plan == nil || c.closed {
		return
	}
	if c.at == 0 {
		c.last = src[0]
		src = src[1:]
		c.at++
	}
	last, off := c.last, c.at
	for i, b := range src {
		if b != last {
			c.closeRun(last, off+i)
			last = b
		}
	}
	c.last, c.at = last, off+len(src)
}

func (c *RunCursor) closeRun(b byte, end int) {
	p := c.plan
	n := end - c.start
	c.start = end
	c.counts[b] += n
	if n <= p.keep || p.skip[b] {
		return
	}
	c.hit = c.hit || n >= p.threshold
	if p.keep == 0 || c.overflow {
		return
	}
	c.deleted += n - p.keep
	if len(c.gaps) >= p.maxGaps || end-c.deleted > p.maxView {
		c.overflow = true
		return
	}
	c.gaps = append(c.gaps, runGap{end - c.deleted, c.deleted})
}

// RunResult is a detached summary. The sparse source map is borrowed until
// cursor reset. Overflow declines the entire transform. Source statistics
// remain exact and no partial transformed spelling is published.
type RunResult struct {
	Width, ViewWidth  int
	Entropy           float64
	Matched, Overflow bool
	gaps              []runGap
}

// Finish closes the cursor. Subsequent feeds are ignored until Reset.
func (c *RunCursor) Finish() RunResult {
	c.closed = true
	if c.plan == nil || c.at == 0 {
		return RunResult{}
	}
	if c.start < c.at {
		c.closeRun(c.last, c.at)
	}
	r := RunResult{Width: c.at, ViewWidth: c.at, Matched: c.hit, Entropy: c.counts.entropy(c.at)}
	if c.hit && c.plan.keep != 0 {
		if c.overflow || c.at-c.deleted > c.plan.maxView {
			r.Overflow = true
			return r
		}
		r.ViewWidth -= c.deleted
		r.gaps = c.gaps
	}
	return r
}

// SourceOffset translates a half-open boundary. At a gap the preceding
// retained byte represents the whole omitted suffix, including at EOF.
func (r RunResult) SourceOffset(offset int) int {
	if offset <= 0 {
		return 0
	}
	if offset >= r.ViewWidth {
		return r.Width
	}
	lo, hi := 0, len(r.gaps)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if r.gaps[mid].end <= offset {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return offset
	}
	return offset + r.gaps[lo-1].skip
}

// View makes one bounded copy of retained intervals. For a disabled or
// declined transform it borrows the unmodified source. Supply the exact
// bytes previously fed to the cursor.
func (r RunResult) View(src []byte) []byte {
	if len(src) != r.Width {
		return nil
	}
	if len(r.gaps) == 0 {
		return src
	}
	dst := make([]byte, r.ViewWidth)
	last, skip := 0, 0
	for _, g := range r.gaps {
		copy(dst[last:g.end], src[last+skip:g.end+skip])
		last, skip = g.end, g.skip
	}
	copy(dst[last:], src[last+skip:])
	return dst
}

// Contains is the presence-only form for an independent, bounded window.
func (p *RunPlan) Contains(src []byte) bool {
	if p == nil || len(src) < p.threshold {
		return false
	}
	n := 1
	last := src[0]
	for _, b := range src[1:] {
		if b != last {
			last = b
			n = 1
			continue
		}
		n++
		if n == p.threshold && !p.skip[b] {
			return true
		}
	}
	return false
}
