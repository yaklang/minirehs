package ragel

// PathBatch retains a bounded number of resolved segments and one live
// cursor. Next resumes at the first unconsumed path byte.
type PathBatch struct {
	reader      PathReader
	dirs        [4]PathSegment
	read, count int
}

func (p *PathBatch) Reset(plan *PathPlan) error {
	if err := p.reader.Reset(plan, 0); err != nil {
		return err
	}
	p.read, p.count = 0, 0
	return nil
}

// Facts includes the consumed prefix, which can lead event delivery. It is
// complete after the last segment or an empty path has been delivered.
func (p *PathBatch) Facts() PathFacts { return p.reader.Facts() }

// stage advances the live cursor and reports when the directory batch
// is full. Each directory is delivered before its slot can be reused.
func (p *PathBatch) stage(c byte) bool {
	if p.count == len(p.dirs) || p.reader.plan == nil {
		return true
	}
	if p.reader.put(c, &p.dirs[p.count]) {
		p.count++
		return p.count == len(p.dirs)
	}
	return false
}

// Next yields one segment. More has the same meaning as in PathReader.Next.
// The suffix starts at the next unread byte, even if the last directory
// already consumed the first byte of the following segment.
func (p *PathBatch) Next(path []byte, out *PathSegment) (bool, error) {
	if out == nil || p.reader.done || p.reader.plan == nil {
		return false, errGrammarLifecycle
	}
	n := p.reader.facts.Bytes
	if n > len(path) {
		return false, errGrammarOffset
	}
	if p.read == p.count && n < len(path) {
		p.read, p.count = 0, 0
		for _, c := range path[n:] {
			if p.stage(c) {
				break
			}
		}
		n = p.reader.facts.Bytes
	}
	if p.read < p.count {
		*out = p.dirs[p.read]
		p.read++
		return true, nil
	}
	_, ok, err := p.reader.Next(path[n:], true, out)
	return ok, err
}
