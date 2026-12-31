package ragel

import "bytes"

// HostIdentity is a bounded comparison key. No input slice or host spelling
// accessor is retained. Qualified authorities can be compared exactly,
// independently of offsets and without treating an equal hash as proof.
type HostIdentity struct {
	facts HostFacts
	name  [253]byte
}
type hostKeyReader struct {
	host HostReader
	key  HostIdentity
}

func (r *hostKeyReader) put(b byte) {
	i := r.host.n
	if i < len(r.key.name) {
		if b >= 'A' && b <= 'Z' {
			r.key.name[i] = b + ('a' - 'A')
		} else {
			r.key.name[i] = b
		}
	}
	r.host.push(b)
}
func (r *hostKeyReader) finish() HostIdentity {
	r.key.facts = r.host.Finish()
	return r.key
}
func (p *HostPlan) Identity(value []byte) HostIdentity {
	if p == nil || len(value) == 0 {
		return HostIdentity{}
	}
	r := hostKeyReader{host: p.Start()}
	for _, b := range value {
		r.put(b)
	}
	return r.finish()
}
func (h *HostIdentity) Qualified() bool {
	if h == nil {
		return false
	}
	f := &h.facts
	return f.Qualified && f.LDHName && f.AlphaFinal && !f.Rooted && (f.Colon < 0 || f.DecimalPort) && f.NameEnd <= len(h.name) && f.Prev >= 0 && f.Prev < f.NameEnd
}
func (h *HostIdentity) EqualName(other *HostIdentity) bool {
	return h.Qualified() && other.Qualified() && bytes.Equal(h.name[:h.facts.NameEnd], other.name[:other.facts.NameEnd])
}
func (h *HostIdentity) SameFinalPair(other *HostIdentity) bool {
	return h.Qualified() && other.Qualified() && bytes.Equal(h.name[h.facts.Prev:h.facts.NameEnd], other.name[other.facts.Prev:other.facts.NameEnd])
}

// HostColumns connects up to two captured names to the same authority
// plan. Commit copies only the final, complete comparisons.
type HostColumns struct {
	Plan  *HostPlan
	Spans []int
}
