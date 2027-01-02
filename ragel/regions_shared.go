package ragel

import (
	"bytes"
	"encoding/binary"
	"math/bits"
)

// ReuseEqualRegions permits equal inputs in this message to share a completed
// scan. Call immediately after Begin. All submitted bytes must remain
// immutable through Finish or Close, including after a visit or Flush.
// Use only with deterministic rules without external side effects and
// visitors that read the scratch and its substates without modifying them.
// Every accepted region still consumes its own budget and gets a visit in
// order with its original bytes. Sharing is incompatible with syntax plans.
func (s *RegionScanner) ReuseEqualRegions() bool {
	return !s.syntax.active() && s.ReuseUnobservedRegions()
}

// ReuseUnobservedRegions has the same input lifetime and read-only
// requirements as ReuseEqualRegions, but permits a syntax plan. The plan
// still runs for every index in order. A batch with any selected grammar
// uses independent lanes and invalidates earlier shared results.
func (s *RegionScanner) ReuseUnobservedRegions() bool {
	if !s.active() || s.stats.Seen != 0 {
		return false
	}
	s.shared.enabled = true
	return true
}

// The original eight scratches are the only storage for scan results.
// A bucket can become stale when a lane is replaced. It is only a hint.
type regionSharing struct {
	epochs   [8]int
	buckets  [64]uint8
	data     [8][]byte
	modes    [8]regionMode
	roles    [8]FieldRole
	policies [8]FastScalarPolicy
	enabled  bool
	dirty    bool
}

func regionBucket(d []byte) uint8 {
	n := len(d)
	if n >= 8 {
		h := binary.LittleEndian.Uint64(d) ^ bits.RotateLeft64(binary.LittleEndian.Uint64(d[n-8:]), 23)
		return uint8((h ^ uint64(n)) * 0x9e3779b97f4a7c15 >> 58)
	}
	return (d[0]*29 ^ d[n/2]*17 ^ d[n-1]*13 ^ uint8(n)) & 63
}

func (s *RegionScanner) scanShared(out []*Scratch) error {
	m := &s.shared
	data := s.data[:s.pending]
	syntax := s.syntax.active()
	for i, d := range data {
		if len(d) == 0 || len(d) > regionDecodeMin ||
			syntax && out[i].rawTrack.grammar != nil && out[i].rawTrack.grammar.opts.Languages != 0 {
			// Preserve the order chosen for long fields and the lane
			// configured by selectSyntax. Any saved lane may be replaced.
			if m.dirty {
				*m = regionSharing{enabled: true}
			}
			for j, lane := range out {
				lane.reduction.begin(s.reductionFor(j), len(data[j]))
			}
			return s.program.scanStreamBatchWS(data, s.ctx, s.opts, out, s.decoding, s.ensureExecWS())
		}
	}

	// Reserve all live matches before assigning misses. A later field
	// might still need lane zero even if the first field is new.
	// References 1..8 denote existing lanes, 9..16 denote an earlier
	// input of this batch. A larger number carries the bucket of a
	// new scan, so assigning its lane never has to hash the input again.
	const miss = 17
	var ref [8]uint8
	duplicate := false
	free := uint8(0xff)
	for i, d := range data {
		mode := s.decoding.at(i)
		role := s.roles[i]
		pol := s.fastPolicies[i]
		key := regionBucket(d) ^ (s.reductionFor(i).bucketSalt() & 63)
		id := m.buckets[key]
		if id > 8 {
			j := int(id) - 9
			if mode == s.decoding.at(j) && role == s.roles[j] && pol == s.fastPolicies[j] && s.reductionFor(i) == s.reductionFor(j) && bytes.Equal(d, data[j]) {
				ref[i] = id
				duplicate = true
				continue
			}
		} else if id != 0 && mode == m.modes[id-1] && role == m.roles[id-1] && pol == m.policies[id-1] && s.reductionFor(i) == s.lanes[id-1].reduction.key && bytes.Equal(d, m.data[id-1]) {
			ref[i] = id
			duplicate = true
			free &^= 1 << (id - 1)
			continue
		}
		ref[i] = miss + key
		m.buckets[key] = uint8(i + 9)
		m.dirty = true
	}

	// Keep the submitted batch in place when it contains no repeats.
	// A run of distinct values says nothing about later collections.
	// Only the current eight unobserved lanes remain eligible.
	if !duplicate {
		for i, d := range data {
			m.data[i], m.modes[i], m.roles[i], m.policies[i] = d, s.decoding.at(i), s.roles[i], s.fastPolicies[i]
			m.epochs[i] = s.stats.Scanned + i + 1
			m.buckets[ref[i]-miss] = uint8(i + 1)
		}
		for j, lane := range out {
			lane.reduction.begin(s.reductionFor(j), len(data[j]))
		}
		return s.program.scanStreamBatchWS(data, s.ctx, s.opts, out, s.decoding, s.ensureExecWS())
	}

	var inputs [8][]byte
	var lanes [8]*Scratch
	var modes regionModes
	n := 0
	for i, d := range data {
		switch id := ref[i]; {
		case id >= miss:
			k := bits.TrailingZeros8(free)
			free &= free - 1
			mode := s.decoding.at(i)
			role := s.roles[i]
			pol := s.fastPolicies[i]
			m.data[k], m.modes[k], m.roles[k], m.policies[k] = d, mode, role, pol
			m.epochs[k] = s.stats.Scanned + i + 1
			m.buckets[id-miss] = uint8(k + 1)
			m.dirty = true
			sc := s.lanes[k]
			sc.fieldRole = role
			sc.roleSkipSubs = s.roleSkipFor(role)
			sc.positionRequest = s.positions()
			sc.fastPolicy = pol
			sc.reduction.begin(s.reductionFor(i), len(d))
			out[i] = sc
			inputs[n], lanes[n] = d, sc
			modes |= regionModes(mode) << (n * 8)
			n++
		case id <= 8:
			out[i] = s.lanes[id-1]
		default:
			out[i] = out[id-9]
		}
	}
	if n == 0 {
		return nil
	}
	return s.program.scanStreamBatchWS(inputs[:n], s.ctx, s.opts, lanes[:n], modes, s.ensureExecWS())
}
