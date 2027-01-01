package ragel

import (
	"cmp"
	"errors"
	"math"
	"slices"
)

// RegionSelection keeps the highest scoring MinK regions and any additional
// regions scoring at least ExpandAt, up to MaxK. Zero MaxK removes the cap.
// Scores are non-negative, so setting only MaxK gives a fixed top K and
// the zero value retains every candidate.
type RegionSelection struct {
	MinK, MaxK int
	ExpandAt   float32
}

// RegionRank identifies a retained feature slot. Equal scores are
// reported in ascending Index order.
type RegionRank struct {
	Index, Slot int
	Score       float32
}

// RegionTopK ranks without moving the caller's feature vectors. The zero
// value is ready to use. Reset and reuse it across messages. Heap storage
// grows with the observed selections, never with the configured limit.
type RegionTopK struct {
	config    RegionSelection
	heap      []RegionRank // worst first until Finish
	priority  []uint32     // by feature slot, lazy, with one temporary slot
	done      bool
	discarded int
	peak      float32
}

func validRegionScore(v float32) bool { return v >= 0 && v <= math.MaxFloat32 }

// Reset starts a new selection. Invalid limits leave the old state intact.
func (r *RegionTopK) Reset(c RegionSelection) error {
	if c.MinK < 0 || c.MaxK < 0 || c.MaxK > 0 && c.MinK > c.MaxK || !validRegionScore(c.ExpandAt) {
		return errors.New("ragel: invalid region selection")
	}
	*r = RegionTopK{config: c, heap: r.heap[:0], priority: r.priority[:0]}
	return nil
}

func (r *RegionTopK) better(a, b RegionRank) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if len(r.priority) != 0 {
		x, y := r.priority[a.Slot], r.priority[b.Slot]
		if x != y {
			return x > y
		}
	}
	return a.Index < b.Index
}

func (r *RegionTopK) drop(v float32) {
	r.discarded++
	if v > r.peak {
		r.peak = v
	}
}

// Offer accepts a unique region index and a non-negative, finite score.
// Invalid scores are conservatively ranked highest. If kept, overwrite
// the returned slot with the candidate's features. That slot may be reused
// on a subsequent eviction. Offer must not be called after Finish.
func (r *RegionTopK) Offer(index int, score float32) (slot int, kept bool) {
	if r.done {
		panic("ragel: Offer after Finish")
	}
	if !validRegionScore(score) {
		score = math.MaxFloat32
	}
	if len(r.priority) != 0 {
		return r.offerPriority(index, score, 0)
	}
	n := len(r.heap)
	c := r.config
	full := c.MaxK > 0 && n >= c.MaxK
	if n > 0 {
		top := r.heap[0]
		if full || n >= c.MinK && (score < c.ExpandAt || top.Score < c.ExpandAt) {
			if score < top.Score || score == top.Score && index >= top.Index {
				r.discarded++
				if score > r.peak {
					r.peak = score
				}
				return -1, false
			}
			r.discarded++
			if top.Score > r.peak {
				r.peak = top.Score
			}
			item := RegionRank{Index: index, Score: score, Slot: top.Slot}
			heap := r.heap
			i := 0
			for child := 1; child < n; child = i*2 + 1 {
				if child+1 < n {
					a, b := heap[child], heap[child+1]
					if a.Score > b.Score || a.Score == b.Score && a.Index < b.Index {
						child++
					}
				}
				ch := heap[child]
				if !(score > ch.Score || score == ch.Score && index < ch.Index) {
					break
				}
				heap[i] = ch
				i = child
			}
			heap[i] = item
			return item.Slot, true
		}
	} else if n >= c.MinK && score < c.ExpandAt {
		r.discarded++
		if score > r.peak {
			r.peak = score
		}
		return -1, false
	}
	item := RegionRank{Index: index, Score: score, Slot: n}
	r.heap = append(r.heap, item)
	heap := r.heap
	i := n
	for i > 0 {
		parent := (i - 1) >> 1
		p := heap[parent]
		if !(p.Score > score || p.Score == score && p.Index < index) {
			break
		}
		heap[i] = p
		i = parent
	}
	heap[i] = item
	return n, true
}

// OfferWithPriority is like Offer, with a larger priority winning only
// exact score ties at the selection boundary. Offer uses priority zero.
// Priority determines membership only. It never changes the expansion
// rule, the order among retained peers or the peak in Discarded.
// Storage for priorities is allocated on the first nonzero priority and
// reused across resets. Supplying only zero priorities needs no storage.
func (r *RegionTopK) OfferWithPriority(index int, score float32, priority uint32) (slot int, kept bool) {
	if priority == 0 && len(r.priority) == 0 {
		return r.Offer(index, score)
	}
	if r.done {
		panic("ragel: Offer after Finish")
	}
	if !validRegionScore(score) {
		score = math.MaxFloat32
	}
	return r.offerPriority(index, score, priority)
}

func (r *RegionTopK) offerPriority(index int, score float32, priority uint32) (slot int, kept bool) {
	n := len(r.heap)
	item := RegionRank{Index: index, Score: score, Slot: n}
	if priority != 0 || len(r.priority) != 0 {
		// The new candidate needs a distinct key during the first
		// comparison. On rejection the temporary slot is reused.
		if old := len(r.priority); n >= old {
			r.priority = slices.Grow(r.priority, n+1-old)[:n+1]
			// On first use earlier offers have implicit priority zero,
			// even if a previous request left values in the backing array.
			clear(r.priority[old:n])
		}
		r.priority[n] = priority
	}
	c := r.config
	// Below threshold only the best MinK need to be kept. Once a
	// higher-scoring item arrives it can evict the last filler directly.
	full := c.MaxK > 0 && n >= c.MaxK
	underThreshold := score < c.ExpandAt || (n > 0 && r.heap[0].Score < c.ExpandAt)
	if full || (n >= c.MinK && underThreshold) {
		if n == 0 || !r.better(item, r.heap[0]) {
			r.drop(score)
			return -1, false
		}
		r.drop(r.heap[0].Score)
		item.Slot = r.heap[0].Slot
		if len(r.priority) != 0 {
			r.priority[item.Slot] = priority
		}
		i := 0
		for child := 1; child < n; child = i*2 + 1 {
			if child+1 < n && r.better(r.heap[child], r.heap[child+1]) {
				child++
			}
			if !r.better(item, r.heap[child]) {
				break
			}
			r.heap[i] = r.heap[child]
			i = child
		}
		r.heap[i] = item
	} else {
		r.heap = append(r.heap, item)
		i := n
		for i > 0 {
			parent := (i - 1) / 2
			if !r.better(r.heap[parent], item) {
				break
			}
			r.heap[i] = r.heap[parent]
			i = parent
		}
		r.heap[i] = item
	}
	return item.Slot, true
}

// Discarded returns the number and highest score of all rejected or evicted
// candidates, including those below the expansion threshold.
func (r *RegionTopK) Discarded() (count int, highest float32) { return r.discarded, r.peak }

// Finish returns ranks by descending score, then ascending index. Selection
// priorities never reorder a retained set. The result is borrowed until
// Reset. Only the compact indices move, never the associated features.
func (r *RegionTopK) Finish() []RegionRank {
	if !r.done {
		slices.SortFunc(r.heap, func(a, b RegionRank) int {
			if a.Score != b.Score {
				return cmp.Compare(b.Score, a.Score)
			}
			return cmp.Compare(a.Index, b.Index)
		})
		r.done = true
	}
	return r.heap
}

// FinalRank returns an independent copy of the ordered entry at position i.
// It never sorts or closes an open selection. A reset invalidates the order.
func (r *RegionTopK) FinalRank(i int) (RegionRank, bool) {
	if r == nil || !r.done || uint(i) >= uint(len(r.heap)) {
		return RegionRank{}, false
	}
	return r.heap[i], true
}
