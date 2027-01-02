package ragel

import "math/bits"

// FieldBindings compares committed, immutable field values within one
// message. Only explicit Bind calls publish values. A lookup never extends
// a binding, folds case, changes views or borrows the name of a peer.
//
// Each distinct name needs one entry. The first eight entries are inline.
// Names and values are borrowed until Reset. Do not copy a live table.
type FieldBindings struct {
	root, used, limit int
	status            GrammarStatus
	short             [8]fieldBinding
	extra             []fieldBinding
}

// A compressed binary trie stores one branch and one independent leaf
// per insertion. Positive links denote branches and negative links leaves.
// Branches test successively later bits. A byte's presence bit precedes its
// eight data bits, so even a NUL suffix differs from end of field. A path
// terminates after at most 9*len(name)+1 tests, independent of other keys.
type fieldBinding struct {
	name, first string
	edge        [2]int
	at          int
	mask        uint16
	multiple    bool
}

// StartFieldBindings sets the budget in distinct names. Nonpositive
// budgets admit no bindings. A rejected insert sets a sticky Overflow.
func StartFieldBindings(limit int) FieldBindings { return FieldBindings{limit: limit} }

// Reset drops all borrowed names and values, including spill entries.
// Retain at most 1024 extra entries for the next message.
func (b *FieldBindings) Reset(limit int) {
	clear(b.short[:min(b.used, len(b.short))])
	clear(b.extra)
	if cap(b.extra) > 1024 {
		b.extra = nil
	} else {
		b.extra = b.extra[:0]
	}
	b.root, b.used, b.limit, b.status = 0, 0, limit, 0
}

func (b *FieldBindings) entry(i int) *fieldBinding {
	if i <= len(b.short) {
		return &b.short[i-1]
	}
	return &b.extra[i-1-len(b.short)]
}

func (n *fieldBinding) side(key string) int {
	if n.at < len(key) && (256|uint16(key[n.at]))&n.mask != 0 {
		return 1
	}
	return 0
}

func (b *FieldBindings) leaf(key string) *fieldBinding {
	i := b.root
	for i > 0 {
		n := b.entry(i)
		i = n.edge[n.side(key)]
	}
	return b.entry(-i)
}

// Bind commits one complete name and value. Repeated names are compared
// with the first value, even when the distinct-name budget is full.
func (b *FieldBindings) Bind(key, value string) GrammarStatus {
	var at int
	var mask uint16
	if b.root != 0 {
		prev := b.leaf(key)
		cut := min(len(prev.name), len(key))
		for at < cut && key[at] == prev.name[at] {
			at++
		}
		switch {
		case at < cut:
			mask = 1 << (bits.Len8(key[at]^prev.name[at]) - 1)
		case len(key) != len(prev.name):
			mask = 256
		default:
			prev.multiple = prev.multiple || prev.first != value
			return b.status
		}
	}
	if b.used >= b.limit {
		b.status |= Overflow
		return b.status
	}
	b.used++
	// Grow before taking any pointer to a parent or its links.
	if b.used > len(b.short) {
		b.extra = append(b.extra, fieldBinding{})
	}
	cur := b.entry(b.used)
	cur.name, cur.first = key, value
	if b.root == 0 {
		b.root = -b.used
		return b.status
	}
	cur.at, cur.mask = at, mask
	link := &b.root
	for *link > 0 {
		parent := b.entry(*link)
		if parent.at > at || parent.at == at && parent.mask < mask {
			break
		}
		link = &parent.edge[parent.side(key)]
	}
	side := cur.side(key)
	cur.edge[side], cur.edge[side^1] = -b.used, *link
	*link = b.used
	return b.status
}

// Compare reports whether this exact name was bound and whether any
// committed value differs. On Overflow only positive evidence is complete.
func (b *FieldBindings) Compare(key, value string) (found, different bool, status GrammarStatus) {
	if b.root == 0 {
		return false, false, b.status
	}
	n := b.leaf(key)
	if n.name != key {
		return false, false, b.status
	}
	return true, n.multiple || n.first != value, b.status
}

// BindingRole selects how a committed field participates in an ordered
// reference. Unrelated fields never become part of the binding set.
type BindingRole uint8

const (
	SkipBinding BindingRole = iota
	PublishBinding
	CompareBinding
)

// FirstDifference processes a sequence of committed fields in order.
// A compared field reads only earlier published values and never
// contributes to later comparisons. The return index is zero based
// or -1 if no difference was found. Check status before trusting absence.
// A producer which already emits final fields can use Bind and Compare
// directly, without constructing a sequence.
func (b *FieldBindings) FirstDifference(n int, field func(int) (string, string, BindingRole)) (int, GrammarStatus) {
	if n < 0 || field == nil {
		return -1, b.status | Invalid
	}
	for i := 0; i < n; i++ {
		key, value, role := field(i)
		switch role {
		case SkipBinding:
		case PublishBinding:
			b.Bind(key, value)
		case CompareBinding:
			if _, diff, _ := b.Compare(key, value); diff {
				return i, b.status
			}
		default:
			return -1, b.status | Invalid
		}
	}
	return -1, b.status
}
