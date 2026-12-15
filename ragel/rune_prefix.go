package ragel

// The boxes come from the same expansion used to compile the NFA. Keeping
// them avoids a second implementation of Unicode folding and invalid-byte
// semantics. Boxes for different widths cannot match the same suffix.
type runePrefix struct {
	boxes  []utf8Box
	widths []int
}

// Only optimize concatenations of a class, a fixed folded literal and a
// required tail. The last byte of the literal is one unique Glushkov
// position regardless of which path consumed the preceding rune. No match
// can fire before or at the trigger. Keep all assertions on the usual path.
func runeLiteralPrefix(root *gbNode, gp *glushkovProg) (glushkovPrefTrigger, bool) {
	var trigger glushkovPrefTrigger
	if gp.hasZW || root.op != gbConcat || len(root.subs) < 4 || root.subs[0].runePrefix == nil {
		return trigger, false
	}
	var literal []byte
	for _, n := range root.subs[1:] {
		if n.op != gbByteClass || len(literal) == 12 {
			break
		}
		b, exact, ok := singleTriggerByte(n.bset)
		if !ok || exact || b >= 128 {
			break
		}
		literal = append(literal, b)
	}
	if len(literal) < 2 || len(literal)+1 == len(root.subs) {
		return trigger, false
	}
	pos := root.subs[len(literal)].pos
	bit := uint64(1) << (pos & 63)
	if gp.lastAny[pos>>6]&bit != 0 {
		return trigger, false
	}
	gp.runePrefix = root.subs[0].runePrefix
	trigger.litBytes = literal
	trigger.hasPreClass = true
	trigger.preClass = root.subs[0].subs[0].bset
	trigger.canContinue = true
	trigger.initWords[pos>>6] = bit
	return trigger, true
}

func (p *runePrefix) matchWidth(input []byte) int {
	if p == nil || len(input) == 0 || input[len(input)-1] < 128 {
		return 0
	}
next:
	for i, box := range p.boxes {
		width := p.widths[i]
		if width > len(input) {
			continue
		}
		for j, b := range input[len(input)-width:] {
			if b < box[j].lo || b > box[j].hi {
				continue next
			}
		}
		return width
	}
	return 0
}

// Zero indicates the class did not match. A one-byte class uses the
// original bit set. Multi-byte alternatives require the whole encoding.
func (ent *acOutEntry) prefixWidth(cm *compiledMachine, input []byte) int {
	if len(input) == 0 {
		return 0
	}
	b := input[len(input)-1]
	if ent.preClass[b>>6]&(uint64(1)<<(b&63)) != 0 {
		return 1
	}
	return cm.glushkovs[ent.targetIdx].runePrefix.matchWidth(input)
}
