package ragel

// The lexer preserves case for script keywords. SQL callers pass the
// folded key and can use the same lookup for a function's call role.
type keywordClass struct{ sql, role, js byte }

func keywordFromMaps(k uint64) keywordClass {
	return keywordClass{sqlWords[k], sqlRoles[k], jsKinds[k]}
}

// The multiplier maps the current vocabulary to distinct slots. Always
// compare all bits. If new words collide, use the original dictionaries
// for that slot. The result does not depend on map iteration order.
type keywordSlot struct {
	key       uint64
	tag       keywordClass
	collision bool
}

func keywordIndex(key uint64) uint64 { return key * 0x4b9d618201f6e76d >> 55 }

var keywordTable = func() (a [512]keywordSlot) {
	for _, src := range [3]map[uint64]byte{sqlWords, sqlRoles, jsKinds} {
		for k := range src {
			p := &a[keywordIndex(k)]
			if p.collision || p.key != 0 && p.key != k {
				*p = keywordSlot{collision: true}
			} else {
				*p = keywordSlot{key: k, tag: keywordFromMaps(k)}
			}
		}
	}
	return
}()

func lookupKeyword(k uint64) keywordClass {
	x := &keywordTable[keywordIndex(k)]
	if x.collision {
		return keywordFromMaps(k)
	}
	if x.key == k {
		return x.tag
	}
	return keywordClass{}
}
