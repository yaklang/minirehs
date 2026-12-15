package ragel

// A zero bit rules out a keyword, call role, definition or contextual
// modifier. Collisions always run the complete parser, including all
// spelling and length checks. Ordinary words still emit both SQL roles.
var sqlWordBits = func() (bits [8]uint64) {
	add := func(key uint64) {
		i := keywordIndex(key)
		bits[i>>6] |= 1 << (i & 63)
	}
	for _, words := range [...]map[uint64]byte{sqlWords, sqlRoles, sqlDefinitions} {
		for key := range words {
			add(key)
		}
	}
	for _, w := range [...]string{
		"table", "view", "temporary", "temp", "if", "full", "natural", "using",
		"over", "filter", "within", "ignore", "respect", "collate",
	} {
		add(wordKey(w))
	}
	return
}()

func sqlWordAnchor(key uint64) bool {
	i := keywordIndex(key)
	return sqlWordBits[i>>6]&(1<<(i&63)) != 0
}

// Before the first block or property value, only these punctuation
// tokens can change more than the head, property continuity and end.
var styleAnchorBits = func() (bits [4]uint64) {
	for _, c := range []byte("\\/\"'\n\r#.@[]=(){};:,-") {
		bits[c>>6] |= 1 << (c & 63)
	}
	return
}()

func styleAnchor(key uint64) bool {
	return key < 256 && styleAnchorBits[key>>6]&(1<<(key&63)) != 0
}
