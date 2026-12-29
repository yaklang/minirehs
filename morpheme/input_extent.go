package morpheme

// InputExtent reports the raw cursor and whether Finish has sealed the
// workspace. Derived bytes do not advance the cursor. A sealed prefix
// can still be incomplete, so consult Status before interpreting results.
func (w *Workspace) InputExtent() (consumed uint32, finished bool) {
	if w == nil {
		return 0, false
	}
	return w.rawPos, w.finished
}
